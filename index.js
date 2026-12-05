'use strict';

const http = require('http');
const dns = require('dns');
const net = require('net');
const ipaddr = require('ipaddr.js');
const WebSocket = require('ws');

const PORT = Number(process.env.PORT || 3000);
const HOST = '0.0.0.0';

const ALLOWED_PORTS = new Set(
  String(process.env.ALLOWED_PORTS || '443,8443')
    .split(',')
    .map(x => Number(x.trim()))
    .filter(Number.isInteger)
);

// اختیاری: اگر پر باشد فقط همین دامنه‌ها مجازند. خالی = همه‌ی دامنه‌های عمومی
const ALLOWED_TARGETS = new Set(
  String(process.env.ALLOWED_TARGETS || '')
    .split(',')
    .map(x => x.trim().toLowerCase())
    .filter(Boolean)
);

const MAX_CONNECTIONS = Number(process.env.MAX_CONNECTIONS || 100);
const MAX_PAYLOAD = 16 * 1024 * 1024;
const HANDSHAKE_TIMEOUT = 12000;
const PING_INTERVAL = 25000;
const STREAM_BUFFER = 256 * 1024;

let activeConnections = 0;
let totalConnections = 0;
let lastError = null;

function isPublicAddress(address) {
  try {
    return ipaddr.process(address).range() === 'unicast';
  } catch {
    return false;
  }
}

function validDomain(value) {
  if (typeof value !== 'string' || value.length > 253) return false;
  if (net.isIP(value)) return false;
  return /^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)(?:\.(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?))*$/.test(value);
}

function decodeBase64Url(value) {
  if (!/^[A-Za-z0-9_-]{1,3000}$/.test(value)) {
    throw new Error('Invalid encoded upstream path');
  }
  const decoded = Buffer.from(value, 'base64url').toString('utf8');
  if (!decoded.startsWith('/') || decoded.length > 2048 || /[\r\n\0]/.test(decoded)) {
    throw new Error('Invalid upstream WebSocket path');
  }
  return decoded;
}

/*
 * دو فرمت مسیر:
 *
 * ۱) ساده:  /TARGET:PORT/مسیر-ws
 *    SNI و Host برابر TARGET هستند. پورت پیش‌فرض 443.
 *
 * ۲) پیشرفته:  /p/TARGET/PORT/SNI/HOST/BASE64URL_WS_PATH
 *    (فرمت قدیمی با رمز هم پذیرفته می‌شود و رمز نادیده گرفته می‌شود)
 */
function parseRoute(reqUrl) {
  const url = new URL(reqUrl, 'http://localhost');
  const parts = url.pathname.split('/');
  let target, port, sni, hostHeader, upstreamPath;

  if (parts[1] === 'p' && (parts.length === 7 || parts.length === 8)) {
    const o = parts.length === 8 ? 1 : 0;
    target = decodeURIComponent(parts[2 + o]);
    port = Number(parts[3 + o]);
    sni = decodeURIComponent(parts[4 + o]);
    hostHeader = decodeURIComponent(parts[5 + o]);
    upstreamPath = decodeBase64Url(parts[6 + o]);
  } else if (parts[1] === 'p') {
    throw new Error('Invalid advanced route');
  } else {
    const seg = decodeURIComponent(parts[1] || '');
    const [h, p] = seg.split(':');
    target = h;
    port = p ? Number(p) : 443;
    sni = h;
    hostHeader = h;
    upstreamPath = '/' + parts.slice(2).join('/') + url.search;
  }

  if (!validDomain(target) || !validDomain(sni) || !validDomain(hostHeader)) {
    throw new Error('Target, SNI and Host must be valid public DNS names');
  }
  if (!target.includes('.')) {
    throw new Error('Invalid target');
  }
  if (!Number.isInteger(port) || !ALLOWED_PORTS.has(port)) {
    throw new Error('Port not allowed');
  }

  target = target.toLowerCase();
  if (ALLOWED_TARGETS.size && !ALLOWED_TARGETS.has(target)) {
    const e = new Error('Target not allowed');
    e.status = 403;
    throw e;
  }

  return { target, port, sni: sni.toLowerCase(), hostHeader, upstreamPath };
}

async function resolvePublicTarget(hostname) {
  const records = await dns.promises.lookup(hostname, { all: true, verbatim: true });
  if (!records.length || records.some(r => !isPublicAddress(r.address))) {
    throw new Error('Target DNS resolved to a non-public or invalid IP address');
  }
  return records[0];
}

/* HTTP */

const server = http.createServer((req, res) => {
  let pathname = '';
  try { pathname = new URL(req.url, 'http://localhost').pathname; } catch { }

  if (req.method === 'GET' && pathname === '/healthz') {
    res.writeHead(200, { 'content-type': 'application/json', 'cache-control': 'no-store' });
    return res.end(JSON.stringify({ ok: true }));
  }

  if (req.method === 'GET' && pathname === '/status') {
    res.writeHead(200, { 'content-type': 'application/json', 'cache-control': 'no-store' });
    return res.end(JSON.stringify({ ok: true, activeConnections, totalConnections, lastError }, null, 2));
  }

  if (req.method === 'GET' && pathname === '/') {
    res.writeHead(200, { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store' });
    return res.end('Service Operational');
  }

  res.writeHead(404, { 'content-type': 'text/plain' });
  res.end('Not Found');
});

/* WebSocket */

const wss = new WebSocket.WebSocketServer({
  noServer: true,
  perMessageDeflate: false,
  maxPayload: MAX_PAYLOAD
});

function rejectUpgrade(socket, status, message) {
  if (socket.destroyed) return;
  socket.write(`HTTP/1.1 ${status} ${message}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n`);
  socket.destroy();
}

async function handleRelay(client, route) {
  if (activeConnections >= MAX_CONNECTIONS) {
    client.close(1013, 'Busy');
    return;
  }

  activeConnections++;
  totalConnections++;

  let finished = false;
  let upstream = null;
  let c = null;
  let u = null;
  let timer = null;

  const finish = error => {
    if (finished) return;
    finished = true;
    activeConnections = Math.max(0, activeConnections - 1);

    if (error) {
      lastError = String(error.message || error).slice(0, 240);
      console.error('[RELAY]', lastError);
    }

    clearInterval(timer);
    for (const s of [c, u]) { try { if (s) s.destroy(); } catch { } }
    for (const s of [client, upstream]) { try { if (s) s.terminate(); } catch { } }
  };

 client.on('close', (code, reason) => {
  console.log(
    `[CLIENT CLOSE] code=${code} reason=${reason.toString()}`
  );
  finish();
});

client.on('error', error => {
  console.error('[CLIENT ERROR]', error.message);
  finish(error);
});
  c = WebSocket.createWebSocketStream(client, { highWaterMark: STREAM_BUFFER });
  c.on('error', finish);

  try {
    const resolved = await resolvePublicTarget(route.target);
    if (finished) return;

    const lookup = (hostname, options, callback) => {
      if (hostname.toLowerCase() !== route.target) {
        return callback(new Error('Unexpected DNS lookup host'));
      }
      const answer = { address: resolved.address, family: resolved.family };
      if (options && options.all) return callback(null, [answer]);
      return callback(null, answer.address, answer.family);
    };

    upstream = new WebSocket(
      `wss://${route.target}:${route.port}${route.upstreamPath}`,
      {
        headers: { Host: route.hostHeader },
        servername: route.sni,
        lookup,
        rejectUnauthorized: true,
        perMessageDeflate: false,
        handshakeTimeout: HANDSHAKE_TIMEOUT,
        maxPayload: MAX_PAYLOAD,
        followRedirects: false
      }
    );

    u = WebSocket.createWebSocketStream(upstream, { highWaterMark: STREAM_BUFFER });
    u.on('error', error => {
  console.error('[UPSTREAM STREAM ERROR]', error.message);
  finish(error);
});

upstream.on('open', () => {
  console.log('[UPSTREAM OPEN] Connection established');
});

upstream.on('error', error => {
  console.error('[UPSTREAM ERROR]', error.message);
  finish(error);
});

upstream.on('close', (code, reason) => {
  console.error(
    `[UPSTREAM CLOSE] code=${code} reason=${reason.toString()}`
  );
  finish(new Error(`Upstream closed: ${code}`));
});

upstream.on('unexpected-response', (_req, response) => {
  console.error(
    `[UPSTREAM HTTP ERROR] status=${response.statusCode}`
  );
  finish(new Error(`Upstream rejected handshake: HTTP ${response.statusCode}`));
});

    c.pipe(u);
    u.pipe(c);

    timer = setInterval(() => {
      for (const s of [client, upstream]) {
        if (s && s.readyState === WebSocket.OPEN) {
          try { s.ping(); } catch { }
        }
      }
    }, PING_INTERVAL);
  } catch (error) {
    finish(error);
  }
}

server.on('upgrade', (req, socket, head) => {
  let route;
  try {
    route = parseRoute(req.url);
  } catch (error) {
    const status = error.status || 404;
    return rejectUpgrade(socket, status, status === 403 ? 'Forbidden' : 'Not Found');
  }

  wss.handleUpgrade(req, socket, head, client => {
    handleRelay(client, route).catch(error => {
      lastError = String(error.message || error).slice(0, 240);
      try { client.terminate(); } catch { }
    });
  });
});

server.listen(PORT, HOST, () => {
  console.log(`[START] relay on ${HOST}:${PORT}`);
  console.log(`[START] allowed ports: ${[...ALLOWED_PORTS].join(', ')}`);
  console.log(`[START] allowed targets: ${ALLOWED_TARGETS.size ? [...ALLOWED_TARGETS].join(', ') : 'any public domain'}`);
});

function shutdown(signal) {
  console.log(`[STOP] ${signal}`);
  server.close(() => process.exit(0));
  for (const client of wss.clients) { try { client.close(1001, 'Shutdown'); } catch { } }
  setTimeout(() => process.exit(0), 5000).unref();
}

process.on('SIGTERM', () => shutdown('SIGTERM'));
process.on('SIGINT', () => shutdown('SIGINT'));
