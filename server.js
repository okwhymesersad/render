import http from "node:http";
import { Readable } from "node:stream";
import { WebSocketServer, WebSocket } from "ws";

const PORT = process.env.PORT || 10000;
const PLAIN = new Set(["80", "8080", "8880", "2052", "2082", "2086", "2095"]);

function parse(rawUrl) {
  const u = new URL(rawUrl, "http://x");
  const segs = u.pathname.replace(/^\/+/, "").split("/");
  const target = segs[0];
  if (!target) return null;
  const [hostname, port] = target.split(":");
  return {
    plain: port ? PLAIN.has(port) : false,
    hostPort: port ? `${hostname}:${port}` : hostname,
    path: "/" + segs.slice(1).join("/") + u.search,
  };
}

const server = http.createServer(async (req, res) => {
  const t = parse(req.url);
  if (!t) {
    res.writeHead(200, { "content-type": "text/plain" });
    return res.end("Service Operational");
  }
  try {
    const headers = { ...req.headers };
    for (const h of ["host", "connection", "keep-alive", "transfer-encoding", "upgrade"]) delete headers[h];
    const hasBody = !["GET", "HEAD"].includes(req.method);
    const r = await fetch(`${t.plain ? "http" : "https"}://${t.hostPort}${t.path}`, {
      method: req.method,
      headers,
      body: hasBody ? Readable.toWeb(req) : undefined,
      duplex: "half",
      redirect: "manual",
    });
    const out = Object.fromEntries(r.headers);
    delete out["content-encoding"];
    delete out["content-length"];
    res.writeHead(r.status, out);
    if (r.body) Readable.fromWeb(r.body).pipe(res);
    else res.end();
  } catch {
    res.writeHead(404, { "content-type": "text/plain" });
    res.end("Not Found");
  }
});

const wss = new WebSocketServer({
  noServer: true,
  handleProtocols: (protocols) => protocols.values().next().value ?? false,
});

server.on("upgrade", (req, socket, head) => {
  const t = parse(req.url);
  if (!t) return socket.destroy();

  wss.handleUpgrade(req, socket, head, (client) => {
    const ph = req.headers["sec-websocket-protocol"];
    const protocols = ph ? ph.split(",").map((s) => s.trim()).filter(Boolean) : [];
    const upstream = new WebSocket(`${t.plain ? "ws" : "wss"}://${t.hostPort}${t.path}`, protocols);
    const queue = [];

    client.on("message", (data, isBinary) => {
      if (upstream.readyState === WebSocket.OPEN) upstream.send(data, { binary: isBinary });
      else queue.push([data, isBinary]);
    });
    upstream.on("open", () => {
      for (const [d, b] of queue) upstream.send(d, { binary: b });
      queue.length = 0;
    });
    upstream.on("message", (data, isBinary) => {
      if (client.readyState === WebSocket.OPEN) client.send(data, { binary: isBinary });
    });

    const closeBoth = () => { client.terminate(); upstream.terminate(); };
    client.on("close", closeBoth);
    client.on("error", closeBoth);
    upstream.on("close", closeBoth);
    upstream.on("error", closeBoth);
  });
});

server.listen(PORT, "0.0.0.0");
