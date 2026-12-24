import { createServer } from "node:http";

const CONSOLE_ORIGIN = process.env.CONSOLE_ORIGIN ?? "https://console.archwayai.com";
const PORT = Number(process.env.PORT ?? 4520);

const server = createServer(async (req, res) => {
  if (req.url === "/health") {
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify({ ok: true }));
    return;
  }
  if (req.url === "/api/frame-proxy") {
    const auth = req.headers.authorization;
    if (!auth?.startsWith("Bearer ")) {
      res.writeHead(401, { "content-type": "application/json" });
      res.end(JSON.stringify({ error: "Missing Bearer token" }));
      return;
    }
    const upstream = await fetch(`${CONSOLE_ORIGIN}/api/apps/v1/frame`, {
      headers: { authorization: auth, accept: "application/json" },
    });
    const body = await upstream.text();
    res.writeHead(upstream.status, {
      "content-type": "application/json",
      "cache-control": "private, no-store",
    });
    res.end(body);
    return;
  }
  res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
  res.end(
    "<!doctype html><html><body><h1>Loyalty Console Studio</h1><p>Connected to Archway Console via PKCE OIDC.</p></body></html>",
  );
});

server.listen(PORT, "127.0.0.1", () => {
  console.log(`Console Studio listening on http://127.0.0.1:${PORT}`);
});
