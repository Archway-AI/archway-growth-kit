import { createHmac, timingSafeEqual } from "node:crypto";
import { createServer } from "node:http";

const SECRET = process.env.ARCHWAY_APP_CLIENT_SECRET ?? "";
const PORT = Number(process.env.PORT ?? 4510);

function verifyHmac(rawBody, headerSig) {
  if (!SECRET || !headerSig) return false;
  const expected = createHmac("sha256", SECRET).update(rawBody).digest("base64");
  const a = Buffer.from(expected, "utf8");
  const b = Buffer.from(String(headerSig), "utf8");
  return a.length === b.length && timingSafeEqual(a, b);
}

const server = createServer(async (req, res) => {
  const chunks = [];
  for await (const chunk of req) chunks.push(chunk);
  const raw = Buffer.concat(chunks);

  if (req.url === "/health") {
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify({ ok: true }));
    return;
  }

  if (req.method === "POST" && req.url?.startsWith("/webhooks/")) {
    const sig = req.headers["x-shopify-hmac-sha256"];
    if (!verifyHmac(raw, sig)) {
      res.writeHead(401, { "content-type": "application/json" });
      res.end(JSON.stringify({ error: "Invalid HMAC signature" }));
      return;
    }
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify({ ok: true, topic: req.headers["x-shopify-topic"] ?? null }));
    return;
  }

  res.writeHead(404, { "content-type": "application/json" });
  res.end(JSON.stringify({ error: "Not found" }));
});

server.listen(PORT, "127.0.0.1", () => {
  console.log(`Webhook receiver listening on http://127.0.0.1:${PORT}`);
});
