import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { afterEach, describe, expect, it } from "vitest";
import { fetchConsoleFrame, type FetchConsoleFrameOptions } from "../src/frame-client.ts";

const CONSOLE = "https://console.example.test";
const TOKEN = "person-access-token";

const FRAME = {
  schema: "archway.console-frame.v1",
  org: { id: "org_1", name: "Sample Store Co", role: "owner" },
  otherOrgs: [],
  apps: [
    {
      slug: "reviews",
      name: "Reviews",
      url: "https://reviews.example.test",
      group: "sell",
      storeScope: "required",
      storeIds: [],
    },
  ],
  stores: [],
  attention: { total: 0, byApp: {}, incomplete: ["reviews"] },
  links: {
    home: "/",
    stores: "/stores",
    attention: "/",
    people: null,
    orgSettings: null,
    mySettings: "/settings",
  },
};

function answer(body: unknown, status = 200): typeof fetch {
  return async () => new Response(JSON.stringify(body), { status });
}

function ask(overrides: Partial<FetchConsoleFrameOptions>) {
  return fetchConsoleFrame({ consoleUrl: CONSOLE, accessToken: TOKEN, ...overrides });
}

const unreachable: typeof fetch = async () => {
  throw new TypeError("fetch failed");
};
const neverAnswers: typeof fetch = () => new Promise<Response>(() => {});

describe("fetchConsoleFrame", () => {
  let server: Server | undefined;

  afterEach(() => {
    server?.closeAllConnections();
    server?.close();
    server = undefined;
  });

  async function listen(handler: Parameters<typeof createServer>[1]): Promise<string> {
    server = createServer(handler);
    await new Promise<void>((resolve) => server!.listen(0, "127.0.0.1", resolve));
    return `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  }

  it("asks Console's frame route with the person's token and returns the frame", async () => {
    const seen: { url?: string | undefined; authorization?: string | undefined } = {};
    const consoleUrl = await listen((req, res) => {
      seen.url = req.url;
      seen.authorization = req.headers.authorization;
      res.setHeader("content-type", "application/json");
      res.end(JSON.stringify(FRAME));
    });

    const frame = await ask({ consoleUrl, allowLoopbackHttp: true });

    expect(frame?.apps.map((app) => app.name)).toEqual(["Reviews"]);
    expect(seen).toEqual({ url: "/api/apps/v1/frame", authorization: `Bearer ${TOKEN}` });
  });

  it("does not follow a redirect with the token", async () => {
    const visited: string[] = [];
    const consoleUrl = await listen((req, res) => {
      visited.push(req.url ?? "");
      if (req.url === "/api/apps/v1/frame") {
        res.writeHead(307, { location: "/elsewhere" }).end();
      } else {
        res.end(JSON.stringify(FRAME));
      }
    });

    expect(await ask({ consoleUrl, allowLoopbackHttp: true })).toBeNull();
    expect(visited).toEqual(["/api/apps/v1/frame"]);
  });

  it.each([401, 403, 404, 500, 503])("answers null when Console answers %i", async (status) => {
    expect(await ask({ fetch: answer(FRAME, status) })).toBeNull();
  });

  it("answers null for an answer that is not a frame", async () => {
    expect(await ask({ fetch: answer({ ...FRAME, schema: "other" }) })).toBeNull();
    expect(await ask({ fetch: async () => new Response("<html>") })).toBeNull();
  });

  it("answers null when Console cannot be reached", async () => {
    expect(await ask({ fetch: unreachable })).toBeNull();
  });

  it("gives up on a Console that does not answer, even if the transport ignores the signal", async () => {
    expect(await ask({ fetch: neverAnswers, timeoutMs: 50 })).toBeNull();
  });

  it("gives up on a body that never ends", async () => {
    const consoleUrl = await listen((_req, res) => {
      res.writeHead(200, { "content-type": "application/json" });
      res.write('{"schema":');
    });
    expect(await ask({ consoleUrl, allowLoopbackHttp: true, timeoutMs: 100 })).toBeNull();
  });

  it("stops reading a very large answer", async () => {
    let cancelled = false;
    let sent = 0;
    const chunk = new Uint8Array(64 * 1024).fill(32);
    const endless: typeof fetch = async () =>
      new Response(
        new ReadableStream({
          pull(controller) {
            sent += chunk.byteLength;
            controller.enqueue(chunk);
          },
          cancel() {
            cancelled = true;
          },
        }),
      );

    expect(await ask({ fetch: endless, timeoutMs: 5_000 })).toBeNull();
    expect(cancelled).toBe(true);
    expect(sent).toBeLessThan(1024 * 1024);
  });

  it.each([
    "http://console.example.test",
    "https://console.example.test/",
    "https://console.example.test/path",
    "https://user@console.example.test",
    "http://127.0.0.1:1",
    "not a url",
  ])("sends the token nowhere for a Console address of %j", async (consoleUrl) => {
    let asked = false;
    const spy: typeof fetch = async () => {
      asked = true;
      return new Response(JSON.stringify(FRAME));
    };
    expect(await ask({ consoleUrl, fetch: spy })).toBeNull();
    expect(asked).toBe(false);
  });
});
