import { describe, expect, it } from "vitest";
import {
  applyAdminResponseHeaders,
  computeInlineScriptCspHash,
  createPinnedLookup,
  hardenNodeHttpServer,
  isBlockedIpAddress,
  isCrossOriginBrowserMutation,
  normalizeUuidLower,
  parseStrictCanonicalHttpsUrl,
} from "../src/http.ts";

describe("normalizeUuidLower", () => {
  it("normalizes uppercase and mixed-case UUIDs to lowercase", () => {
    expect(normalizeUuidLower("A1B2C3D4-E5F6-4789-ABCD-EF0123456789")).toBe(
      "a1b2c3d4-e5f6-4789-abcd-ef0123456789",
    );
  });

  it("rejects non-UUID strings, whitespace, and non-strings", () => {
    expect(normalizeUuidLower("not-a-uuid")).toBeNull();
    expect(normalizeUuidLower(" 11111111-1111-4111-8111-111111111111")).toBeNull();
    expect(normalizeUuidLower(123)).toBeNull();
    expect(normalizeUuidLower(null)).toBeNull();
  });
});

describe("isBlockedIpAddress", () => {
  it("blocks private, loopback, IMDS, CGNAT, RFC 8215 local NAT64, SIIT, Teredo, non-2000::/3, zoned, bracketed-IPv4, and malformed inputs", () => {
    const blocked = [
      "0.0.0.0",
      "10.0.0.1",
      "100.64.0.1",
      "100.127.255.254",
      "127.0.0.1",
      "169.254.169.254",
      "172.16.0.1",
      "172.31.255.254",
      "192.0.0.1",
      "192.0.2.1",
      "192.88.99.1",
      "192.168.1.1",
      "198.18.0.1",
      "198.51.100.1",
      "203.0.113.1",
      "224.0.0.1",
      "255.255.255.255",
      "::",
      "::1",
      "::93.184.216.34",
      "::ffff:127.0.0.1",
      "::ffff:169.254.169.254",
      "::ffff:10.0.0.5",
      "::ffff:0:127.0.0.1",
      "::ffff:0:169.254.169.254",
      "64:ff9b::169.254.169.254",
      "64:ff9b::10.0.0.1",
      "64:ff9b:1::127.0.0.1",
      "64:ff9b:1::169.254.169.254",
      "64:ff9b:1::93.184.216.34",
      "100::1",
      "100:0:0:1::1",
      "2001::1",
      "2001:0:4136:e378:8000:63bf:3fff:fdd2",
      "2001:2::1",
      "2001:3::1",
      "2001:10::1",
      "2001:20::1",
      "2001:30::1",
      "2001:db8::1",
      "2002::1",
      "3fff::1",
      "4000::1",
      "5f00::1",
      "8000::1",
      "fc00::1",
      "fd12:3456::1",
      "fe00::1",
      "fe80::1",
      "fe80::1%en0",
      "ff02::1",
      "1.1.1.1%foo",
      "2606:4700:4700::1111%en0",
      "[1.1.1.1]",
      "[1.1.1.1",
      " 1.1.1.1 ",
      "not-an-ip",
      "",
    ];
    for (const ip of blocked) {
      expect(isBlockedIpAddress(ip), `expected ${ip} to be blocked`).toBe(true);
    }
  });

  it("allows public unicast IPv4, global unicast IPv6, and public IPv4-mapped/well-known NAT64 addresses", () => {
    const allowed = [
      "1.1.1.1",
      "8.8.8.8",
      "93.184.216.34",
      "172.15.255.255",
      "172.32.0.1",
      "2606:4700:4700::1111",
      "[2606:4700:4700::1111]",
      "2001:4860:4860::8888",
      "::ffff:93.184.216.34",
      "64:ff9b::93.184.216.34",
    ];
    for (const ip of allowed) {
      expect(isBlockedIpAddress(ip), `expected ${ip} to be allowed`).toBe(false);
    }
  });
});

describe("parseStrictCanonicalHttpsUrl", () => {
  it("accepts clean canonical public HTTPS URLs", () => {
    const parsed = parseStrictCanonicalHttpsUrl(
      "https://console.archwayai.com/.well-known/jwks.json",
    );
    expect(parsed?.origin).toBe("https://console.archwayai.com");
    expect(parsed?.pathname).toBe("/.well-known/jwks.json");
    expect(parseStrictCanonicalHttpsUrl("https://console.archwayai.com")?.origin).toBe(
      "https://console.archwayai.com",
    );
  });

  it("rejects non-canonical hosts, single-label hosts, uppercase, hex/octal/shorthand/trailing-dot IPv4, ports, punycode, private hosts, and all six WHATWG dot-segment forms", () => {
    const invalid = [
      "http://console.archwayai.com",
      "HTTPS://CONSOLE.ARCHWAYAI.COM/jwks",
      "https://Console.Archwayai.Com/jwks",
      "https://console.archwayai.com:443/.well-known/jwks.json",
      "https://console.archwayai.com:0443/.well-known/jwks.json",
      "https://console.archwayai.com:/path",
      "https://console.archwayai.com:8443/path",
      "https://user:pass@console.archwayai.com",
      "https://console.archwayai.com?foo=bar",
      "https://console.archwayai.com#frag",
      "https://console.archwayai.com\\path",
      "https://console.archwayai.com//double",
      "https://console.archwayai.com.",
      "https://.example.com/jwks",
      "https://intranet/jwks",
      "https://metadata/v1",
      "https://93.184.216.34./jwks",
      "https://0x5db8d822/jwks",
      "https://1.1/jwks",
      "https://0135.0270.0330.042/jwks",
      "https://127.0.0.1.",
      "https://127.0.0.1/jwks",
      "https://0x7f000001/jwks",
      "https://169.254.169.254/latest",
      "https://localhost/jwks",
      "https://api.localhost/jwks",
      "https://service.internal/jwks",
      "https://printer.home.arpa/jwks",
      "https://xn--archway-123.com/jwks",
      "https://c\u00f3nsole.archwayai.com/jwks",
      "https://console.archwayai.com/./jwks",
      "https://console.archwayai.com/../jwks",
      "https://console.archwayai.com/%2e/jwks",
      "https://console.archwayai.com/.%2e/jwks",
      "https://console.archwayai.com/%2e./jwks",
      "https://console.archwayai.com/%2e%2e/jwks",
      "https://console.archwayai.com/%2E%2E/jwks",
    ];
    for (const candidate of invalid) {
      expect(parseStrictCanonicalHttpsUrl(candidate), `expected reject: ${candidate}`).toBeNull();
    }
  });

  it("allows loopback HTTP with canonical non-zero-padded port only when allowLoopbackHttp is true", () => {
    expect(parseStrictCanonicalHttpsUrl("http://127.0.0.1:4100/v1")).toBeNull();
    expect(
      parseStrictCanonicalHttpsUrl("http://127.0.0.1:4100/v1", { allowLoopbackHttp: true })?.origin,
    ).toBe("http://127.0.0.1:4100");
    expect(
      parseStrictCanonicalHttpsUrl("http://localhost:3000", { allowLoopbackHttp: true })?.origin,
    ).toBe("http://localhost:3000");
    expect(
      parseStrictCanonicalHttpsUrl("http://[::1]:4100/v1", { allowLoopbackHttp: true })?.origin,
    ).toBe("http://[::1]:4100");
    expect(
      parseStrictCanonicalHttpsUrl("http://127.0.0.1:04100/v1", { allowLoopbackHttp: true }),
    ).toBeNull();
    expect(
      parseStrictCanonicalHttpsUrl("http://127.0.0.1:99999", { allowLoopbackHttp: true }),
    ).toBeNull();
    expect(
      parseStrictCanonicalHttpsUrl("http://127.0.0.1/no-port", { allowLoopbackHttp: true }),
    ).toBeNull();
  });
});

describe("createPinnedLookup", () => {
  it("returns pinned addresses, honors numeric and string family filters, and fails with ENOTFOUND on missing family", () => {
    const lookup = createPinnedLookup([
      { address: "93.184.216.34", family: 4 },
      { address: "2606:2800:220:1:248:1893:25c8:1946", family: 6 },
    ]);

    let singleRes: { err: unknown; addr: string; fam: number | undefined } | undefined;
    lookup("evil.example", { family: "IPv6" as unknown as number }, (err, addr, fam) => {
      singleRes = { err, addr: String(addr), fam };
    });
    expect(singleRes).toEqual({
      err: null,
      addr: "2606:2800:220:1:248:1893:25c8:1946",
      fam: 6,
    });

    let allRes: unknown;
    lookup("evil.example", { all: true }, (err, list) => {
      allRes = { err, list };
    });
    expect(allRes).toEqual({
      err: null,
      list: [
        { address: "93.184.216.34", family: 4 },
        { address: "2606:2800:220:1:248:1893:25c8:1946", family: 6 },
      ],
    });

    const v4Only = createPinnedLookup([{ address: "93.184.216.34", family: 4 }]);
    let missErr: NodeJS.ErrnoException | null = null;
    v4Only("evil.example", { family: 6 }, (err) => {
      missErr = err;
    });
    expect((missErr as NodeJS.ErrnoException | null)?.code).toBe("ENOTFOUND");
  });

  it("throws when constructed with empty or family-mismatched addresses", () => {
    expect(() => createPinnedLookup([])).toThrow();
    expect(() => createPinnedLookup([{ address: "93.184.216.34", family: 6 }])).toThrow();
    expect(() => createPinnedLookup([{ address: " 93.184.216.34", family: 4 }])).toThrow();
  });
});

describe("HTTP admin hygiene helpers", () => {
  it("applies private no-store, merges duplicate Vary keys, preserves *, and sets nosniff", () => {
    const headers = new Headers({ Vary: "Origin" });
    applyAdminResponseHeaders(headers);
    expect(headers.get("cache-control")).toBe("private, no-store");
    expect(headers.get("vary")).toBe("Origin, Authorization");
    expect(headers.get("x-content-type-options")).toBe("nosniff");

    const plain: Record<string, string> = {
      vary: "Accept-Encoding",
      VARY: "Origin",
      "cache-control": "public",
    };
    applyAdminResponseHeaders(plain);
    expect(plain["Cache-Control"]).toBe("private, no-store");
    expect(plain["Vary"]).toBe("Accept-Encoding, Origin, Authorization");
    expect(plain["X-Content-Type-Options"]).toBe("nosniff");
    expect(plain["vary"]).toBeUndefined();
    expect(plain["VARY"]).toBeUndefined();

    const star: Record<string, string> = { Vary: "*" };
    applyAdminResponseHeaders(star);
    expect(star["Vary"]).toBe("*");

    const blank: Record<string, string> = { Vary: "   " };
    applyAdminResponseHeaders(blank);
    expect(blank["Vary"]).toBe("Authorization");
  });

  it("hardens Node HTTP server timeouts and rejects invalid bounds", () => {
    const fakeServer = { keepAliveTimeout: 5_000, headersTimeout: 60_000, requestTimeout: 300_000 };
    hardenNodeHttpServer(fakeServer);
    expect(fakeServer).toEqual({
      keepAliveTimeout: 65_000,
      headersTimeout: 66_000,
      requestTimeout: 30_000,
    });
    expect(() =>
      hardenNodeHttpServer(fakeServer, { keepAliveTimeoutMs: 65_000, headersTimeoutMs: 65_000 }),
    ).toThrow();
  });

  it("detects cross-origin browser mutations fail-closed and tolerates trailing slash on expectedOrigin", () => {
    expect(
      isCrossOriginBrowserMutation({
        method: " GET ",
        origin: "https://evil.example",
        secFetchSite: "cross-site",
        expectedOrigin: "https://app.archwayai.com",
      }),
    ).toBe(false);
    expect(
      isCrossOriginBrowserMutation({
        method: "POST",
        origin: "https://evil.example",
        expectedOrigin: "https://app.archwayai.com",
      }),
    ).toBe(true);
    expect(
      isCrossOriginBrowserMutation({
        method: "POST",
        secFetchSite: "cross-site",
        expectedOrigin: "https://app.archwayai.com",
      }),
    ).toBe(true);
    expect(
      isCrossOriginBrowserMutation({
        method: "POST",
        origin: "https://app.archwayai.com",
        secFetchSite: "same-origin",
        expectedOrigin: "https://app.archwayai.com/",
      }),
    ).toBe(false);
    expect(
      isCrossOriginBrowserMutation({
        method: "POST",
        expectedOrigin: "https://app.archwayai.com",
        requireOriginOrSameOriginFetch: true,
      }),
    ).toBe(true);
  });

  it("computes deterministic CSP sha256 hashes for inline scripts", () => {
    const hash = computeInlineScriptCspHash("document.documentElement.dataset.theme='dark';");
    expect(hash).toMatch(/^'sha256-[A-Za-z0-9+/]+={0,2}'$/);
    expect(hash).toBe(computeInlineScriptCspHash("document.documentElement.dataset.theme='dark';"));
  });
});
