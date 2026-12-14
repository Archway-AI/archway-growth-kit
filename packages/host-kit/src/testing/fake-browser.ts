// A browser for the OAuth tests. It keeps cookies, as the library's state check needs them: the
// state cookie is signed, `Secure`, and limited to the callback path. It sends a browser User-Agent,
// because the library answers 410 to anything that looks like a bot.
const USER_AGENT =
  "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0 Safari/537.36";

export interface FakeBrowser {
  /** Stores the `Set-Cookie` lines from a response. */
  receive(setCookie: readonly string[]): void;
  /** A request as this browser would send it. */
  request(url: string): Request;
  /** The cookie names that the jar holds. */
  cookieNames(): string[];
}

export function createFakeBrowser(): FakeBrowser {
  const jar = new Map<string, { value: string; path: string }>();
  return {
    receive(setCookie) {
      for (const line of setCookie) {
        const [pair = "", ...attributes] = line.split(";").map((part) => part.trim());
        const at = pair.indexOf("=");
        const name = pair.slice(0, at);
        const value = pair.slice(at + 1);
        const path = attributes.find((a) => a.toLowerCase().startsWith("path="))?.slice(5) ?? "/";
        const expires = attributes.find((a) => a.toLowerCase().startsWith("expires="))?.slice(8);
        const gone =
          value === "" || (expires !== undefined && new Date(expires).getTime() <= Date.now());
        if (gone) jar.delete(name);
        else jar.set(name, { value, path });
      }
    },
    request(url) {
      const { pathname } = new URL(url);
      const cookie = [...jar]
        .filter(([, c]) => pathname.startsWith(c.path))
        .map(([name, c]) => `${name}=${c.value}`)
        .join("; ");
      return new Request(url, {
        headers: { "user-agent": USER_AGENT, ...(cookie ? { cookie } : {}) },
      });
    },
    cookieNames: () => [...jar.keys()],
  };
}
