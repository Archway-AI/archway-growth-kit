import { validateConsoleFrame, type ConsoleFrame } from "./frame.ts";
import { parseStrictCanonicalHttpsUrl } from "./http.ts";
import { requestJson } from "./internal.ts";

const FRAME_PATH = "/api/apps/v1/frame";
const FRAME_MAX_BYTES = 512 * 1024;
const FRAME_TIMEOUT_MS = 2_000;

export interface FetchConsoleFrameOptions {
  /** Console's origin, the same value as the OIDC issuer. */
  readonly consoleUrl: string;
  /** The person's access token, from the sign-in's `read`. */
  readonly accessToken: string;
  readonly allowLoopbackHttp?: boolean | undefined;
  readonly timeoutMs?: number | undefined;
  readonly fetch?: typeof fetch | undefined;
}

/**
 * Asks Console for the data behind the app's frame. Call it from the app's server only. Answers
 * null on any failure, and the app then draws its own menu.
 */
export async function fetchConsoleFrame(
  options: FetchConsoleFrameOptions,
): Promise<ConsoleFrame | null> {
  const allowLoopbackHttp = options.allowLoopbackHttp === true;
  const base = parseStrictCanonicalHttpsUrl(options.consoleUrl, { allowLoopbackHttp });
  if (!base || base.origin !== options.consoleUrl) return null;
  try {
    const answer = await requestJson(
      `${base.origin}${FRAME_PATH}`,
      {
        headers: { accept: "application/json", authorization: `Bearer ${options.accessToken}` },
      },
      {
        fetch: options.fetch ?? fetch,
        timeoutMs: options.timeoutMs ?? FRAME_TIMEOUT_MS,
        maxBytes: FRAME_MAX_BYTES,
      },
    );
    const result = validateConsoleFrame(answer.body, { allowLoopbackHttp });
    return result.ok ? result.frame : null;
  } catch {
    return null;
  }
}
