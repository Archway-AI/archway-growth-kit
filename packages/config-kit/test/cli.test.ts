import { execFileSync } from "node:child_process";
import {
  existsSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  CLI_EXIT_CODES,
  formatErrorEnvelope,
  formatVersionEnvelope,
  writeCliInvocationLog,
} from "../src/cli.ts";
import { CanonicalJsonError } from "../src/envelope.ts";

const tempDirs: string[] = [];

function createTempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "config-kit-cli-"));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir) rmSync(dir, { recursive: true, force: true });
  }
});

describe("CLI exit codes and envelopes", () => {
  it("exposes stable Estate CLI exit codes including PARTIAL_SUCCESS and INTERNAL", () => {
    expect(CLI_EXIT_CODES).toEqual({
      OK: 0,
      ERROR: 1,
      DRIFT: 2,
      USAGE: 2,
      AUTH: 3,
      NOT_FOUND: 4,
      CONFLICT: 5,
      RATE_LIMIT: 6,
      UPSTREAM: 7,
      PARTIAL_SUCCESS: 8,
      INTERNAL: 10,
    });
  });

  it("formats version and error envelopes and rejects invalid retry_after_s or poisoned extra/details", () => {
    const ver = formatVersionEnvelope("0.1.0", {
      config_schema: "archway.pixel.config.v1",
    });
    expect(ver).toEqual({
      schema_version: "1",
      version: "0.1.0",
      config_schema: "archway.pixel.config.v1",
    });

    const poisonedExtra = JSON.parse('{"nested":{"__proto__":{"p":1}}}') as Record<string, unknown>;
    expect(() => formatVersionEnvelope("0.1.0", poisonedExtra)).toThrow(CanonicalJsonError);

    const err = formatErrorEnvelope({
      code: "RATE_LIMITED",
      message: "Too many requests.",
      retryable: true,
      request_id: "req_123",
      retry_after_s: 30,
      details: { limit: 100 },
    });
    expect(err).toEqual({
      schema_version: "1",
      error: {
        code: "RATE_LIMITED",
        message: "Too many requests.",
        retryable: true,
        request_id: "req_123",
        retry_after_s: 30,
        details: { limit: 100 },
      },
    });

    expect(() =>
      formatErrorEnvelope({
        code: "RATE_LIMITED",
        message: "Bad retry",
        retryable: true,
        retry_after_s: -5,
      }),
    ).toThrow(RangeError);
    expect(() =>
      formatErrorEnvelope({
        code: "RATE_LIMITED",
        message: "Bad retry",
        retryable: true,
        retry_after_s: Number.NaN,
      }),
    ).toThrow(RangeError);
    expect(() =>
      formatErrorEnvelope({
        code: "INTERNAL",
        message: "Poisoned",
        retryable: false,
        details: poisonedExtra,
      }),
    ).toThrow(CanonicalJsonError);
  });
});

describe("writeCliInvocationLog", () => {
  it("routes dry-run invocations strictly to stderr without creating or mutating ARCHWAY_CLI_LOG_PATH", () => {
    const dir = createTempDir();
    const logPath = join(dir, "invocations.jsonl");
    const stderrChunks: string[] = [];

    const result = writeCliInvocationLog({
      env: {
        ARCHWAY_CLI_LOG_PATH: logPath,
        AGENT_TOOL_CALL_ID: "call_dry_123",
      },
      command: "config apply config.json --confirm --token supersecret",
      ok: true,
      exitCode: CLI_EXIT_CODES.OK,
      durationMs: 42.4,
      dryRun: true,
      mutated: true, // must be forced false on dryRun
      invocationId: "inv_fixed_1",
      now: () => new Date("2026-12-18T00:00:00.000Z"),
      stderr: {
        write(chunk: string) {
          stderrChunks.push(chunk);
        },
      },
    });

    expect(result.written).toBe(true);
    expect(result.target).toBe("stderr");
    expect(existsSync(logPath)).toBe(false);
    expect(stderrChunks).toHaveLength(1);

    const parsed = JSON.parse(stderrChunks[0] ?? "{}") as Record<string, unknown>;
    expect(parsed).toEqual({
      schema_version: "1",
      invocation_id: "inv_fixed_1",
      tool_call_id: "call_dry_123",
      command: "config apply",
      ok: true,
      exit_code: 0,
      duration_ms: 42,
      dry_run: true,
      mutated: false,
      recorded_at: "2026-12-18T00:00:00.000Z",
    });
    expect(stderrChunks[0]).not.toContain("supersecret");
    expect(stderrChunks[0]).not.toContain("config.json");
    expect(stderrChunks[0]).not.toContain("--confirm");
  });

  it("creates log files with 0600 permissions and strips secrets/Unicode controls from tool_call_id and invocationId", () => {
    const dir = createTempDir();
    const logPath = join(dir, "invocations.jsonl");
    const fakeAws = ["A", "K", "I", "A", "IOSFODNN7EXAMPLE"].join("");

    const result = writeCliInvocationLog({
      env: {
        ARCHWAY_CLI_LOG_PATH: logPath,
        AGENT_TOOL_CALL_ID: `bad\u0085id\u2028${fakeAws}`,
      },
      command: "config apply",
      ok: true,
      exitCode: 0,
      durationMs: 15,
      dryRun: false,
      mutated: true,
      invocationId: "bad\ninjection\u2029id",
      now: () => new Date("2026-12-18T00:00:00.000Z"),
    });

    expect(result.written).toBe(true);
    expect(result.target).toBe("file");
    expect(statSync(logPath).mode & 0o777).toBe(0o600);

    const raw = readFileSync(logPath, "utf8");
    expect(raw).not.toContain(fakeAws);
    expect(raw).not.toContain("injection");
    const parsed = JSON.parse(raw.trim()) as Record<string, unknown>;
    expect(parsed.tool_call_id).toBeNull();
    expect(parsed.invocation_id).not.toContain("injection");
    expect(parsed.mutated).toBe(true);
  });

  it("refuses symlink log paths and FIFO named pipes without blocking, and no-ops when ARCHWAY_CLI_LOG_PATH is unset", () => {
    const dir = createTempDir();
    const targetFile = join(dir, "real.jsonl");
    const linkFile = join(dir, "link.jsonl");
    writeFileSync(targetFile, "", "utf8");
    symlinkSync(targetFile, linkFile);

    const symRes = writeCliInvocationLog({
      env: { ARCHWAY_CLI_LOG_PATH: linkFile },
      command: "config diff",
      ok: true,
      exitCode: 0,
      durationMs: 5,
      dryRun: false,
    });
    expect(symRes.written).toBe(false);
    expect(readFileSync(targetFile, "utf8")).toBe("");

    // FIFO named pipe must fail immediately without blocking
    const fifoPath = join(dir, "log.fifo");
    execFileSync("mkfifo", [fifoPath]);
    const fifoRes = writeCliInvocationLog({
      env: { ARCHWAY_CLI_LOG_PATH: fifoPath },
      command: "config diff",
      ok: true,
      exitCode: 0,
      durationMs: 5,
      dryRun: false,
    });
    expect(fifoRes.written).toBe(false);

    const unsetRes = writeCliInvocationLog({
      env: {},
      command: "config diff",
      ok: true,
      exitCode: 0,
      durationMs: 5,
      dryRun: false,
    });
    expect(unsetRes.written).toBe(false);
    expect(unsetRes.target).toBe("none");
  });
});
