#!/usr/bin/env node
import { CLI_EXIT_CODES, formatErrorEnvelope } from "./cli.ts";
import { hasLoneSurrogate } from "./internal.ts";
import { runStackCli } from "./stack-cli.ts";

try {
  const result = await runStackCli(process.argv.slice(2), {
    env: process.env,
    stdout: process.stdout,
    stderr: process.stderr,
  });
  process.exitCode = result.exitCode;
} catch (error) {
  const rawMessage = error instanceof Error ? error.message.trim() : "";
  const safeMessage =
    rawMessage.length > 0 && !hasLoneSurrogate(rawMessage) ? rawMessage : "Unexpected CLI failure.";
  const envelope = formatErrorEnvelope({
    code: "INTERNAL_ERROR",
    message: safeMessage,
    retryable: false,
  });
  process.stderr.write(`${JSON.stringify(envelope, null, 2)}\n`);
  process.exitCode = CLI_EXIT_CODES.INTERNAL;
}
