import { inspect } from "node:util";

const REDACTED = "[redacted]";

/**
 * A value that must never reach a log, an error message or a JSON body. The only way to read it is
 * `reveal()`, so a leak needs a visible call. Tokens, signing keys and client secrets use this type.
 */
export class Secret {
  readonly #value: string;

  constructor(value: string) {
    if (value.length === 0) throw new Error("A secret cannot be empty");
    this.#value = value;
  }

  reveal(): string {
    return this.#value;
  }

  toString(): string {
    return REDACTED;
  }

  toJSON(): string {
    return REDACTED;
  }

  [inspect.custom](): string {
    return `Secret(${REDACTED})`;
  }
}
