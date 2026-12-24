/**
 * Parsing and serialising, with two rules.
 *
 * 1. Strict input. A line is UTF-8 or it is refused; no replacement characters.
 * 2. No silent change on the way out. When a message has to be re-serialised,
 *    numbers keep the text they arrived with, so `1.0`, `1e3` and integers past
 *    2^53 survive. That uses the source-text access of `JSON.parse` and
 *    `JSON.rawJSON`, both in Node 22.
 */

export type Json = Record<string, unknown>;

interface RawJsonApi {
  rawJSON(text: string): unknown;
  isRawJSON(value: unknown): boolean;
}

const raw = JSON as unknown as RawJsonApi;
const lenientParse = JSON.parse as (text: string, reviver?: (this: unknown, key: string, value: unknown, context?: { source?: string }) => unknown) => unknown;

if (typeof raw.rawJSON !== "function" || typeof raw.isRawJSON !== "function") {
  throw new Error("mcp-stickler needs JSON.rawJSON (Node 22 or later).");
}

const utf8 = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

/** Decode bytes as UTF-8, or return null. Never substitutes U+FFFD. */
export function decodeUtf8(bytes: Uint8Array): string | null {
  try {
    return utf8.decode(bytes);
  } catch {
    return null;
  }
}

/** Plain `JSON.parse`. Fast. Use for messages that will be forwarded as the bytes they arrived in. */
export function parseFast(text: string): unknown {
  return JSON.parse(text);
}

/**
 * Parse so that `serialise` gives back the same numbers. A number whose
 * canonical form differs from its source text is kept as a raw JSON fragment.
 * Slower than `parseFast` on number-heavy input; use it only for messages that
 * will be re-serialised.
 */
export function parseLossless(text: string): unknown {
  return lenientParse(text, (_key, value, context) => {
    if (typeof value === "number" && context?.source !== undefined && context.source !== String(value)) {
      return raw.rawJSON(context.source);
    }
    return value;
  });
}

export function serialise(value: unknown): string {
  return JSON.stringify(value);
}

/** A raw number fragment left by `parseLossless`. Treat as a leaf. */
export function isRawNumber(value: unknown): boolean {
  return typeof value === "object" && value !== null && raw.isRawJSON(value);
}

export function isRecord(value: unknown): value is Json {
  return typeof value === "object" && value !== null && !Array.isArray(value) && !raw.isRawJSON(value);
}

/** Read an own property. `__proto__` and friends on the prototype are never returned. */
export function own(record: Json, key: string): unknown {
  return Object.hasOwn(record, key) ? record[key] : undefined;
}

/**
 * Visit every string in a JSON value, keys included when `keys` is set.
 * Returns early when the visitor returns true.
 */
export function someString(value: unknown, visit: (text: string) => boolean, keys = false): boolean {
  if (typeof value === "string") return visit(value);
  if (Array.isArray(value)) {
    for (const item of value) if (someString(item, visit, keys)) return true;
    return false;
  }
  if (isRecord(value)) {
    for (const key of Object.keys(value)) {
      if (keys && visit(key)) return true;
      if (someString(value[key], visit, keys)) return true;
    }
  }
  return false;
}

/** Replace strings in place. Returns how many strings changed. */
export function mapStrings(value: unknown, replace: (text: string) => string): { value: unknown; changed: number } {
  if (typeof value === "string") {
    const next = replace(value);
    return { value: next, changed: next === value ? 0 : 1 };
  }
  let changed = 0;
  if (Array.isArray(value)) {
    for (let index = 0; index < value.length; index++) {
      const result = mapStrings(value[index], replace);
      if (result.changed > 0) {
        value[index] = result.value;
        changed += result.changed;
      }
    }
  } else if (isRecord(value)) {
    for (const key of Object.keys(value)) {
      const result = mapStrings(value[key], replace);
      if (result.changed > 0) {
        // defineProperty, not assignment: a key named `__proto__` must stay data.
        Object.defineProperty(value, key, { value: result.value, enumerable: true, writable: true, configurable: true });
        changed += result.changed;
      }
    }
  }
  return { value, changed };
}
