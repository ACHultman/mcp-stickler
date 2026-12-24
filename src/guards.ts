import { realpathSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { GlobSet } from "./glob.js";

/**
 * Argument guards. Each takes one string the model supplied and returns null
 * (fine) or a reason. Reasons never quote the value: they end up in an error
 * the model reads and in the audit log.
 */

function isInside(root: string, candidate: string): boolean {
  const relative = path.relative(root, candidate);
  if (relative === "") return true;
  return relative !== ".." && !relative.startsWith(`..${path.sep}`) && !path.isAbsolute(relative);
}

/**
 * Resolve symlinks in as much of the path as exists. A path that does not
 * exist yet (a file about to be created) is resolved through its deepest
 * existing ancestor. Throws on anything other than "not found".
 */
export function realpathDeepest(absolute: string): string {
  const missing: string[] = [];
  let current = absolute;
  for (;;) {
    try {
      const real = realpathSync.native(current);
      return missing.length === 0 ? real : path.join(real, ...missing.reverse());
    } catch (error) {
      const code = (error as NodeJS.ErrnoException).code;
      if (code !== "ENOENT") throw error;
      const parent = path.dirname(current);
      if (parent === current) return path.join(current, ...missing.reverse());
      missing.push(path.basename(current));
      current = parent;
    }
  }
}

export interface PathRule {
  /** Real, absolute directories. */
  roots: string[];
}

/**
 * The path, resolved against the server's working directory with symlinks
 * followed, must be inside one of the roots.
 */
export function checkPath(value: string, rule: PathRule, cwd: string): string | null {
  if (value.includes("\0")) return "contains a NUL byte";
  if (value.length === 0) return "is empty";
  if (value.startsWith("~")) return "starts with ~, which the server may expand and I cannot";
  let candidate = value;
  if (/^file:/i.test(value)) {
    try {
      candidate = fileURLToPath(value);
    } catch {
      return "is a file: URL I cannot convert to a path";
    }
  }
  let real: string;
  try {
    real = realpathDeepest(path.resolve(cwd, candidate));
  } catch {
    return "could not be resolved";
  }
  for (const root of rule.roots) if (isInside(root, real)) return null;
  return "resolves outside the allowed roots";
}

export interface HostEntry {
  text: string;
  host: GlobSet;
  /** null: the scheme's default port only. */
  port: string | null;
}

export interface UrlRule {
  hosts: HostEntry[];
  schemes: string[];
}

export function parseHostEntry(text: string): HostEntry | null {
  const match = /^([A-Za-z0-9*?._-]+|\[[0-9A-Fa-f:.]+\])(?::([0-9]{1,5}))?$/.exec(text);
  if (!match?.[1]) return null;
  return { text, host: new GlobSet([match[1].toLowerCase()]), port: match[2] ?? null };
}

/**
 * The URL must parse, use an allowed scheme, carry no credentials, and name an
 * allowed host on an allowed port. Anything a second parser might read
 * differently is refused outright: whitespace, control characters, non-ASCII,
 * and backslashes (which the WHATWG parser treats as `/` and others do not).
 */
export function checkUrl(value: string, rule: UrlRule): string | null {
  if (!/^[\x21-\x7e]+$/.test(value)) return "contains whitespace, control or non-ASCII characters";
  if (value.includes("\\")) return "contains a backslash";
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    return "is not an absolute URL";
  }
  const scheme = url.protocol.slice(0, -1);
  if (!rule.schemes.includes(scheme)) return `uses a scheme that is not allowed (${rule.schemes.join(", ")} only)`;
  if (url.username !== "" || url.password !== "") return "carries credentials";
  if (url.hostname === "") return "has no host";
  for (const entry of rule.hosts) {
    if (entry.host.match(url.hostname) === null) continue;
    if (entry.port === null ? url.port === "" : url.port === entry.port) return null;
  }
  return "names a host or port that is not on the list";
}

export function checkDeny(value: string, pattern: RegExp): string | null {
  pattern.lastIndex = 0;
  return pattern.test(value) ? "matches a deny pattern" : null;
}
