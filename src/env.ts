/**
 * What of this process's environment the server inherits.
 * - `"default"`: a short fixed list, the same one the official SDK client
 *   passes. Tokens in your shell stay there.
 * - a list of names: the default, plus those variables.
 * - `"all"`: everything.
 */
export type InheritEnv = "default" | "all" | string[];

/** The SDK's `DEFAULT_INHERITED_ENV_VARS`, copied so this tool has no SDK dependency at run time. A test compares the two. */
export const DEFAULT_ENV_WINDOWS = ["APPDATA", "COMSPEC", "HOMEDRIVE", "HOMEPATH", "LOCALAPPDATA", "PATH", "PATHEXT", "PROCESSOR_ARCHITECTURE", "PROGRAMDATA", "PROGRAMFILES", "PROGRAMFILES(X86)", "PROGRAMW6432", "SYSTEMDRIVE", "SYSTEMROOT", "TEMP", "USERNAME", "USERPROFILE", "WINDIR"];
export const DEFAULT_ENV_POSIX = ["HOME", "LOGNAME", "PATH", "SHELL", "TERM", "USER"];

export function environmentFor(
  options: { inherit?: InheritEnv; set?: Record<string, string> },
  parent: NodeJS.ProcessEnv = process.env,
  platform: NodeJS.Platform = process.platform,
): Record<string, string> {
  const inherit = options.inherit ?? "default";
  const env: Record<string, string> = {};
  if (inherit === "all") {
    for (const [name, value] of Object.entries(parent)) if (value !== undefined) env[name] = value;
  } else {
    const windows = platform === "win32";
    // Windows variable names are case-insensitive; `Path` and `PATH` are one variable.
    const lookup = windows ? new Map(Object.keys(parent).map((name) => [name.toUpperCase(), name])) : null;
    const find = (wanted: string): string => (lookup ? (lookup.get(wanted.toUpperCase()) ?? wanted) : wanted);
    for (const wanted of windows ? DEFAULT_ENV_WINDOWS : DEFAULT_ENV_POSIX) {
      const name = find(wanted);
      const value = parent[name];
      // A value starting with "()" is an exported shell function; the SDK skips those too.
      if (value !== undefined && !value.startsWith("()")) env[name] = value;
    }
    for (const wanted of inherit === "default" ? [] : inherit) {
      const name = find(wanted);
      const value = parent[name];
      if (value !== undefined) env[name] = value;
    }
  }
  return { ...env, ...options.set };
}
