/**
 * The only pattern language in the policy for names: `*` is any run of
 * characters (including none, including `/`), `?` is exactly one. Everything
 * else is literal. Matching is case-sensitive and covers the whole string.
 */
export function globToRegExp(glob: string, flags = "u"): RegExp {
  let source = "^";
  for (const char of glob) {
    if (char === "*") source += "[\\s\\S]*";
    else if (char === "?") source += "[\\s\\S]";
    else source += char.replace(/[\\^$.*+?()[\]{}|/]/g, "\\$&");
  }
  return new RegExp(`${source}$`, flags);
}

export class GlobSet {
  private readonly patterns: { glob: string; regex: RegExp; loose: RegExp }[];

  constructor(globs: readonly string[]) {
    this.patterns = globs.map((glob) => ({ glob, regex: globToRegExp(glob), loose: globToRegExp(glob, "iu") }));
  }

  get size(): number {
    return this.patterns.length;
  }

  /** The first glob that matches, or null. */
  match(text: string): string | null {
    for (const pattern of this.patterns) if (pattern.regex.test(text)) return pattern.glob;
    return null;
  }

  /** The first glob that matches ignoring case, or null. For deny lists, where matching too much is the safe mistake. */
  matchIgnoringCase(text: string): string | null {
    for (const pattern of this.patterns) if (pattern.loose.test(text)) return pattern.glob;
    return null;
  }
}
