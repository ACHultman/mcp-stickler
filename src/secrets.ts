/**
 * Secret formats with a fixed, recognisable shape. Each one has a vendor
 * prefix and a length, which is what keeps false positives rare.
 *
 * Deliberately absent: AWS secret access keys, JWTs, generic "password=" and
 * high-entropy heuristics. They either have no shape or have honest uses, and a
 * redactor that fires on ordinary text gets turned off.
 */
export interface SecretFormat {
  id: string;
  what: string;
  /** Absent for the one format that is found by scanning rather than by pattern. */
  pattern?: RegExp;
}

/**
 * Only the two formats whose prefix is plain upper-case letters need something
 * before them to not be a letter. The others have a prefix no ordinary word
 * ends with, and requiring a boundary there missed the commonest accidents:
 * a token straight after an ANSI colour code, a literal `\\n`, or `%3D`.
 */
const B = "(?<![A-Za-z0-9])";
const E = "(?![A-Za-z0-9_-])";

const KEY_HEADER = /-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----/g;
const KEY_FOOTER = /-----END (?:[A-Z0-9]+ )*PRIVATE KEY-----/y;
const KEY_MAX = 20_000;

/**
 * PEM private key blocks, as [start, end) pairs. Written as a scan, not one
 * regular expression: a pattern with a lazy window re-reads the window after
 * every header, and a server can send a megabyte of headers.
 */
export function privateKeyBlocks(text: string): [number, number][] {
  const blocks: [number, number][] = [];
  KEY_HEADER.lastIndex = 0;
  let footerAt = -1;
  for (let header = KEY_HEADER.exec(text); header !== null; header = KEY_HEADER.exec(text)) {
    const bodyStart = header.index + header[0].length;
    // Candidate footers are tried in order, and the search never goes back over text it has covered.
    if (footerAt < bodyStart) footerAt = text.indexOf("-----END ", bodyStart);
    while (footerAt !== -1 && footerAt - bodyStart <= KEY_MAX) {
      KEY_FOOTER.lastIndex = footerAt;
      const footer = KEY_FOOTER.exec(text);
      if (footer) {
        blocks.push([header.index, footerAt + footer[0].length]);
        KEY_HEADER.lastIndex = footerAt + footer[0].length;
        break;
      }
      footerAt = text.indexOf("-----END ", footerAt + 1);
    }
    if (footerAt === -1) break;
  }
  return blocks;
}

export const SECRET_FORMATS: readonly SecretFormat[] = [
  { id: "private-key", what: "PEM private key block" },
  { id: "aws-access-key-id", what: "AWS access key ID (AKIA, ASIA)", pattern: new RegExp(`${B}(?:AKIA|ASIA)[A-Z0-9]{16}${E}`, "g") },
  { id: "github-token", what: "GitHub token (ghp_, gho_, ghu_, ghs_, ghr_)", pattern: new RegExp(`gh[pousr]_[A-Za-z0-9]{36,255}${E}`, "g") },
  { id: "github-fine-grained-token", what: "GitHub fine-grained token (github_pat_)", pattern: new RegExp(`github_pat_[A-Za-z0-9]{22}_[A-Za-z0-9]{59}${E}`, "g") },
  { id: "gitlab-token", what: "GitLab personal access token (glpat-)", pattern: new RegExp(`glpat-[A-Za-z0-9_-]{20,}${E}`, "g") },
  { id: "slack-token", what: "Slack token (xoxb-, xoxp-, xoxa-, xoxr-, xoxs-)", pattern: new RegExp(`xox[abprs]-[0-9]{8,}-[A-Za-z0-9-]{10,}${E}`, "g") },
  { id: "stripe-secret-key", what: "Stripe live secret or restricted key (sk_live_, rk_live_)", pattern: new RegExp(`[sr]k_live_[A-Za-z0-9]{24,}${E}`, "g") },
  { id: "anthropic-api-key", what: "Anthropic API key (sk-ant-)", pattern: new RegExp(`sk-ant-[a-z]+[0-9]{2}-[A-Za-z0-9_-]{80,}${E}`, "g") },
  { id: "openai-api-key", what: "OpenAI API key (sk-proj-, sk-svcacct-, sk-admin-, or the legacy T3BlbkFJ form)", pattern: new RegExp(`sk-(?:(?:proj|svcacct|admin)-[A-Za-z0-9_-]{40,}|[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20})${E}`, "g") },
  { id: "google-api-key", what: "Google API key (AIza)", pattern: new RegExp(`${B}AIza[A-Za-z0-9_-]{35}${E}`, "g") },
  { id: "npm-token", what: "npm access token (npm_)", pattern: new RegExp(`npm_[A-Za-z0-9]{36}${E}`, "g") },
];

/** Cheap test before running eleven patterns: every format contains one of these. */
const HINT = /PRIVATE KEY-----|AKIA|ASIA|gh[pousr]_|github_pat_|glpat-|xox[abprs]-|[sr]k_live_|sk-|AIza|npm_/;

export interface Redaction {
  text: string;
  /** Format id to number of replacements. */
  hits: Map<string, number>;
}

export function placeholder(id: string): string {
  return `[redacted:${id}]`;
}

/** Replace every match of every format. Returns the same string when nothing matched. */
export function redactText(text: string, hits: Map<string, number>): string {
  if (text.length < 20 || !HINT.test(text)) return text;
  let out = text;
  const blocks = privateKeyBlocks(text);
  if (blocks.length > 0) {
    let rebuilt = "";
    let from = 0;
    for (const [start, end] of blocks) {
      rebuilt += text.slice(from, start) + placeholder("private-key");
      from = end;
    }
    out = rebuilt + text.slice(from);
    hits.set("private-key", (hits.get("private-key") ?? 0) + blocks.length);
  }
  for (const format of SECRET_FORMATS) {
    const pattern = format.pattern;
    if (!pattern) continue;
    pattern.lastIndex = 0;
    out = out.replace(pattern, () => {
      hits.set(format.id, (hits.get(format.id) ?? 0) + 1);
      return placeholder(format.id);
    });
  }
  return out;
}

export function containsSecret(text: string): boolean {
  if (text.length < 20 || !HINT.test(text)) return false;
  if (privateKeyBlocks(text).length > 0) return true;
  for (const format of SECRET_FORMATS) {
    const pattern = format.pattern;
    if (!pattern) continue;
    pattern.lastIndex = 0;
    if (pattern.test(text)) {
      pattern.lastIndex = 0;
      return true;
    }
  }
  return false;
}
