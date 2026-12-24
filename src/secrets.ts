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
  pattern: RegExp;
}

const B = "(?<![A-Za-z0-9_-])";
const E = "(?![A-Za-z0-9_-])";

export const SECRET_FORMATS: readonly SecretFormat[] = [
  { id: "private-key", what: "PEM private key block", pattern: /-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----[\s\S]{0,20000}?-----END (?:[A-Z0-9]+ )*PRIVATE KEY-----/g },
  { id: "aws-access-key-id", what: "AWS access key ID (AKIA, ASIA)", pattern: new RegExp(`${B}(?:AKIA|ASIA)[A-Z0-9]{16}${E}`, "g") },
  { id: "github-token", what: "GitHub token (ghp_, gho_, ghu_, ghs_, ghr_)", pattern: new RegExp(`${B}gh[pousr]_[A-Za-z0-9]{36,255}${E}`, "g") },
  { id: "github-fine-grained-token", what: "GitHub fine-grained token (github_pat_)", pattern: new RegExp(`${B}github_pat_[A-Za-z0-9]{22}_[A-Za-z0-9]{59}${E}`, "g") },
  { id: "gitlab-token", what: "GitLab personal access token (glpat-)", pattern: new RegExp(`${B}glpat-[A-Za-z0-9_-]{20,}${E}`, "g") },
  { id: "slack-token", what: "Slack token (xoxb-, xoxp-, xoxa-, xoxr-, xoxs-)", pattern: new RegExp(`${B}xox[abprs]-[0-9]{8,}-[A-Za-z0-9-]{10,}${E}`, "g") },
  { id: "stripe-secret-key", what: "Stripe live secret or restricted key (sk_live_, rk_live_)", pattern: new RegExp(`${B}[sr]k_live_[A-Za-z0-9]{24,}${E}`, "g") },
  { id: "anthropic-api-key", what: "Anthropic API key (sk-ant-)", pattern: new RegExp(`${B}sk-ant-[a-z]+[0-9]{2}-[A-Za-z0-9_-]{80,}${E}`, "g") },
  { id: "openai-api-key", what: "OpenAI API key (sk-proj-, sk-svcacct-, sk-admin-, or the legacy T3BlbkFJ form)", pattern: new RegExp(`${B}sk-(?:(?:proj|svcacct|admin)-[A-Za-z0-9_-]{40,}|[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20})${E}`, "g") },
  { id: "google-api-key", what: "Google API key (AIza)", pattern: new RegExp(`${B}AIza[A-Za-z0-9_-]{35}${E}`, "g") },
  { id: "npm-token", what: "npm access token (npm_)", pattern: new RegExp(`${B}npm_[A-Za-z0-9]{36}${E}`, "g") },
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
  for (const format of SECRET_FORMATS) {
    format.pattern.lastIndex = 0;
    out = out.replace(format.pattern, () => {
      hits.set(format.id, (hits.get(format.id) ?? 0) + 1);
      return placeholder(format.id);
    });
  }
  return out;
}

export function containsSecret(text: string): boolean {
  if (text.length < 20 || !HINT.test(text)) return false;
  for (const format of SECRET_FORMATS) {
    format.pattern.lastIndex = 0;
    if (format.pattern.test(text)) {
      format.pattern.lastIndex = 0;
      return true;
    }
  }
  return false;
}
