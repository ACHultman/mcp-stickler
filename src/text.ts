/**
 * Characters that have no honest use in a tool name, description or schema and
 * that hide or reorder text for a human reading it:
 *
 * - C0 controls other than tab, line feed and carriage return (includes ESC,
 *   which starts terminal escape sequences), DEL, and the C1 controls
 * - bidirectional controls: U+202A to U+202E, U+2066 to U+2069, and the marks
 *   U+200E, U+200F, U+061C
 * - the Unicode Tags block, U+E0000 to U+E007F ("ASCII smuggling")
 * - zero-width space U+200B, word joiner U+2060, and U+FEFF
 * - line and paragraph separators U+2028, U+2029
 * - interlinear annotation controls U+FFF9 to U+FFFB
 * - lone surrogates
 *
 * Not on the list: zero-width joiner and non-joiner (U+200D, U+200C) and
 * variation selectors. Emoji and several scripts need them.
 */
// eslint-disable-next-line no-control-regex -- control characters are the point
const HIDDEN = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f\u061c\u200b\u200e\u200f\u2028\u2029\u202a-\u202e\u2060\u2066-\u2069\ufeff\ufff9-\ufffb]|[\u{e0000}-\u{e007f}]|\p{Surrogate}/u;

export function hasHiddenText(text: string): boolean {
  return HIDDEN.test(text);
}

/** The first hidden character, as `U+XXXX`, for a report line. */
export function firstHiddenChar(text: string): string | null {
  const match = HIDDEN.exec(text);
  if (!match) return null;
  const code = match[0].codePointAt(0) ?? 0;
  return `U+${code.toString(16).toUpperCase().padStart(4, "0")}`;
}

/** Make untrusted text safe to print on a terminal: control and hidden characters become visible escapes. */
export function printable(text: string, max = 200): string {
  let out = "";
  for (const char of text) {
    const code = char.codePointAt(0) ?? 0;
    if (char === "\n") out += "\\n";
    else if (char === "\t") out += "\\t";
    else if (char === "\r") out += "\\r";
    else if (HIDDEN.test(char)) out += `\\u{${code.toString(16)}}`;
    else out += char;
    if (out.length >= max) return `${out.slice(0, max)}…`;
  }
  return out;
}
