// Draws lines of text as a terminal window, in SVG, for the picture at the top
// of the README. The same file sits in each of my tool repositories so the six
// pictures look like one person made them.
//
// What it is careful about:
//   - No <style>, no fonts, no scripts, no links. GitHub serves a repository's
//     SVG as an image with a locked-down content security policy, and an SVG
//     shown through <img> cannot fetch anything anyway. Everything is a
//     presentation attribute.
//   - System monospace fonts differ in width. Every run of text is placed at
//     its own column and given a textLength, so columns line up whether the
//     reader has SF Mono, Menlo, Consolas or DejaVu.
//   - Runs never start, end or double up on spaces, so nothing depends on how
//     a renderer treats whitespace.
//   - Every text colour is checked against its background for WCAG AA (4.5:1)
//     when this module loads. A palette edit that fails the check throws.
//   - The output is a pure function of its input: one line of SVG per line of
//     terminal, stable order, no ids, no timestamps.

import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";

export const WIDE = 100;
export const NARROW = 56;

const FONT = 'ui-monospace, SFMono-Regular, "SF Mono", Menlo, Consolas, "Liberation Mono", "DejaVu Sans Mono", monospace';
const FONT_SIZE = 13;
const CELL = 7.8; // one column, in px: 0.6 em, which is what the fonts above are within a few percent of
const LINE = 20;
const BAR = 34;
const PAD_Y = 16;

/** Colour names a span may use. `fg` is the default. */
export const THEMES = {
  light: {
    bg: "#ffffff",
    bar: "#f6f8fa",
    border: "#d1d9e0",
    dot: "#c8d1da",
    fg: "#1f2328",
    muted: "#59636e",
    red: "#cf222e",
    yellow: "#9a6700",
    green: "#1a7f37",
    cyan: "#1b7c83",
    blue: "#0969da",
  },
  dark: {
    bg: "#0d1117",
    bar: "#151b23",
    border: "#3d444d",
    dot: "#3d444d",
    fg: "#f0f6fc",
    muted: "#9198a1",
    red: "#ff7b72",
    yellow: "#d29922",
    green: "#3fb950",
    cyan: "#39c5cf",
    blue: "#4493f8",
  },
};
const TEXT_COLOURS = ["fg", "muted", "red", "yellow", "green", "cyan", "blue"];

function luminance(hex) {
  const channel = (i) => {
    const v = parseInt(hex.slice(1 + i * 2, 3 + i * 2), 16) / 255;
    return v <= 0.04045 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4;
  };
  return 0.2126 * channel(0) + 0.7152 * channel(1) + 0.0722 * channel(2);
}

/** WCAG 2 contrast ratio between two #rrggbb colours. */
export function contrast(a, b) {
  const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x);
  return (hi + 0.05) / (lo + 0.05);
}

for (const [name, theme] of Object.entries(THEMES)) {
  for (const colour of TEXT_COLOURS) {
    const ratio = contrast(theme[colour], theme.bg);
    if (ratio < 4.5) throw new Error(`${name}.${colour} is ${ratio.toFixed(2)}:1 on the background; WCAG AA needs 4.5:1`);
  }
  const title = contrast(theme.muted, theme.bar);
  if (title < 4.5) throw new Error(`${name}: the title is ${title.toFixed(2)}:1 on the bar; WCAG AA needs 4.5:1`);
}

// ---------------------------------------------------------------------------
// Lines. A line is an array of spans: { text, color?, bold? }.

/** A line that marks where output was cut. */
export const ELLIPSIS = [{ text: "...", color: "muted" }];
export const BLANK = [];

const textOf = (line) => line.map((span) => span.text).join("");

/** Plain text to a line, with optional highlights: [{ re, color?, bold? }]. Later rules win. */
export function styled(text, rules = []) {
  const chars = Array.from(text);
  const styles = chars.map(() => ({}));
  // Offsets from a RegExp are in UTF-16 units; map them to code points.
  const index = [];
  chars.forEach((ch, i) => {
    for (let k = 0; k < ch.length; k++) index.push(i);
  });
  index.push(chars.length);
  for (const { re, color, bold } of rules) {
    const global = new RegExp(re.source, re.flags.includes("g") ? re.flags : `${re.flags}g`);
    for (const match of text.matchAll(global)) {
      // A rule with a capture group styles the group, not the whole match.
      const piece = match[1] ?? match[0];
      const at = match.index + match[0].indexOf(piece);
      for (let i = index[at]; i < index[at + piece.length]; i++) styles[i] = { color, bold };
    }
  }
  return collect(chars.map((ch, i) => ({ ch, ...styles[i] })));
}

function collect(cells) {
  const line = [];
  for (const { ch, color, bold } of cells) {
    const last = line.at(-1);
    if (last && last.color === color && last.bold === bold) last.text += ch;
    else line.push({ text: ch, color, bold });
  }
  return line;
}

/** A prompt line: `> tool {"args":1}` or `$ command`. The command is bold, the rest muted. */
export function prompt(sigil, command, rest = "") {
  return [
    { text: `${sigil} `, color: "muted" },
    { text: command, bold: true },
    ...(rest ? [{ text: ` ${rest}`, color: "muted" }] : []),
  ];
}

const SGR = { 31: "red", 32: "green", 33: "yellow", 34: "blue", 36: "cyan", 90: "muted" };

/** Text with ANSI colour codes, as a program prints it to a terminal, to lines. */
export function fromAnsi(text) {
  return text.split("\n").map((raw) => {
    const line = [];
    let color;
    let bold = false;
    // eslint-disable-next-line no-control-regex
    for (const part of raw.split(/(\u001b\[[0-9;]*m)/)) {
      // eslint-disable-next-line no-control-regex
      const code = /^\u001b\[([0-9;]*)m$/.exec(part);
      if (!code) {
        if (part) line.push({ text: part, color, bold });
        continue;
      }
      for (const n of code[1].split(";").map(Number)) {
        if (n === 0) [color, bold] = [undefined, false];
        else if (n === 1) bold = true;
        else if (n === 2) color = "muted";
        else if (SGR[n]) color = SGR[n];
      }
    }
    return line;
  });
}

const BULLET = /^ *(?:[-*>$]|\d+\.|why|fix|ref) +/;
const GAP = /\S( {2,})(?=\S)/g;

/** Where a wrapped line's continuation should start. */
function hangOf(text, cols) {
  let hang = /^ */.exec(text)[0].length;
  // "- item", "1. item", "> call", "$ command", and mcp-pedant's "why  ...".
  const bullet = BULLET.exec(text);
  if (bullet) hang = bullet[0].length;
  // A label column: "Spotify (Normal)      Turned down ...". Only when it is not most of the line.
  for (const gap of text.matchAll(GAP)) {
    const end = gap.index + gap[0].length;
    if (end <= cols * 0.3 && end > hang) hang = end;
  }
  return hang;
}

/** Greedy wrap of styled cells; continuation lines start at column `hang`. */
function flow(cells, cols, hang) {
  const indent = hang > 0 ? [{ ch: " ".repeat(hang) }] : [];
  const out = [];
  let start = 0;
  while (start < cells.length) {
    const first = start === 0;
    const room = first ? cols : cols - hang;
    let end = cells.length;
    let next = end;
    if (cells.length - start > room) {
      // Break at a space, or failing that after a comma, which is where compact JSON can give.
      let at = start + room;
      while (at > start && cells[at].ch !== " " && cells[at - 1].ch !== ",") at -= 1;
      // Nowhere to break, or only the indent: break mid-word. URLs do this.
      if (at <= start + (first ? hang : 0)) [end, next] = [start + room, start + room];
      else {
        end = at;
        next = at;
        while (next < cells.length && cells[next].ch === " ") next += 1;
      }
    }
    out.push(collect([...(first ? [] : indent), ...cells.slice(start, end)]));
    start = next;
  }
  return out;
}

/**
 * Word-wrap one line to `cols`, the way a terminal that reflows would, keeping
 * styles. Only whitespace changes: continuation lines hang under the text they
 * continue, and where a label column is too deep to hang under ("Spotify
 * (Normal)            Turned down ..." at phone width) the label gets its own
 * line and the rest follows, indented.
 */
export function wrap(line, cols) {
  const cells = line.flatMap((span) => Array.from(span.text, (ch) => ({ ch, color: span.color, bold: span.bold })));
  if (cells.length <= cols) return [line];
  const text = textOf(line);
  const gap = [...text.matchAll(GAP)][0];
  if (gap && !BULLET.test(text) && gap.index + gap[0].length > cols * 0.3) {
    const lead = /^ */.exec(text)[0].length + 2;
    const rest = [...Array.from({ length: lead }, () => ({ ch: " " })), ...cells.slice(gap.index + gap[0].length)];
    return [...flow(cells.slice(0, gap.index + 1), cols, lead), ...flow(rest, cols, lead)];
  }
  return flow(cells, cols, hangOf(text, cols));
}

// ---------------------------------------------------------------------------
// SVG.

const escape = (text) => text.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;");
const attr = (text) => escape(text).replaceAll('"', "&quot;");
const num = (n) => String(Math.round(n * 100) / 100);

/** One terminal line as positioned <text> runs. */
function runs(line, y, theme, padX) {
  const out = [];
  let col = 0;
  for (const span of line) {
    // Split on runs of two or more spaces, and drop spaces at either end: position does that work.
    for (const piece of span.text.split(/( {2,})/)) {
      const chars = Array.from(piece);
      const lead = chars.findIndex((ch) => ch !== " ");
      if (lead !== -1) {
        const body = chars.slice(lead, chars.findLastIndex((ch) => ch !== " ") + 1);
        const fill = span.color && span.color !== "fg" ? ` fill="${theme[span.color]}"` : "";
        const weight = span.bold ? ' font-weight="bold"' : "";
        const length = body.length > 1 ? ` textLength="${num(body.length * CELL)}"` : "";
        out.push(`<text x="${num(padX + (col + lead) * CELL)}" y="${y}"${length}${fill}${weight}>${escape(body.join(""))}</text>`);
      }
      col += chars.length;
    }
  }
  return out.join("");
}

/**
 * @param {{ title: string, label: string, lines: object[][], cols: number, theme: "light" | "dark" }} options
 * `lines` are already wrapped. `label` is the accessible name: say what the picture shows.
 */
export function renderSvg({ title, label, lines, cols, theme: themeName }) {
  const theme = THEMES[themeName];
  const padX = cols <= NARROW ? 16 : 28;
  const width = Math.ceil(cols * CELL + padX * 2);
  const height = BAR + PAD_Y * 2 + lines.length * LINE;
  const out = [];
  out.push(`<svg xmlns="http://www.w3.org/2000/svg" width="${width}" height="${height}" viewBox="0 0 ${width} ${height}" role="img" aria-label="${attr(label)}">`);
  out.push(`<title>${escape(label)}</title>`);
  out.push(`<rect x="0.5" y="0.5" width="${width - 1}" height="${height - 1}" rx="8" fill="${theme.bg}" stroke="${theme.border}"/>`);
  out.push(`<path d="M1 ${BAR}V8.5a7.5 7.5 0 0 1 7.5-7.5h${width - 17}a7.5 7.5 0 0 1 7.5 7.5V${BAR}z" fill="${theme.bar}"/>`);
  out.push(`<path d="M1 ${BAR + 0.5}h${width - 2}" stroke="${theme.border}"/>`);
  out.push([0, 1, 2].map((i) => `<circle cx="${padX + 4 + i * 18}" cy="${BAR / 2 + 0.5}" r="5" fill="${theme.dot}"/>`).join(""));
  out.push(`<g font-family='${FONT}' font-size="${FONT_SIZE}" fill="${theme.fg}">`);
  out.push(`<text x="${num(width / 2)}" y="${BAR / 2 + 5}" text-anchor="middle" font-size="12" fill="${theme.muted}">${escape(title)}</text>`);
  lines.forEach((line, i) => {
    // The baseline: centre a 13 px font in a 20 px line.
    const y = BAR + PAD_Y + i * LINE + 14;
    const row = runs(line, y, theme, padX);
    if (row) out.push(row);
  });
  out.push("</g>");
  out.push("</svg>");
  return `${out.join("\n")}\n`;
}

/**
 * Writes hero-{light,dark}.svg at 100 columns and hero-{light,dark}-narrow.svg at
 * 56, for phones. `build(cols)` returns unwrapped lines; it is called once per
 * width so a tool that wraps its own output can be asked for the right width.
 *
 * With `check: true` nothing is written: it reports which files differ and
 * returns false if any do.
 */
export async function writeHero({ dir, title, label, build, check = false }) {
  const stale = [];
  mkdirSync(dir, { recursive: true });
  for (const [suffix, cols] of [["", WIDE], ["-narrow", NARROW]]) {
    const lines = (await build(cols)).flatMap((line) => wrap(line, cols));
    for (const theme of ["light", "dark"]) {
      const file = join(dir, `hero-${theme}${suffix}.svg`);
      const svg = renderSvg({ title, label, lines, cols, theme });
      if (!check) writeFileSync(file, svg);
      else if (current(file) !== svg) stale.push(file);
    }
  }
  if (check) {
    for (const file of stale) console.error(`out of date: ${file}`);
    console.log(stale.length === 0 ? "The README picture matches what the tool prints." : "Run `npm run hero` and commit the result.");
  }
  return stale.length === 0;
}

function current(file) {
  try {
    // A checkout on Windows may have rewritten the line endings.
    return readFileSync(file, "utf8").replaceAll("\r\n", "\n");
  } catch {
    return null;
  }
}

/** Splits a transcript into the blocks that start with `> ` lines, keyed by that line. */
export function blocks(transcript, isHead = (line) => line.startsWith("> ")) {
  const found = [];
  for (const line of transcript.replaceAll("\r\n", "\n").split("\n")) {
    if (isHead(line)) found.push({ head: line, body: [] });
    else if (found.length > 0) found.at(-1).body.push(line);
  }
  for (const block of found) while (block.body.length > 0 && block.body.at(-1).trim() === "") block.body.pop();
  return found;
}
