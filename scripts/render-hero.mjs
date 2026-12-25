// Redraws the picture at the top of the README from a real report.
//
//   npm run build && npm run hero
//
// It runs the built CLI's `report --read-only` against the official filesystem
// reference server, the same dry run the README quotes, with an empty
// temporary directory as the server's root. The text is what the CLI printed
// to stdout. What is cut is marked with a "..." line: the tools after the
// first six, and everything between the tool list and the closing warning
// (resources, prompts and "Also in force"). Long lines are wrapped to the
// width of the picture. The colours are added here, since the report has
// none: the command is bold, "visible" is green, "hidden" is amber, and the
// definition hashes are grey.
//
// Not checked in CI. The report needs the network (npx fetches the server).
// Run it by hand when the report format changes, look at the result, and
// commit it.
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

import { BLANK, ELLIPSIS, prompt, styled, writeHero } from "./lib/terminal-svg.mjs";

const cli = fileURLToPath(new URL("../dist/cli.js", import.meta.url));
const args = ["report", "--read-only", "--", "npx", "-y", "@modelcontextprotocol/server-filesystem@2.5.0", "project"];
const SHOWN = 6;

const scratch = mkdtempSync(join(tmpdir(), "stickler-hero-"));
let run;
try {
  mkdirSync(join(scratch, "project"));
  run = spawnSync(process.execPath, [cli, ...args], { cwd: scratch, encoding: "utf8" });
} finally {
  rmSync(scratch, { recursive: true, force: true, maxRetries: 3 });
}
if (run.status !== 0) {
  console.error(run.stderr || run.stdout);
  process.exit(1);
}

// Blank lines separate the header, each list, "Also in force" and the warning.
const sections = run.stdout.trimEnd().split("\n\n").map((section) => section.split("\n"));
const section = (start) => {
  const found = sections.find(([first]) => first.startsWith(start));
  if (!found) throw new Error(`the report has no "${start}" section`);
  return found;
};
const header = sections[0];
const tools = section("Tools:");
const warning = section("Read this before");
const counts = /^Tools: (\d+) visible, (\d+) hidden$/.exec(tools[0]);
if (!counts) throw new Error(`unexpected tools line: ${tools[0]}`);

const RULES = [
  { re: /^ {2}(visible) /, color: "green" },
  { re: /^ {2}(hidden) /, color: "yellow" },
  { re: / ([0-9a-f]{12})$/, color: "muted" },
];
const body = (lines) => lines.map((line) => styled(line, RULES));

const ok = await writeHero({
  dir: fileURLToPath(new URL("../.github/readme", import.meta.url)),
  title: "mcp-stickler",
  label: `Terminal output of mcp-stickler report in read-only mode, run against the official filesystem reference server: ${counts[1]} tools visible and ${counts[2]} hidden. Each visible tool is listed with its readOnlyHint, the size of its definition and a hash of it. Each hidden tool is listed with the reason. The output ends with the warning that read-only mode goes by the server's own claim and that this is a filter on MCP messages, not a sandbox.`,
  build: () => [
    prompt("$", "mcp-stickler", args.join(" ")),
    ...body(header),
    BLANK,
    ...body(tools.slice(0, 1 + SHOWN)),
    ...(tools.length > 1 + SHOWN ? [ELLIPSIS] : []),
    BLANK,
    ...body(warning),
  ],
});
process.exit(ok ? 0 : 1);
