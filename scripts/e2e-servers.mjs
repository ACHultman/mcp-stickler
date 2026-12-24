#!/usr/bin/env node
// Wrap real servers in read-only mode and drive them with the official SDK
// client. For each server, in each protocol era it speaks:
//
//   1. connect directly and list tools (the "before")
//   2. connect through mcp-stickler --read-only and list tools (the "after")
//   3. check the after is exactly the before minus tools without readOnlyHint: true
//   4. call every hidden tool through the proxy and require a refusal
//   5. call every read-only tool that needs no arguments, both ways, and
//      require the same answer
//
// Usage: node scripts/e2e-servers.mjs <servers.json>
//   servers.json: [{ "name", "command", "args", "env"?, "passEnv"?, "calls"? }]
//   calls: [{ "name", "arguments" }] extra read-only calls to compare.
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { Client } from "@modelcontextprotocol/client";
import { StdioClientTransport } from "@modelcontextprotocol/client/stdio";

const CLI = fileURLToPath(new URL("../dist/cli.js", import.meta.url));
const servers = JSON.parse(readFileSync(process.argv[2], "utf8"));
const quiet = { debug() {}, info() {}, warn() {}, error() {} };

async function connect(server, wrapped, mode) {
  const env = { ...server.env };
  const params = wrapped
    ? { command: process.execPath, args: [CLI, "--read-only", ...(server.passEnv?.length ? ["--pass-env", server.passEnv.join(",")] : []), "--", server.command, ...server.args], env }
    : { command: server.command, args: server.args, env };
  const client = new Client({ name: "mcp-stickler-e2e", version: "0.0.0" }, { versionNegotiation: { mode }, logger: quiet });
  await client.connect(new StdioClientTransport({ ...params, stderr: "ignore" }));
  return client;
}

async function listAll(client) {
  const tools = [];
  let cursor;
  do {
    const page = await client.listTools(cursor ? { cursor } : undefined);
    tools.push(...page.tools);
    cursor = page.nextCursor;
  } while (cursor);
  return tools;
}

async function attempt(client, name, args) {
  try {
    const result = await client.callTool({ name, arguments: args });
    return { ok: true, isError: result.isError === true, text: JSON.stringify(result.content ?? null).slice(0, 4000) };
  } catch (error) {
    return { ok: false, code: error?.code, message: String(error?.message ?? error) };
  }
}

function needsNoArguments(tool) {
  const required = tool.inputSchema?.required;
  return !Array.isArray(required) || required.length === 0;
}

let failures = 0;
const fail = (message) => {
  failures++;
  console.log(`    FAIL ${message}`);
};

for (const server of servers) {
  console.log(`\n${server.name}`);
  for (const [label, mode] of [["2026-07-28", { pin: "2026-07-28" }], ["2025 handshake", "legacy"]]) {
    let direct;
    try {
      direct = await connect(server, false, mode);
    } catch (error) {
      console.log(`  ${label}: server does not speak it (${String(error?.message ?? error).slice(0, 80)})`);
      continue;
    }
    const before = await listAll(direct);
    const proxied = await connect(server, true, mode);
    const after = await listAll(proxied);
    const readOnly = before.filter((tool) => tool.annotations?.readOnlyHint === true);
    const writers = before.filter((tool) => tool.annotations?.readOnlyHint !== true);
    console.log(`  ${label}: ${before.length} tools direct, ${after.length} through --read-only`);
    console.log(`    visible: ${after.map((tool) => tool.name).join(", ") || "(none)"}`);
    console.log(`    hidden:  ${writers.map((tool) => tool.name).join(", ") || "(none)"}`);
    if (JSON.stringify(after) !== JSON.stringify(readOnly)) fail("the proxied list is not exactly the read-only subset of the direct list");

    for (const tool of writers) {
      const outcome = await attempt(proxied, tool.name, {});
      if (outcome.ok || outcome.code !== -32602 || !/Refused by mcp-stickler policy/.test(outcome.message)) fail(`${tool.name} was not refused: ${JSON.stringify(outcome).slice(0, 200)}`);
    }
    if (writers.length > 0) console.log(`    refused: ${writers.length} of ${writers.length} hidden tools when called anyway`);

    const calls = [...readOnly.filter(needsNoArguments).map((tool) => ({ name: tool.name, arguments: {} })), ...(server.calls ?? [])];
    let same = 0;
    for (const call of calls) {
      const a = await attempt(direct, call.name, call.arguments);
      const b = await attempt(proxied, call.name, call.arguments);
      const stable = (outcome) => JSON.stringify(outcome).replace(/\d{4}-\d\d-\d\dT[\d:.]+Z?|\d+(\.\d+)? ?ms/g, "T");
      if (stable(a) === stable(b)) same++;
      else if (server.volatile?.includes(call.name) && a.ok === b.ok && a.isError === b.isError) same++;
      else fail(`${call.name} answered differently:\n      direct  ${stable(a).slice(0, 300)}\n      proxied ${stable(b).slice(0, 300)}`);
    }
    console.log(`    reads:   ${same} of ${calls.length} read-only calls gave the same answer both ways (${calls.map((call) => call.name).join(", ") || "none callable without arguments"})`);
    await direct.close();
    await proxied.close();
  }
}
console.log(failures === 0 ? "\nAll checks passed." : `\n${failures} check(s) failed.`);
process.exit(failures === 0 ? 0 : 1);
