#!/usr/bin/env node
// Measure what the proxy costs. Three configurations against the same server:
// direct, proxied with no rules, and proxied with everything on (read-only,
// redaction, argument guard, audit log). Raw JSON-RPC over pipes; no SDK.
import { spawn } from "node:child_process";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const CLI = fileURLToPath(new URL("../dist/cli.js", import.meta.url));
const SERVER = fileURLToPath(new URL("./bench-server.mjs", import.meta.url));
const dir = mkdtempSync(path.join(tmpdir(), "stickler-bench-"));

const configs = {
  direct: [process.execPath, SERVER],
  "proxy, no rules": [process.execPath, CLI, "--", process.execPath, SERVER],
  "proxy, everything on": [process.execPath, CLI, "--read-only", "--redact-secrets", "--deny-arg-pattern", "DROP TABLE", "--log", path.join(dir, "audit.jsonl"), "--", process.execPath, SERVER],
};

function open(command) {
  const child = spawn(command[0], command.slice(1), { stdio: ["pipe", "pipe", "ignore"] });
  const waiting = new Map();
  let chunks = [];
  child.stdout.on("data", (chunk) => {
    let start = 0;
    for (let newline = chunk.indexOf(10, start); newline >= 0; newline = chunk.indexOf(10, start)) {
      chunks.push(chunk.subarray(start, newline));
      const line = chunks.length === 1 ? chunks[0] : Buffer.concat(chunks);
      chunks = [];
      start = newline + 1;
      // The id is near one end of the line; find it without parsing megabytes.
      const head = line.subarray(0, 64).toString();
      const tail = line.subarray(Math.max(0, line.length - 64)).toString();
      const match = /"id":(\d+)/.exec(head) ?? /"id":(\d+)/.exec(tail);
      const resolve = waiting.get(Number(match?.[1]));
      waiting.delete(Number(match?.[1]));
      resolve?.(line.length);
    }
    if (start < chunk.length) chunks.push(chunk.subarray(start));
  });
  let nextId = 1;
  const request = (method, params) =>
    new Promise((resolve) => {
      const id = nextId++;
      waiting.set(id, resolve);
      child.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", id, method, params })}\n`);
    });
  return { request, close: () => child.stdin.end() };
}

const quantile = (sorted, q) => sorted[Math.min(sorted.length - 1, Math.floor(sorted.length * q))];

async function latency(command, count) {
  const wire = open(command);
  await wire.request("initialize", { protocolVersion: "2025-11-25", capabilities: {}, clientInfo: { name: "bench", version: "0" } });
  await wire.request("tools/list", {});
  for (let index = 0; index < 500; index++) await wire.request("tools/call", { name: "read_note", arguments: { id: "warm" } });
  const samples = [];
  for (let index = 0; index < count; index++) {
    const started = performance.now();
    await wire.request("tools/call", { name: "read_note", arguments: { id: String(index) } });
    samples.push(performance.now() - started);
  }
  wire.close();
  samples.sort((a, b) => a - b);
  return { p50: quantile(samples, 0.5), p95: quantile(samples, 0.95), p99: quantile(samples, 0.99) };
}

async function throughput(command, name, args, rounds) {
  const wire = open(command);
  await wire.request("initialize", { protocolVersion: "2025-11-25", capabilities: {}, clientInfo: { name: "bench", version: "0" } });
  await wire.request("tools/list", {});
  await wire.request("tools/call", { name, arguments: args });
  let bytes = 0;
  const started = performance.now();
  for (let index = 0; index < rounds; index++) bytes += await wire.request("tools/call", { name, arguments: args });
  const seconds = (performance.now() - started) / 1000;
  wire.close();
  return { mb: bytes / rounds / 1e6, mbPerSecond: bytes / 1e6 / seconds, msEach: (seconds * 1000) / rounds };
}

const micro = (ms) => `${(ms * 1000).toFixed(0)} µs`;
console.log(`node ${process.version}, ${process.platform} ${process.arch}\n`);
console.log("Round trip of a small tools/call (5000 sequential calls after warm-up)");
const base = {};
for (const [name, command] of Object.entries(configs)) {
  const result = await latency(command, 5000);
  base[name] = result;
  const added = name === "direct" ? "" : `   added at p50: ${micro(result.p50 - base.direct.p50)}`;
  console.log(`  ${name.padEnd(22)} p50 ${micro(result.p50).padStart(8)}  p95 ${micro(result.p95).padStart(8)}  p99 ${micro(result.p99).padStart(8)}${added}`);
}

for (const [label, name, args, rounds] of [
  ["1 MB text result", "big", { bytes: 1_000_000 }, 60],
  ["16 MB text result", "big", { bytes: 16_000_000 }, 10],
  ["2.6 MB table of numbers (50,000 rows)", "table", { rows: 50_000 }, 15],
]) {
  console.log(`\n${label}`);
  for (const [config, command] of Object.entries(configs)) {
    const result = await throughput(command, name, args, rounds);
    console.log(`  ${config.padEnd(22)} ${result.msEach.toFixed(1).padStart(7)} ms each  ${result.mbPerSecond.toFixed(0).padStart(5)} MB/s`);
  }
}
