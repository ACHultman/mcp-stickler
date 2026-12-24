#!/usr/bin/env node
// The smallest server that can answer the benchmark: echo a note, return a
// string of N bytes, return a table of N numeric rows.
let buffer = "";
const tools = ["read_note", "big", "table"].map((name) => ({ name, inputSchema: { type: "object" }, annotations: { readOnlyHint: true } }));
process.stdin.setEncoding("utf8");
process.stdin.on("data", (chunk) => {
  buffer += chunk;
  for (let newline = buffer.indexOf("\n"); newline >= 0; newline = buffer.indexOf("\n")) {
    const line = buffer.slice(0, newline);
    buffer = buffer.slice(newline + 1);
    if (line.length === 0) continue;
    const { id, method, params } = JSON.parse(line);
    if (id === undefined) continue;
    let result = {};
    if (method === "initialize") result = { protocolVersion: "2025-11-25", capabilities: { tools: {} }, serverInfo: { name: "bench", version: "0" } };
    else if (method === "tools/list") result = { tools };
    else if (method === "tools/call") {
      const args = params.arguments ?? {};
      if (params.name === "big") result = { content: [{ type: "text", text: "x".repeat(args.bytes) }] };
      else if (params.name === "table") result = { content: [], structuredContent: { rows: Array.from({ length: args.rows }, (_, index) => ({ id: index, value: index / 3, label: `row ${index}` })) } };
      else result = { content: [{ type: "text", text: `note ${args.id}` }] };
    }
    process.stdout.write(`${JSON.stringify({ jsonrpc: "2.0", id, result })}\n`);
  }
});
process.stdin.on("end", () => process.exit(0));
