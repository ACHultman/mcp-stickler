import { readFileSync } from "node:fs";
import path from "node:path";
import { Client } from "@modelcontextprotocol/client";
import { StdioClientTransport } from "@modelcontextprotocol/client/stdio";
import { describe, expect, it } from "vitest";
import { VERSION } from "../src/version.js";
import { CLI, FIXTURE, readJsonl, tempDir } from "./helpers.js";

/**
 * The official client, both ways it can open a session, through the proxy to
 * the fixture. The raw-wire tests say what bytes move; these say a real client
 * is content with them.
 */
const silent = { debug: () => undefined, info: () => undefined, warn: () => undefined, error: () => undefined };

async function connect(mode: "legacy" | "auto" | { pin: string }, flags: string[]): Promise<{ client: Client; calls: () => Record<string, unknown>[] }> {
  const callsFile = path.join(tempDir(), "calls.jsonl");
  const client = new Client({ name: "sdk-test", version: "1.0.0" }, { versionNegotiation: { mode }, logger: silent });
  const transport = new StdioClientTransport({
    command: process.execPath,
    args: [CLI, ...flags, "--env", `FIXTURE_CALLS=${callsFile}`, "--", process.execPath, FIXTURE],
    stderr: "ignore",
  });
  await client.connect(transport);
  return { client, calls: () => readJsonl(callsFile) };
}

describe("the official SDK client through the proxy", () => {
  for (const [label, mode] of [["2025 handshake", "legacy"], ["2026-07-28, pinned", { pin: "2026-07-28" }], ["auto negotiation", "auto"]] as const) {
    it(`${label}: read-only list, a read that works, a write that is refused`, async () => {
      const { client, calls } = await connect(mode, ["--read-only"]);
      try {
        const { tools } = await client.listTools();
        const names = tools.map((tool) => tool.name);
        expect(names).toContain("read_note");
        expect(names).not.toContain("write_note");
        expect(names).not.toContain("delete_all");
        expect(tools.every((tool) => tool.annotations?.readOnlyHint === true)).toBe(true);

        const read = await client.callTool({ name: "read_note", arguments: { id: "42" } });
        expect(read.content).toEqual([{ type: "text", text: "note 42" }]);

        await expect(client.callTool({ name: "write_note", arguments: { id: "1", text: "x" } })).rejects.toMatchObject({ code: -32602, message: expect.stringMatching(/Refused by mcp-stickler policy/) as unknown });
        expect(calls().filter((entry) => entry["kind"] === "side-effect")).toEqual([]);
        expect(calls().filter((entry) => entry["kind"] === "call").map((entry) => entry["name"])).toEqual(["read_note"]);
      } finally {
        await client.close();
      }
    });
  }

  it("progress and results arrive through the SDK's own plumbing", async () => {
    const { client } = await connect("legacy", ["--read-only", "--redact-secrets"]);
    try {
      const seen: number[] = [];
      const slow = await client.callTool({ name: "slow", arguments: { ms: 80 } }, { onprogress: (progress) => seen.push(progress.progress) });
      expect(slow.content).toEqual([{ type: "text", text: "finished" }]);
      expect(seen).toEqual([1, 2, 3, 4]);
      const leak = await client.callTool({ name: "leak", arguments: {} });
      expect(JSON.stringify(leak)).toContain("[redacted:github-token]");
      const resources = await client.listResources();
      expect(resources.resources.map((resource) => resource.uri)).toEqual(["note://public/1", "note://secret/1"]);
    } finally {
      await client.close();
    }
  });
});

describe("version", () => {
  it("is the one in package.json", () => {
    const pkg = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8")) as { version: string };
    expect(VERSION).toBe(pkg.version);
  });
});
