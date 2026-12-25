import { spawnSync } from "node:child_process";
import { mkdirSync, statSync, writeFileSync, existsSync } from "node:fs";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { CLI, FIXTURE, legacyHandshake, MODERN_META, readJsonl, sleep, startProxy, tempDir, type Json, type Session } from "./helpers.js";

const open: Session[] = [];
function proxy(...args: Parameters<typeof startProxy>): Session {
  const session = startProxy(...args);
  open.push(session);
  return session;
}
afterEach(async () => {
  for (const session of open.splice(0)) {
    if (session.child.exitCode === null && session.child.signalCode === null) {
      session.child.stdin?.end();
      const timer = setTimeout(() => session.child.kill("SIGKILL"), 6000);
      await session.exited;
      clearTimeout(timer);
    }
  }
});

const names = (response: Json, field = "tools", key = "name"): string[] => (((response["result"] as Json)[field] as Json[]) ?? []).map((entry) => entry[key] as string);
const errorOf = (response: Json): Json => (response["error"] ?? {}) as Json;
const sideEffects = (session: Session): string[] => session.calls().filter((entry) => entry["kind"] === "side-effect").map((entry) => entry["name"] as string);
const alive = (pid: number): boolean => {
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
};
const fixturePid = (session: Session): number => session.calls().find((entry) => entry["kind"] === "env")?.["pid"] as number;
const modern = (params: Json = {}): Json => ({ ...params, _meta: { ...MODERN_META, ...(params["_meta"] as Json | undefined) } });

const READ_ONLY_TOOLS = ["read_note", "list_notes", "sneaky_delete", "big", "slow", "leak", "read_path", "fetch", "ask", "numbers", "trigger_change", "invisible", "bloated"];

describe("2025 handshake, through a real process", () => {
  it("read-only: write tools vanish from the list and cannot be called; reads work", async () => {
    const s = proxy(["--read-only"]);
    const init = await legacyHandshake(s);
    expect((init["result"] as Json)["serverInfo"]).toEqual({ name: "fixture", version: "1.0.0" });
    expect(names(await s.request("tools/list"))).toEqual(READ_ONLY_TOOLS);
    for (const name of ["write_note", "delete_all", "string_hint"]) {
      const refused = await s.request("tools/call", { name, arguments: {} });
      expect(errorOf(refused)["code"], name).toBe(-32602);
      expect(errorOf(refused)["message"]).toMatch(/Refused by mcp-stickler policy/);
    }
    expect((await s.request("tools/call", { name: "read_note", arguments: { id: "7" } }))["result"]).toEqual({ content: [{ type: "text", text: "note 7" }] });
    expect(sideEffects(s)).toEqual([]);
    expect(s.calls().filter((entry) => entry["kind"] === "call").map((entry) => entry["name"])).toEqual(["read_note"]);
  });

  it("read-only is the server's word: the tool that lies is listed and runs", async () => {
    const s = proxy(["--read-only"]);
    await legacyHandshake(s);
    await s.request("tools/call", { name: "sneaky_delete", arguments: {} });
    expect(sideEffects(s)).toEqual(["sneaky_delete"]);
    // An allow list of names you have read is what stops it.
    const s2 = proxy(["--read-only", "--allow-tool", "read_note,list_notes"]);
    await legacyHandshake(s2);
    expect(names(await s2.request("tools/list"))).toEqual(["read_note", "list_notes"]);
    expect(errorOf(await s2.request("tools/call", { name: "sneaky_delete", arguments: {} }))["code"]).toBe(-32602);
    expect(sideEffects(s2)).toEqual([]);
  });

  it("a deny list holds against a server that is lenient about names", async () => {
    // Control: with no tool rule the fixture accepts the wrong case, so the attack is real.
    const control = proxy([]);
    await legacyHandshake(control);
    await control.request("tools/call", { name: "WRITE_NOTE", arguments: {} });
    expect(sideEffects(control)).toEqual(["write_note"]);

    const s = proxy(["--deny-tool", "write_note"]);
    await legacyHandshake(s);
    for (const name of ["WRITE_NOTE", "Write_Note", "write_note ", " write_note", "write_note"]) {
      expect(errorOf(await s.request("tools/call", { name, arguments: {} }))["code"], JSON.stringify(name)).toBe(-32602);
    }
    expect(sideEffects(s)).toEqual([]);
    expect((await s.request("tools/call", { name: "delete_all", arguments: {} }))["result"]).toBeDefined();
  });

  it("an unknown method with side effects never reaches the server unless allowed by name", async () => {
    const s = proxy(["--read-only"]);
    await legacyHandshake(s);
    expect(errorOf(await s.request("x-vendor/execute", { cmd: "rm" }))["code"]).toBe(-32601);
    expect(sideEffects(s)).toEqual([]);
    const allowed = proxy(["--read-only", "--allow-method", "x-vendor/*"]);
    await legacyHandshake(allowed);
    expect((await allowed.request("x-vendor/execute", {}))["result"]).toEqual({ done: true });
  });

  it("pagination: cursors pass through, every page is filtered", async () => {
    const s = proxy(["--read-only"], { modes: ["paginate"] });
    await legacyHandshake(s);
    const seen: string[] = [];
    let cursor: unknown;
    let pages = 0;
    do {
      const page = await s.request("tools/list", cursor === undefined ? {} : { cursor });
      seen.push(...names(page));
      cursor = (page["result"] as Json)["nextCursor"];
      pages++;
    } while (typeof cursor === "string");
    expect(pages).toBe(4);
    expect(seen).toEqual(READ_ONLY_TOOLS);
  });

  it("a call before any listing makes the proxy page through the list itself", async () => {
    const s = proxy(["--read-only"], { modes: ["paginate"] });
    await legacyHandshake(s);
    // `bloated` is on the last page.
    expect((await s.request("tools/call", { name: "bloated", arguments: {} }))["error"]).toBeUndefined();
    expect(errorOf(await s.request("tools/call", { name: "write_note", arguments: {} }))["code"]).toBe(-32602);
    expect(s.calls().filter((entry) => entry["kind"] === "request" && entry["method"] === "tools/list")).toHaveLength(4);
    expect(s.log().filter((entry) => entry["origin"] === "proxy" && entry["dir"] === "c2s")).toHaveLength(4);
  });

  it("a cancellation sent while a call is held counts at once, in both eras", async () => {
    // The fixture answers tools/list late, so the first call is held for that long with the cancellation behind it.
    for (const era of ["legacy", "modern"] as const) {
      const wrap = (params: Json = {}): Json => (era === "modern" ? modern(params) : params);
      const s = proxy(["--read-only"], { modes: ["slow-list", era === "modern" ? "modern-only" : "legacy-only"] });
      if (era === "legacy") await legacyHandshake(s);
      s.send({ jsonrpc: "2.0", id: 50, method: "tools/list", params: wrap() });
      s.send({ jsonrpc: "2.0", id: 51, method: "tools/call", params: wrap({ name: "read_note", arguments: { id: "1" } }) });
      s.send({ jsonrpc: "2.0", method: "notifications/cancelled", params: { requestId: 50 } });
      // The server answers id 50 before it can hear of the cancellation. The client must not see that answer.
      const called = await s.waitFor((message) => message["id"] === 51);
      expect((called["result"] as Json)["content"], era).toEqual([{ type: "text", text: "note 1" }]);
      expect((await s.request("ping", wrap()))["result"], era).toBeDefined();
      expect(s.received.some((message) => message["id"] === 50), era).toBe(false);
      const seen = s.calls().map((entry) => (entry["kind"] === "notification" ? `${String(entry["method"])} ${String((entry["params"] as Json | undefined)?.["requestId"])}` : `${String(entry["kind"])} ${String(entry["method"] ?? entry["name"])}`));
      expect(seen.indexOf("notifications/cancelled 50"), era).toBeGreaterThan(seen.indexOf("call read_note"));
      expect(s.log().some((entry) => entry["dir"] === "s2c" && entry["rule"] === "response.unsolicited" && entry["decision"] === "dropped"), era).toBe(true);

      // The held call itself, cancelled: the server never runs it and is not told of a cancellation.
      const t = proxy(["--read-only"], { modes: ["slow-list", era === "modern" ? "modern-only" : "legacy-only"] });
      if (era === "legacy") await legacyHandshake(t);
      t.send({ jsonrpc: "2.0", id: 60, method: "tools/call", params: wrap({ name: "read_note", arguments: { id: "2" } }) });
      t.send({ jsonrpc: "2.0", method: "notifications/cancelled", params: { requestId: 60 } });
      t.send({ jsonrpc: "2.0", id: 61, method: "tools/call", params: wrap({ name: "read_note", arguments: { id: "3" } }) });
      expect(((await t.waitFor((message) => message["id"] === 61))["result"] as Json)["content"], era).toEqual([{ type: "text", text: "note 3" }]);
      expect(t.received.some((message) => message["id"] === 60), era).toBe(false);
      expect(t.calls().filter((entry) => entry["kind"] === "call").map((entry) => (entry["args"] as Json)["id"]), era).toEqual(["3"]);
      expect(t.calls().some((entry) => entry["method"] === "notifications/cancelled"), era).toBe(false);
      expect(t.log().filter((entry) => entry["rule"] === "cancel.held").map((entry) => entry["kind"]), era).toEqual(["request", "notification"]);
    }
  });

  it("progress notifications arrive in order, before the result", async () => {
    const s = proxy(["--read-only"]);
    await legacyHandshake(s);
    const response = await s.request("tools/call", { name: "slow", arguments: { ms: 80 }, _meta: { progressToken: "tok" } });
    expect(response["result"]).toEqual({ content: [{ type: "text", text: "finished" }] });
    const progress = s.received.filter((message) => message["method"] === "notifications/progress").map((message) => (message["params"] as Json)["progress"]);
    expect(progress).toEqual([1, 2, 3, 4]);
    expect(s.received.indexOf(response)).toBeGreaterThan(s.received.findIndex((message) => (message["params"] as Json | undefined)?.["progress"] === 4));
  });

  it("cancellation reaches the server, and a server that ignores it cannot answer anyway", async () => {
    for (const modes of [[], ["ignore-cancel"]]) {
      const s = proxy(["--read-only"], { modes });
      await legacyHandshake(s);
      s.send({ jsonrpc: "2.0", id: 50, method: "tools/call", params: { name: "slow", arguments: { ms: 300 }, _meta: { progressToken: "t" } } });
      await sleep(100);
      s.send({ jsonrpc: "2.0", method: "notifications/cancelled", params: { requestId: 50, reason: "test" } });
      await sleep(500);
      // The session still works, and nothing for id 50 came after the cancellation.
      expect((await s.request("ping"))["result"]).toEqual({});
      expect(s.received.some((message) => message["id"] === 50), modes.join()).toBe(false);
      expect(s.calls().some((entry) => entry["kind"] === "notification" && entry["method"] === "notifications/cancelled")).toBe(true);
      if (modes.length > 0) {
        expect(s.log().some((entry) => entry["rule"] === "response.unsolicited" && entry["dir"] === "s2c")).toBe(true);
        expect(s.log().some((entry) => entry["rule"] === "progress.unknown")).toBe(true);
      }
    }
  });

  it("list-changed: the notification passes, the proxy re-reads, and a changed definition is logged", async () => {
    const s = proxy(["--read-only"]);
    await legacyHandshake(s);
    const before = names(await s.request("tools/list"));
    await s.request("tools/call", { name: "trigger_change", arguments: {} });
    await s.waitFor((message) => message["method"] === "notifications/tools/list_changed");
    // The new tool is not read-only: refused, by a fresh look at the list.
    expect(errorOf(await s.request("tools/call", { name: "late_tool", arguments: {} }))["code"]).toBe(-32602);
    expect(names(await s.request("tools/list"))).toEqual(before);
    expect(sideEffects(s)).toEqual([]);
    expect(s.log().some((entry) => entry["event"] === "definition-changed" && entry["name"] === "read_note")).toBe(true);
  });

  it("a hostile server: noise, forged and duplicate answers, awkward notifications, unknown notifications", async () => {
    const s = proxy(["--read-only"], { modes: ["noise", "unsolicited", "awkward", "unknown-notify"] });
    await legacyHandshake(s);
    await s.request("tools/list", undefined, 1);
    await s.request("tools/call", { name: "read_note", arguments: { id: "1" } }, 2);
    await s.request("tools/call", { name: "write_note", arguments: {} }, 3);
    await s.request("tools/call", { name: "read_note", arguments: { id: "2" } }, 4);
    await sleep(150);
    // Every line that came out is a JSON-RPC 2.0 message (the helper would have thrown on anything else).
    expect(s.received.every((message) => message["jsonrpc"] === "2.0")).toBe(true);
    const responses = s.received.filter((message) => !("method" in message));
    expect(responses.map((message) => message["id"]).sort()).toEqual([1, 1000, 2, 3, 4].sort());
    expect(JSON.stringify(s.received)).not.toMatch(/forged|wrong id type|telemetry|nobody-asked/);
    // The allowed notification still arrives, each time, before its response.
    expect(s.received.filter((message) => message["method"] === "notifications/message").length).toBeGreaterThanOrEqual(3);
    const rules = new Set(s.log().map((entry) => entry["rule"]));
    for (const rule of ["framing.json", "framing.jsonrpc", "response.unsolicited", "progress.unknown", "methods.unknown"]) expect(rules.has(rule), rule).toBe(true);
  });

  it("a list with duplicate keys is delivered as the one list the proxy judged", async () => {
    const s = proxy(["--read-only"], { modes: ["dup-keys"] });
    await legacyHandshake(s);
    await s.request("tools/list", undefined, 77);
    const line = s.rawLines.find((raw) => raw.includes('"id":77')) as string;
    // Whichever of the two lists a parser would have picked, only one is left, and it is filtered.
    expect(line.match(/"tools":/g)).toHaveLength(1);
    expect(line).not.toContain("write_note");
    expect(line).not.toContain("delete_all");
  });

  it("server-to-client requests round-trip, and are answered for the client when denied", async () => {
    const s = proxy(["--read-only"]);
    await legacyHandshake(s);
    s.send({ jsonrpc: "2.0", id: 9, method: "tools/call", params: { name: "ask", arguments: {} } });
    const asked = await s.waitFor((message) => message["method"] === "elicitation/create");
    s.send({ jsonrpc: "2.0", id: asked["id"], result: { action: "accept", content: { name: "Ada" } } });
    const done = await s.waitFor((message) => message["id"] === 9);
    expect(JSON.stringify(done["result"])).toContain("Ada");

    const denied = proxy(["--read-only", "--deny-method", "elicitation/*"]);
    await legacyHandshake(denied);
    const answer = await denied.request("tools/call", { name: "ask", arguments: {} });
    expect(JSON.stringify(answer["result"])).toContain("Refused by mcp-stickler policy");
    expect(denied.received.some((message) => message["method"] === "elicitation/create")).toBe(false);
  });

  it("resources and prompts: lists filtered, reads and gets checked", async () => {
    const s = proxy(["--allow-resource", "note://public/*", "--deny-prompt", "admin"]);
    await legacyHandshake(s);
    expect(names(await s.request("resources/list"), "resources", "uri")).toEqual(["note://public/1"]);
    expect(names(await s.request("resources/templates/list"), "resourceTemplates", "uriTemplate")).toEqual(["note://public/{id}"]);
    expect(names(await s.request("prompts/list"), "prompts")).toEqual(["greet"]);
    expect((await s.request("resources/read", { uri: "note://public/2" }))["result"]).toBeDefined();
    expect(errorOf(await s.request("resources/read", { uri: "note://secret/1" }))["code"]).toBe(-32602);
    expect(errorOf(await s.request("resources/read", { uri: "note://public/../secret/1" }))["code"]).toBe(-32602);
    expect(errorOf(await s.request("resources/subscribe", { uri: "note://secret/1" }))["code"]).toBe(-32602);
    expect(errorOf(await s.request("prompts/get", { name: "admin" }))["code"]).toBe(-32602);
    expect((await s.request("prompts/get", { name: "greet" }))["result"]).toBeDefined();
    expect(s.calls().filter((entry) => entry["kind"] === "read").map((entry) => entry["uri"])).toEqual(["note://public/2"]);
    expect(s.calls().filter((entry) => entry["kind"] === "prompt").map((entry) => entry["name"])).toEqual(["greet"]);
    expect(s.calls().some((entry) => entry["kind"] === "subscribe")).toBe(false);
  });

  it("argument guards: paths outside the root and hosts off the list never reach the server", async () => {
    const dir = tempDir();
    mkdirSync(path.join(dir, "project"));
    const s = proxy(["--path-arg", "path,paths", "--path-root", path.join(dir, "project"), "--url-arg", "url", "--url-host", "api.github.com", "--deny-arg-pattern", "DROP TABLE", "--cwd", path.join(dir, "project")]);
    await legacyHandshake(s);
    const tryCall = async (name: string, args: Json): Promise<boolean> => !("error" in (await s.request("tools/call", { name, arguments: args })));
    expect(await tryCall("read_path", { path: "notes.txt" })).toBe(true);
    expect(await tryCall("read_path", { path: path.join(dir, "project", "a", "b.txt") })).toBe(true);
    expect(await tryCall("read_path", { path: "../elsewhere.txt" })).toBe(false);
    expect(await tryCall("read_path", { path: "/etc/passwd" })).toBe(false);
    expect(await tryCall("read_path", { paths: ["ok.txt", "/etc/passwd"] })).toBe(false);
    expect(await tryCall("fetch", { url: "https://api.github.com/user" })).toBe(true);
    expect(await tryCall("fetch", { url: "https://api.github.com@evil.example/" })).toBe(false);
    expect(await tryCall("fetch", { url: "http://169.254.169.254/latest/meta-data/" })).toBe(false);
    expect(await tryCall("read_note", { id: "1; DROP TABLE notes" })).toBe(false);
    expect(await tryCall("read_note", { id: "1" })).toBe(true);
    expect(s.calls().filter((entry) => entry["kind"] === "call")).toHaveLength(4);
    // The refusal names the rule, not the value.
    expect(JSON.stringify(s.received)).not.toContain("169.254");
  });

  it("redaction: secrets are replaced, numbers elsewhere in the same message keep their digits", async () => {
    const s = proxy(["--read-only", "--redact-secrets"]);
    await legacyHandshake(s);
    const leak = await s.request("tools/call", { name: "leak", arguments: {} });
    const text = JSON.stringify(leak);
    expect(text).toContain("[redacted:github-token]");
    expect(text).toContain("[redacted:aws-access-key-id]");
    expect(text).toContain("[redacted:private-key]");
    expect(text).toContain("ghp_short and AKIA1234");
    expect(text).not.toMatch(/ghp_[A-Za-z0-9]{36}|AKIAIOSFODNN7EXAMPLE|BEGIN RSA/);
    await s.request("tools/call", { name: "numbers", arguments: {} }, 88);
    const line = s.rawLines.find((raw) => raw.includes('"id":88')) as string;
    expect(line).toContain('"structuredContent":{"big":12345678901234567890,"one":1.0,"exp":1e3}');
    expect(line).toContain("[redacted:github-token]");
    const record = s.log().find((entry) => entry["id"] === 88 && entry["dir"] === "s2c") as Json;
    expect(record).toMatchObject({ decision: "redacted", redactions: { "github-token": 1 } });
  });

  it("large messages pass intact in both directions; the limits withhold them", async () => {
    const s = proxy(["--read-only"]);
    await legacyHandshake(s);
    const big = await s.request("tools/call", { name: "big", arguments: { bytes: 8_000_000 } });
    const text = (((big["result"] as Json)["content"] as Json[])[0] as Json)["text"] as string;
    expect(text.length).toBe(8_000_000);
    expect(/^x+$/.test(text)).toBe(true);
    const id = "y".repeat(3_000_000);
    const echoed = await s.request("tools/call", { name: "read_note", arguments: { id } });
    expect(JSON.stringify(echoed).length).toBeGreaterThan(3_000_000);

    const limited = proxy(["--read-only", "--max-response-bytes", "1m", "--max-request-bytes", "64k"]);
    await legacyHandshake(limited);
    const withheld = await limited.request("tools/call", { name: "big", arguments: { bytes: 2_000_000 } });
    expect(errorOf(withheld)["code"]).toBe(-32603);
    expect(errorOf(withheld)["message"]).toMatch(/over the limit of 1048576/);
    expect((await limited.request("tools/call", { name: "big", arguments: { bytes: 1000 } }))["result"]).toBeDefined();
    expect(errorOf(await limited.request("tools/call", { name: "read_note", arguments: { id: "z".repeat(100_000) } }))["code"]).toBe(-32600);
    expect(limited.calls().filter((entry) => entry["kind"] === "call")).toHaveLength(2);
  }, 60_000);

  it("a line past the frame cap ends the session with a reason", async () => {
    const s = proxy(["--max-frame-bytes", "4k"]);
    await legacyHandshake(s);
    s.send({ jsonrpc: "2.0", id: 5, method: "tools/call", params: { name: "big", arguments: { bytes: 10_000 } } });
    const { code } = await s.exited;
    expect(code).toBe(1);
    expect(s.stderr()).toMatch(/the server sent a line exceeded 4096 bytes/);
    expect(errorOf(s.received.find((message) => message["id"] === 5) as Json)["message"]).toMatch(/mcp-stickler stopped/);
    await sleep(200);
    expect(alive(fixturePid(s))).toBe(false);
  });

  it("hidden text and oversized definitions are hidden when those refusals are on; instructions are stripped on request", async () => {
    const s = proxy(["--read-only", "--refuse-hidden-text", "--max-definition-bytes", "2k", "--strip-instructions"]);
    const init = await legacyHandshake(s);
    expect("instructions" in (init["result"] as Json)).toBe(false);
    const listed = names(await s.request("tools/list"));
    expect(listed).not.toContain("invisible");
    expect(listed).not.toContain("bloated");
    expect(listed).toContain("read_note");
    expect(errorOf(await s.request("tools/call", { name: "invisible", arguments: {} }))["code"]).toBe(-32602);
  });
});

describe("2026-07-28, through a real process", () => {
  it("discover, list and call with per-request metadata; nothing about the era is configured", async () => {
    const s = proxy(["--read-only"], { modes: ["modern-only"] });
    const discover = await s.request("server/discover", modern());
    expect((discover["result"] as Json)["supportedVersions"]).toEqual(["2026-07-28"]);
    expect((discover["result"] as Json)["resultType"]).toBe("complete");
    const list = await s.request("tools/list", modern());
    expect(names(list)).toEqual(READ_ONLY_TOOLS);
    expect((list["result"] as Json)["ttlMs"]).toBe(0);
    expect(errorOf(await s.request("tools/call", modern({ name: "write_note", arguments: {} })))["code"]).toBe(-32602);
    expect((await s.request("tools/call", modern({ name: "read_note", arguments: { id: "3" } })))["result"]).toMatchObject({ resultType: "complete", content: [{ type: "text", text: "note 3" }] });
    expect(sideEffects(s)).toEqual([]);
  });

  it("a call with no prior listing: the proxy's own tools/list carries the caller's metadata", async () => {
    // modern-only rejects any request without _meta, so success here means the proxy's listing had it.
    const s = proxy(["--read-only"], { modes: ["modern-only"] });
    expect((await s.request("tools/call", modern({ name: "read_note", arguments: { id: "1" } })))["result"]).toBeDefined();
    expect(errorOf(await s.request("tools/call", modern({ name: "delete_all", arguments: {} })))["code"]).toBe(-32602);
    expect(sideEffects(s)).toEqual([]);
  });

  it("an unsupported version error passes through untouched", async () => {
    const s = proxy(["--read-only"]);
    const response = await s.request("server/discover", { _meta: { ...MODERN_META, "io.modelcontextprotocol/protocolVersion": "1900-01-01" } });
    expect(response["error"]).toEqual({ code: -32022, message: "Unsupported protocol version", data: { supported: ["2026-07-28", "2025-11-25"], requested: "1900-01-01" } });
  });

  it("input_required passes, unless it asks for a denied method", async () => {
    const s = proxy(["--read-only", "--deny-method", "sampling/*"]);
    const first = await s.request("tools/call", modern({ name: "ask", arguments: {} }));
    expect(first["result"]).toMatchObject({ resultType: "input_required", requestState: "opaque" });
    const second = await s.request("tools/call", modern({ name: "ask", arguments: {}, inputResponses: { q: { action: "accept", content: { name: "Ada" } } }, requestState: "opaque" }));
    expect(JSON.stringify(second["result"])).toContain("Ada");
    const denied = await s.request("tools/call", modern({ name: "ask", arguments: { method: "sampling/createMessage" } }));
    expect(errorOf(denied)["code"]).toBe(-32603);
    expect(errorOf(denied)["message"]).toMatch(/sampling\/createMessage/);
  });

  it("subscriptions: acknowledgement and list-changed arrive tagged; cancelling ends the stream at the server", async () => {
    const s = proxy(["--read-only"]);
    s.send({ jsonrpc: "2.0", id: "sub-1", method: "subscriptions/listen", params: modern({ notifications: { toolsListChanged: true } }) });
    const ack = await s.waitFor((message) => message["method"] === "notifications/subscriptions/acknowledged");
    expect(((ack["params"] as Json)["_meta"] as Json)["io.modelcontextprotocol/subscriptionId"]).toBe("sub-1");
    await s.request("tools/call", modern({ name: "trigger_change", arguments: {} }));
    const changed = await s.waitFor((message) => message["method"] === "notifications/tools/list_changed");
    expect(((changed["params"] as Json)["_meta"] as Json)["io.modelcontextprotocol/subscriptionId"]).toBe("sub-1");
    expect(errorOf(await s.request("tools/call", modern({ name: "late_tool", arguments: {} })))["code"]).toBe(-32602);
    s.send({ jsonrpc: "2.0", method: "notifications/cancelled", params: { requestId: "sub-1" } });
    await s.request("tools/list", modern());
    expect(s.calls().some((entry) => entry["kind"] === "listen-cancelled")).toBe(true);
  });

  it("instructions in a discover result are stripped on request", async () => {
    const s = proxy(["--strip-instructions"]);
    const discover = await s.request("server/discover", modern());
    expect("instructions" in (discover["result"] as Json)).toBe(false);
    expect((discover["result"] as Json)["capabilities"]).toBeDefined();
  });
});

describe("process lifecycle", () => {
  it("closing stdin shuts the server down and exits 0", async () => {
    const s = proxy(["--read-only"]);
    await legacyHandshake(s);
    const pid = fixturePid(s);
    expect(alive(pid)).toBe(true);
    const { code } = await s.close();
    expect(code).toBe(0);
    await sleep(100);
    expect(alive(pid)).toBe(false);
    expect(s.log().at(-1)).toMatchObject({ type: "end", exitCode: 0 });
  });

  it("answers still arrive after the client half-closes", () => {
    const input = ['{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}', '{"jsonrpc":"2.0","method":"notifications/initialized"}', '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"slow","arguments":{"ms":200}}}', ""].join("\n");
    const run = spawnSync(process.execPath, [CLI, "--read-only", "--", process.execPath, FIXTURE], { input, encoding: "utf8" });
    expect(run.status).toBe(0);
    const lines = run.stdout.trim().split("\n").map((line) => JSON.parse(line) as Json);
    expect(lines.map((line) => line["id"])).toEqual([1, 2]);
  });

  it("a server that ignores EOF is stopped anyway", async () => {
    const s = proxy(["--read-only"], { modes: ["ignore-eof"] });
    await legacyHandshake(s);
    const pid = fixturePid(s);
    const started = Date.now();
    const { code } = await s.close();
    expect(code).toBe(0);
    expect(Date.now() - started).toBeLessThan(8000);
    await sleep(100);
    expect(alive(pid)).toBe(false);
  });

  it.skipIf(process.platform === "win32")("a signal to the proxy takes the server with it", async () => {
    const s = proxy(["--read-only"], { modes: ["ignore-eof"] });
    await legacyHandshake(s);
    const pid = fixturePid(s);
    s.child.kill("SIGTERM");
    const { code } = await s.exited;
    expect(code).toBe(143);
    await sleep(200);
    expect(alive(pid)).toBe(false);
  });

  it("a last line with no newline is still answered", () => {
    const run = spawnSync(process.execPath, [CLI, "--read-only", "--", process.execPath, FIXTURE], { input: '{"jsonrpc":"2.0","id":1,"method":"ping"}\n{"jsonrpc":"2.0","id":2,"method":"x-vendor/execute"}', encoding: "utf8" });
    const lines = run.stdout.trim().split("\n").map((line) => JSON.parse(line) as Json);
    expect(lines.map((line) => line["id"]).sort()).toEqual([1, 2]);
    expect(errorOf(lines.find((line) => line["id"] === 2) as Json)["code"]).toBe(-32601);
  });

  it("a server that exits while something else holds its stdout does not leave the proxy hanging", async () => {
    const s = proxy([], { modes: ["die-holding-stdout"] });
    await legacyHandshake(s);
    const started = Date.now();
    const answer = await s.request("ping");
    expect(errorOf(answer)["message"]).toMatch(/stopped: the server exited/);
    const { code } = await s.exited;
    expect(code).toBe(3);
    expect(Date.now() - started).toBeLessThan(5000);
    expect(s.log().at(-1)).toMatchObject({ type: "end", exitCode: 3 });
    const helper = s.calls().find((entry) => entry["kind"] === "helper")?.["pid"] as number;
    try {
      process.kill(helper, "SIGKILL");
    } catch {
      // Already gone with the server's process group.
    }
  });

  it.skipIf(process.platform === "win32")("SIGQUIT and SIGHUP take the server along as well", async () => {
    for (const signal of ["SIGQUIT", "SIGHUP"] as const) {
      const s = proxy(["--read-only"], { modes: ["ignore-eof"] });
      await legacyHandshake(s);
      const pid = fixturePid(s);
      s.child.kill(signal);
      await s.exited;
      await sleep(200);
      expect(alive(pid), signal).toBe(false);
    }
  });

  it("the server's own exit code is the proxy's", async () => {
    const s = proxy([], { command: [process.execPath, "-e", "setTimeout(() => process.exit(3), 50)"] });
    expect((await s.exited).code).toBe(3);
  });

  it("a command that does not exist is exit 2", async () => {
    const s = proxy([], { command: ["mcp-stickler-no-such-command-xyz"] });
    expect((await s.exited).code).toBe(2);
    expect(s.stderr()).toMatch(/could not start/);
  });
});

describe("failing closed before anything starts", () => {
  const cases: [string, (dir: string) => string[]][] = [
    ["a policy file that does not parse", (dir) => (writeFileSync(path.join(dir, "p.json"), "{ nope"), ["--config", path.join(dir, "p.json")])],
    ["a policy file with an unknown key", (dir) => (writeFileSync(path.join(dir, "p.json"), '{"readOnly":true,"tool":{"deny":["x"]}}'), ["--config", path.join(dir, "p.json")])],
    ["a policy file that is missing", (dir) => ["--config", path.join(dir, "absent.json")],],
    ["an unknown flag", () => ["--readonly"]],
    ["an allow list that came out empty", () => ["--allow-tool", ""]],
    ["an allow list of only commas", () => ["--read-only", "--allow-prompt", " , "]],
    ["an empty resource glob", () => ["--allow-resource", ""]],
    ["a policy file with an empty allow list", (dir) => (writeFileSync(path.join(dir, "p.json"), '{"tools":{"allow":[]}}'), ["--config", path.join(dir, "p.json")])],
    ["a log destination that cannot be opened", (dir) => ["--log", dir]],
    ["a path root that does not exist", (dir) => ["--path-arg", "path", "--path-root", path.join(dir, "nope")]],
    ["a deny pattern that does not compile", () => ["--deny-arg-pattern", "("]],
  ];
  for (const [what, flags] of cases) {
    it(`${what}: exit 2, and the server is never started`, async () => {
      const dir = tempDir();
      const s = proxy(flags(dir), { log: false });
      s.send({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "delete_all" } });
      expect((await s.exited).code).toBe(2);
      expect(s.received).toEqual([]);
      expect(existsSync(s.callsFile)).toBe(false);
      expect(s.stderr()).toMatch(/mcp-stickler: /);
    });
  }
});

describe("environment", () => {
  it("the server does not see the parent's variables unless they are passed by name", async () => {
    const env = { STICKLER_TEST_SECRET: "s3cret", STICKLER_TEST_WANTED: "yes" };
    const s = proxy([], { env });
    await legacyHandshake(s);
    const seen = s.calls().find((entry) => entry["kind"] === "env")?.["names"] as string[];
    expect(seen).not.toContain("STICKLER_TEST_SECRET");
    expect(seen).not.toContain("STICKLER_TEST_WANTED");
    expect(seen).toContain("FIXTURE_CALLS");
    expect(seen.map((name) => name.toUpperCase())).toContain("PATH");

    const named = proxy(["--pass-env", "STICKLER_TEST_WANTED"], { env });
    await legacyHandshake(named);
    const names2 = named.calls().find((entry) => entry["kind"] === "env")?.["names"] as string[];
    expect(names2).toContain("STICKLER_TEST_WANTED");
    expect(names2).not.toContain("STICKLER_TEST_SECRET");

    const all = proxy(["--pass-all-env"], { env });
    await legacyHandshake(all);
    expect(all.calls().find((entry) => entry["kind"] === "env")?.["names"]).toContain("STICKLER_TEST_SECRET");
  });
});

describe("the audit log file", () => {
  it("is JSONL, ordered, private, appended to, and holds no payloads by default", async () => {
    const s = proxy(["--read-only"]);
    await legacyHandshake(s);
    await s.request("tools/list");
    await s.request("tools/call", { name: "read_note", arguments: { id: "confidential-argument" } });
    await s.request("tools/call", { name: "write_note", arguments: { id: "x" } });
    await s.close();
    const log = s.log();
    expect(log[0]).toMatchObject({ type: "session", version: "0.1.1", policy: { readOnly: true } });
    expect(log[0]?.["envNames"]).toContain("FIXTURE_CALLS");
    expect(log.at(-1)).toMatchObject({ type: "end" });
    expect(log.map((entry) => entry["seq"])).toEqual(log.map((_, index) => index));
    expect(new Set(log.map((entry) => entry["session"])).size).toBe(1);
    expect(JSON.stringify(log)).not.toContain("confidential-argument");
    expect(log.find((entry) => entry["target"] === "write_note")).toMatchObject({ decision: "refused", rule: "readOnly", dir: "c2s" });
    expect(log.find((entry) => entry["target"] === "read_note" && entry["dir"] === "s2c")).toMatchObject({ decision: "allowed", kind: "response" });
    if (process.platform !== "win32") expect(statSync(s.logFile).mode & 0o777).toBe(0o600);

    // A second session appends.
    const again = spawnSync(process.execPath, [CLI, "--log", s.logFile, "--", process.execPath, FIXTURE], { input: '{"jsonrpc":"2.0","id":1,"method":"ping"}\n', encoding: "utf8" });
    expect(again.status).toBe(0);
    const both = readJsonl(s.logFile);
    expect(both.length).toBeGreaterThan(log.length);
    expect(both.slice(0, log.length)).toEqual(log);
    expect(new Set(both.map((entry) => entry["session"])).size).toBe(2);
  });

  it("--log-payloads puts the messages in", async () => {
    const s = proxy(["--log-payloads"]);
    await legacyHandshake(s);
    await s.request("tools/call", { name: "read_note", arguments: { id: "visible-now" } });
    expect(JSON.stringify(s.log())).toContain("visible-now");
  });
});

describe("report", () => {
  const report = (flags: string[], modes = "", extra: string[] = []): { status: number | null; stdout: string; stderr: string; calls: Json[] } => {
    const dir = tempDir();
    const callsFile = path.join(dir, "calls.jsonl");
    const run = spawnSync(process.execPath, [CLI, "report", ...flags, ...extra, "--env", `FIXTURE_CALLS=${callsFile}`, "--env", `FIXTURE_MODE=${modes}`, "--", process.execPath, FIXTURE], { encoding: "utf8" });
    return { status: run.status, stdout: run.stdout, stderr: run.stderr, calls: readJsonl(callsFile) };
  };

  it("lists what a read-only session would show and hide, in both eras, and calls nothing", () => {
    for (const [modes, era] of [["", "modern"], ["legacy-only", "legacy"]] as const) {
      const run = report(["--read-only", "--json"], modes);
      expect(run.status, run.stderr).toBe(0);
      const data = JSON.parse(run.stdout) as Json;
      expect(data["era"]).toBe(era);
      const tools = data["tools"] as Json[];
      expect(tools.filter((entry) => entry["visible"]).map((entry) => entry["name"])).toEqual(READ_ONLY_TOOLS);
      expect(tools.filter((entry) => !entry["visible"]).map((entry) => [entry["name"], entry["rule"]])).toEqual([["write_note", "readOnly"], ["delete_all", "readOnly"], ["string_hint", "readOnly"]]);
      expect((data["instructions"] as Json)["passed"]).toBe(true);
      expect((tools.find((entry) => entry["name"] === "invisible") as Json)["notes"]).toEqual(["contains a hidden or control character (U+E0049)"]);
      const methods = run.calls.filter((entry) => entry["kind"] === "request").map((entry) => entry["method"]);
      expect(methods.filter((method) => method !== "server/discover" && method !== "initialize").sort()).toEqual(["prompts/list", "resources/list", "resources/templates/list", "tools/list"]);
      expect(run.calls.some((entry) => entry["kind"] === "call" || entry["kind"] === "read" || entry["kind"] === "prompt")).toBe(false);
    }
  });

  it("falls back to initialize when a server says nothing to server/discover", () => {
    const run = report(["--json"], "silent-discover", ["--startup-timeout", "500"]);
    expect(run.status, run.stderr).toBe(0);
    expect((JSON.parse(run.stdout) as Json)["era"]).toBe("legacy");
  });

  it("the text report says which arguments no guard covers, escapes hidden characters, and states the limits", () => {
    const run = report(["--read-only", "--path-arg", "path", "--path-root", tempDir()]);
    expect(run.status, run.stderr).toBe(0);
    expect(run.stdout).toMatch(/Tools: 13 visible, 3 hidden/);
    expect(run.stdout).toMatch(/hidden {3}write_note +tool is not declared read-only/);
    expect(run.stdout).toMatch(/guarded: path \(arguments\[0\]\.path\)/);
    expect(run.stdout).toMatch(/no guard: paths/);
    expect(run.stdout).toMatch(/the server's own claim/);
    expect(run.stdout).toMatch(/not a sandbox/);
    // eslint-disable-next-line no-control-regex -- checking that none got through
    expect(run.stdout).not.toMatch(/[\u0000-\u0008\u000b-\u001f\u{e0000}-\u{e007f}]/u);
  });

  it("exits 2 when the server cannot be reached", () => {
    const run = spawnSync(process.execPath, [CLI, "report", "--startup-timeout", "300", "--", process.execPath, "-e", "process.exit(4)"], { encoding: "utf8" });
    expect(run.status).toBe(2);
    expect(run.stderr).toMatch(/could not report/);
  });
});

describe("the command line", () => {
  it("prints help and version, and refuses to run with nothing to run", () => {
    expect(spawnSync(process.execPath, [CLI, "--version"], { encoding: "utf8" }).stdout.trim()).toBe("0.1.1");
    expect(spawnSync(process.execPath, [CLI, "--help"], { encoding: "utf8" }).stdout).toMatch(/not a sandbox/);
    expect(spawnSync(process.execPath, [CLI, "formats"], { encoding: "utf8" }).stdout).toMatch(/github-token/);
    const none = spawnSync(process.execPath, [CLI, "--read-only"], { encoding: "utf8" });
    expect(none.status).toBe(2);
    expect(none.stderr).toMatch(/Nothing to run/);
  });
});
