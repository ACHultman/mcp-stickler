import fc from "fast-check";
import { describe, expect, it } from "vitest";
import type { PolicyInput } from "../src/policy.js";
import { call, harness, note, req, result, tool, type Json } from "./helpers.js";

/**
 * For arbitrary interleavings of client and server traffic:
 *
 *  P1  no refused call reaches the server
 *  P2  every allowed client message reaches the server, once, in the order sent
 *  P3  every allowed server notification reaches the client, once, in the order sent
 *  P4  every client request gets exactly one answer, and nothing is answered that was not asked
 *  P6  once the client has cancelled a request, no answer to it arrives, and a request cancelled
 *      before the proxy forwarded it never reaches the server
 *  P5  no hidden tool appears in any list the client receives
 *
 * The oracle below decides "allowed" from the scenario itself, with plain set
 * membership. It shares no code with the policy or the engine.
 */

const SERVER_TOOLS: Record<string, { readOnly: boolean }> = {
  read_a: { readOnly: true },
  read_b: { readOnly: true },
  write_a: { readOnly: false },
  write_b: { readOnly: false },
  plain: { readOnly: false },
};
const TOOL_DEFS = Object.entries(SERVER_TOOLS).map(([name, { readOnly }]) => (name === "plain" ? tool(name) : tool(name, { readOnlyHint: readOnly })));
const CALLABLE_NAMES = [...Object.keys(SERVER_TOOLS), "ghost", "READ_A", "read_a ", "toString"];
const KNOWN_C2S = ["ping", "resources/list", "prompts/list", "logging/setLevel"];
const UNKNOWN_C2S = ["tasks/get", "x-vendor/execute", "tools/call2"];
const KNOWN_S2C_NOTES = ["notifications/message", "notifications/resources/list_changed", "notifications/tools/list_changed", "notifications/prompts/list_changed"];
const UNKNOWN_S2C_NOTES = ["notifications/x-vendor/beacon", "notifications/tasks/status"];

interface Scenario {
  readOnly: boolean;
  deny: string[];
  allow: string[];
  denyMethods: string[];
  steps: Step[];
}

type Step =
  | { who: "client"; kind: "call"; name: string }
  | { who: "client"; kind: "list" }
  | { who: "client"; kind: "request"; method: string }
  | { who: "client"; kind: "notify"; method: string }
  | { who: "client"; kind: "cancel"; pick: number }
  | { who: "client"; kind: "garbage"; text: string }
  | { who: "server"; kind: "answer"; pick: number }
  | { who: "server"; kind: "notify"; method: string }
  | { who: "server"; kind: "forge"; id: number }
  | { who: "server"; kind: "duplicate" }
  | { who: "server"; kind: "noise"; text: string };

const step: fc.Arbitrary<Step> = fc.oneof(
  { weight: 6, arbitrary: fc.record({ who: fc.constant("client" as const), kind: fc.constant("call" as const), name: fc.constantFrom(...CALLABLE_NAMES) }) },
  { weight: 2, arbitrary: fc.constant({ who: "client", kind: "list" } as const) },
  { weight: 2, arbitrary: fc.record({ who: fc.constant("client" as const), kind: fc.constant("request" as const), method: fc.constantFrom(...KNOWN_C2S, ...UNKNOWN_C2S) }) },
  { weight: 1, arbitrary: fc.record({ who: fc.constant("client" as const), kind: fc.constant("notify" as const), method: fc.constantFrom("notifications/initialized", "notifications/roots/list_changed", "notifications/x-unknown") }) },
  { weight: 1, arbitrary: fc.record({ who: fc.constant("client" as const), kind: fc.constant("cancel" as const), pick: fc.nat(1000) }) },
  { weight: 1, arbitrary: fc.record({ who: fc.constant("client" as const), kind: fc.constant("garbage" as const), text: fc.constantFrom("{", "[]", '{"jsonrpc":"2.0"}', '{"id":1,"method":"tools/call"}', "\u0000") }) },
  { weight: 7, arbitrary: fc.record({ who: fc.constant("server" as const), kind: fc.constant("answer" as const), pick: fc.nat(1000) }) },
  { weight: 2, arbitrary: fc.record({ who: fc.constant("server" as const), kind: fc.constant("notify" as const), method: fc.constantFrom(...KNOWN_S2C_NOTES, ...UNKNOWN_S2C_NOTES) }) },
  { weight: 1, arbitrary: fc.record({ who: fc.constant("server" as const), kind: fc.constant("forge" as const), id: fc.nat(60) }) },
  { weight: 1, arbitrary: fc.constant({ who: "server", kind: "duplicate" } as const) },
  { weight: 1, arbitrary: fc.record({ who: fc.constant("server" as const), kind: fc.constant("noise" as const), text: fc.constantFrom("log line", "{", '{"jsonrpc":"2.0","id":"x"}') }) },
);

const scenario: fc.Arbitrary<Scenario> = fc.record({
  readOnly: fc.boolean(),
  deny: fc.subarray(Object.keys(SERVER_TOOLS)),
  allow: fc.oneof(fc.constant<string[]>([]), fc.subarray(Object.keys(SERVER_TOOLS), { minLength: 1 })),
  denyMethods: fc.subarray(["ping", "prompts/list"]),
  steps: fc.array(step, { maxLength: 60 }),
});

const tick = (): Promise<void> => new Promise((resolve) => setImmediate(resolve));
const isInternal = (message: Json): boolean => typeof message["id"] === "string" && (message["id"] as string).startsWith("mcp-stickler:");

async function run(s: Scenario): Promise<void> {
  const policy: PolicyInput = { readOnly: s.readOnly, tools: { deny: s.deny, ...(s.allow.length > 0 ? { allow: s.allow } : {}) }, methods: { deny: s.denyMethods } };
  const toolRules = s.readOnly || s.deny.length > 0 || s.allow.length > 0;
  const visible = (name: string): boolean => {
    if (!toolRules) return true; // no tool rule: the proxy does not judge names
    const known = Object.hasOwn(SERVER_TOOLS, name) ? SERVER_TOOLS[name] : undefined;
    if (!known) return false;
    if (s.readOnly && !known.readOnly) return false;
    if (s.deny.includes(name)) return false;
    return s.allow.length === 0 || s.allow.includes(name);
  };

  const h = harness(policy, { listTimeoutMs: 60_000 });
  let nextId = 1;
  /** What the oracle expects to arrive at the server from the client, in order. */
  const expectedAtServer: Json[] = [];
  /** Client request ids -> what must happen. */
  const asked = new Map<number, "refused" | "forwarded" | "cancelled">();
  const serverAnswers = new Map<number, Json>();
  const expectedNotes: Json[] = [];
  /** The fake server's inbox position, and the requests it has not answered. */
  let seen = 0;
  const unanswered: Json[] = [];
  const last: { answered: Json | null } = { answered: null };
  let noteSeq = 0;

  const pump = (): void => {
    for (; seen < h.toServer.length; seen++) {
      const message = h.toServer[seen] as Json;
      if ("id" in message && typeof message["method"] === "string") unanswered.push(message);
    }
  };
  const answer = (request: Json): void => {
    const id = request["id"] as number | string;
    const body: Json = request["method"] === "tools/list" ? { tools: TOOL_DEFS } : { echo: request["method"] };
    const response = result(id, body);
    last.answered = response;
    if (typeof id === "number") serverAnswers.set(id, response);
    h.server(response);
  };

  for (const action of s.steps) {
    await tick();
    pump();
    if (action.who === "client") {
      if (action.kind === "garbage") {
        h.clientRaw(action.text);
        continue;
      }
      if (action.kind === "notify") {
        const message = note(action.method);
        if (action.method !== "notifications/x-unknown") expectedAtServer.push(message);
        h.client(message);
        continue;
      }
      if (action.kind === "cancel") {
        // Cancel something the client is still waiting on. Either the server has it and has not
        // answered, or the proxy is holding it: it has neither reached the server nor been answered.
        // Both are read off what has come out of the proxy, not off anything inside it.
        const atServer = (id: number): boolean => h.toServer.some((sent) => sent["id"] === id && typeof sent["method"] === "string");
        const answered = (id: number): boolean => h.toClient.some((got) => got["id"] === id && !("method" in got));
        const inflight = [...asked.entries()].filter(([id, state]) => state === "forwarded" && !serverAnswers.has(id) && !unanswered.every((request) => request["id"] !== id));
        const held = [...asked.entries()].filter(([id, state]) => state !== "cancelled" && !atServer(id) && !answered(id));
        const candidates = [...inflight, ...held];
        const target = candidates.length > 0 ? candidates[action.pick % candidates.length]?.[0] : undefined;
        const message = note("notifications/cancelled", { requestId: target ?? 99_999 });
        if (target !== undefined && atServer(target)) {
          asked.set(target, "cancelled");
          expectedAtServer.push(message);
          const index = unanswered.findIndex((request) => request["id"] === target);
          if (index >= 0) unanswered.splice(index, 1);
        } else if (target !== undefined) {
          // Held. It must never be forwarded, so the server has nothing to be told about.
          asked.set(target, "cancelled");
          const index = expectedAtServer.findIndex((sent) => sent["id"] === target);
          if (index >= 0) expectedAtServer.splice(index, 1);
        }
        h.client(message);
        continue;
      }
      const id = nextId++;
      let message: Json;
      let allowed: boolean;
      if (action.kind === "call") {
        message = call(id, action.name);
        allowed = visible(action.name);
      } else if (action.kind === "list") {
        message = req(id, "tools/list");
        allowed = true;
      } else {
        message = req(id, action.method);
        allowed = KNOWN_C2S.includes(action.method) && !s.denyMethods.includes(action.method);
      }
      asked.set(id, allowed ? "forwarded" : "refused");
      if (allowed) expectedAtServer.push(message);
      h.client(message);
    } else if (action.kind === "answer") {
      if (unanswered.length === 0) continue;
      const [request] = unanswered.splice(action.pick % unanswered.length, 1);
      answer(request as Json);
    } else if (action.kind === "notify") {
      const message = note(action.method, { seq: noteSeq++ });
      if (KNOWN_S2C_NOTES.includes(action.method)) expectedNotes.push(message);
      h.server(message);
    } else if (action.kind === "forge") {
      // An answer to an id that is not waiting: either never asked, refused, or already answered.
      const waiting = unanswered.some((request) => request["id"] === action.id);
      if (!waiting && asked.get(action.id) !== "forwarded") h.server(result(action.id, { forged: true }));
    } else if (action.kind === "duplicate") {
      if (last.answered) h.server({ ...last.answered, result: { forged: true } });
    } else {
      h.serverRaw(action.text);
    }
  }

  // Let everything finish: the server answers whatever is outstanding until nothing moves.
  for (let quiet = 0; quiet < 3; ) {
    await tick();
    pump();
    if (unanswered.length === 0) quiet++;
    else {
      quiet = 0;
      answer(unanswered.shift() as Json);
    }
  }
  await h.engine.idle();
  // A server that keeps working after a cancellation: it answers everything the client cancelled, late.
  for (const [id, state] of asked) if (state === "cancelled") h.server(result(id, { late: true }));
  await tick();
  await h.engine.idle();
  pump();
  expect(h.fatal).toEqual([]);

  const fromClient = h.toServer.filter((message) => !isInternal(message));
  // P1
  for (const message of fromClient) {
    if (message["method"] === "tools/call") expect(visible((message["params"] as Json)["name"] as string), `forwarded a refused call: ${JSON.stringify(message)}`).toBe(true);
  }
  // P2
  expect(fromClient).toEqual(expectedAtServer);
  // P3
  expect(h.toClient.filter((message) => typeof message["method"] === "string")).toEqual(expectedNotes);
  // P4
  // Garbage is answered with a parse error carrying a null id; that is an answer to the garbage.
  const responses = h.toClient.filter((message) => !("method" in message) && message["id"] !== null);
  const byId = new Map<unknown, Json[]>();
  for (const response of responses) byId.set(response["id"], [...(byId.get(response["id"]) ?? []), response]);
  for (const [id, state] of asked) {
    const got = byId.get(id) ?? [];
    if (state === "cancelled") {
      // P6. Nothing was delivered for it before the cancellation either: the oracle only cancels what is unanswered.
      expect(got, `request ${String(id)} was cancelled and still got an answer`).toEqual([]);
      continue;
    }
    expect(got.length, `request ${String(id)} (${state}) got ${String(got.length)} answers`).toBe(1);
    if (state === "refused") expect(got[0]).toHaveProperty("error.data.mcp-stickler.decision", "refused");
    else expect(JSON.stringify(got[0])).not.toContain("forged");
  }
  for (const id of byId.keys()) expect(asked.has(id as number), `answer to ${String(id)}, which nobody asked`).toBe(true);
  // P5
  for (const response of responses) {
    const tools = (response["result"] as Json | undefined)?.["tools"];
    if (Array.isArray(tools)) for (const entry of tools as Json[]) expect(visible(entry["name"] as string), `listed a hidden tool: ${String(entry["name"])}`).toBe(true);
  }
}

/**
 * Sessions the generator found that broke a property. They run first, every time.
 */
const REGRESSIONS: [Scenario][] = [
  // seed 640211154, path "397:0:0:0:2:3:4:6:8", on CI after 0.1.0. The call is held while the proxy lists the
  // tools, so the cancellation waited behind it. The answer to id 1 came in meanwhile and was delivered; the
  // cancellation then named nothing in flight, and was dropped instead of forwarded.
  [
    {
      readOnly: false,
      deny: [],
      allow: ["write_b"],
      denyMethods: [],
      steps: [
        { who: "client", kind: "list" },
        { who: "client", kind: "call", name: "read_a" },
        { who: "client", kind: "cancel", pick: 0 },
        { who: "server", kind: "forge", id: 1 },
      ],
    },
  ],
];

/** `STICKLER_PROPERTY_RUNS=200000 STICKLER_PROPERTY_SEED=7 npx vitest run test/property.test.ts` for a long run. */
const RUNS = Number(process.env["STICKLER_PROPERTY_RUNS"] ?? 0);
const SEED = process.env["STICKLER_PROPERTY_SEED"];
const params = (numRuns: number): fc.Parameters<[Scenario]> => ({ numRuns: RUNS > 0 ? RUNS : numRuns, ...(SEED === undefined ? {} : { seed: Number(SEED) }), examples: REGRESSIONS });
const TIMEOUT = RUNS > 0 ? 3_600_000 : 120_000;

describe("interleavings", () => {
  it("P1 to P6 hold for arbitrary traffic", async () => {
    await fc.assert(fc.asyncProperty(scenario, run), params(400));
  }, TIMEOUT);

  it("and for traffic that is mostly tool calls under a read-only policy", async () => {
    const calls = fc.record({
      readOnly: fc.constant(true),
      deny: fc.constant<string[]>([]),
      allow: fc.constant<string[]>([]),
      denyMethods: fc.constant<string[]>([]),
      steps: fc.array(
        fc.oneof(
          fc.record({ who: fc.constant("client" as const), kind: fc.constant("call" as const), name: fc.constantFrom(...CALLABLE_NAMES) }),
          fc.record({ who: fc.constant("server" as const), kind: fc.constant("answer" as const), pick: fc.nat(1000) }),
          fc.record({ who: fc.constant("server" as const), kind: fc.constant("notify" as const), method: fc.constant("notifications/tools/list_changed") }),
        ),
        { maxLength: 80 },
      ),
    });
    await fc.assert(fc.asyncProperty(calls, run), params(300));
  }, TIMEOUT);
});
