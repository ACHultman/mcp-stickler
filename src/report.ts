import type { ChildProcess } from "node:child_process";
import { sha256 } from "./audit.js";
import { startServer, stopServer } from "./child.js";
import { FrameTooLarge, LineSplitter } from "./framing.js";
import { decodeUtf8, isRecord, own, parseLossless, serialise, type Json } from "./json.js";
import { KNOWN_METHODS, type EntryKind, type EntryVerdict, type Policy } from "./policy.js";
import { SECRET_FORMATS } from "./secrets.js";
import { printable } from "./text.js";
import { NAME, VERSION } from "./version.js";

/**
 * The dry run. Starts the server, asks what it offers, applies the policy to
 * the answers, and prints what a session would hide or refuse. It sends
 * discovery and list requests only. It never calls a tool, reads a resource or
 * gets a prompt.
 */

export const MODERN_VERSION = "2026-07-28";
export const LEGACY_VERSION = "2025-11-25";
const MAX_PAGES = 100;

export interface ReportOptions {
  command: string;
  args: string[];
  env: Record<string, string>;
  cwd?: string;
  policy: Policy;
  timeoutMs: number;
  startupTimeoutMs: number;
}

export interface ReportEntry {
  name: string;
  visible: boolean;
  rule: string;
  why: string;
  sha256: string;
  bytes: number;
  notes: string[];
  /** Tools only. */
  readOnlyHint?: unknown;
  /** Tools only: top-level arguments that may hold strings, and the argument rules that cover each. */
  arguments?: { name: string; guards: string[] }[];
}

export interface Report {
  tool: { name: string; version: string };
  era: "modern" | "legacy";
  protocolVersion: string;
  server: { name: string; version: string } | null;
  policySha256: string;
  instructions: { bytes: number; sha256: string; passed: boolean; rule: string } | null;
  tools: ReportEntry[];
  resources: ReportEntry[];
  resourceTemplates: ReportEntry[];
  prompts: ReportEntry[];
  /** Lists the server refused or does not have. */
  unavailable: string[];
}

type Outcome = { kind: "result"; result: Json } | { kind: "error"; code: number; message: string; data: unknown } | { kind: "timeout" } | { kind: "closed"; detail: string };

class Wire {
  private readonly pending = new Map<number, (outcome: Outcome) => void>();
  private nextId = 1;
  private closed: string | null = null;
  private readonly splitter: LineSplitter;

  constructor(
    private readonly child: ChildProcess,
    frameBytes: number,
  ) {
    this.splitter = new LineSplitter(frameBytes);
    child.stdout?.on("data", (chunk: Buffer) => {
      try {
        for (const line of this.splitter.push(chunk)) this.onLine(line);
      } catch (error) {
        this.fail(error instanceof FrameTooLarge ? `the server sent ${error.message}` : (error as Error).message);
      }
    });
    child.once("error", (error) => this.fail(`could not start: ${error.message}`));
    child.once("exit", (code, signal) => this.fail(`the server exited (${signal ?? `code ${String(code)}`})`));
  }

  private fail(detail: string): void {
    if (this.closed !== null) return;
    this.closed = detail;
    for (const resolve of this.pending.values()) resolve({ kind: "closed", detail });
    this.pending.clear();
  }

  private write(message: Json): void {
    const stdin = this.child.stdin;
    if (!stdin || stdin.destroyed || stdin.writableEnded) return;
    stdin.write(`${serialise(message)}\n`);
  }

  private onLine(line: Buffer): void {
    const text = decodeUtf8(line);
    if (text === null) return;
    let message: unknown;
    try {
      message = parseLossless(text);
    } catch {
      return;
    }
    if (!isRecord(message) || own(message, "jsonrpc") !== "2.0") return;
    const id = own(message, "id");
    if (typeof own(message, "method") === "string") {
      // A request from the server. A report declares no capabilities, so decline.
      if (id !== undefined && id !== null) this.write({ jsonrpc: "2.0", id, error: { code: -32601, message: "Method not found" } });
      return;
    }
    if (typeof id !== "number") return;
    const resolve = this.pending.get(id);
    if (!resolve) return;
    this.pending.delete(id);
    const error = own(message, "error");
    const result = own(message, "result");
    if (isRecord(error)) {
      const code = own(error, "code");
      const text2 = own(error, "message");
      resolve({ kind: "error", code: typeof code === "number" ? code : 0, message: typeof text2 === "string" ? text2 : "", data: own(error, "data") });
    } else if (isRecord(result)) resolve({ kind: "result", result });
    else resolve({ kind: "closed", detail: "a response carried neither a result object nor an error" });
  }

  request(method: string, params: Json | undefined, timeoutMs: number): Promise<Outcome> {
    if (this.closed !== null) return Promise.resolve({ kind: "closed", detail: this.closed });
    const id = this.nextId++;
    return new Promise<Outcome>((resolve) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        this.write({ jsonrpc: "2.0", method: "notifications/cancelled", params: { requestId: id, reason: "timeout" } });
        resolve({ kind: "timeout" });
      }, timeoutMs);
      this.pending.set(id, (outcome) => {
        clearTimeout(timer);
        resolve(outcome);
      });
      this.write(params === undefined ? { jsonrpc: "2.0", id, method } : { jsonrpc: "2.0", id, method, params });
    });
  }

  notify(method: string): void {
    this.write({ jsonrpc: "2.0", method });
  }
}

function describe(outcome: Outcome): string {
  switch (outcome.kind) {
    case "result":
      return "answered, but not usefully";
    case "error":
      return `JSON-RPC error ${String(outcome.code)} (${printable(outcome.message, 120)})`;
    case "timeout":
      return "no reply in time";
    case "closed":
      return outcome.detail;
  }
}

function implementation(value: unknown): { name: string; version: string } | null {
  if (!isRecord(value)) return null;
  const name = own(value, "name");
  const version = own(value, "version");
  return { name: typeof name === "string" ? name : "", version: typeof version === "string" ? version : "" };
}

/** Top-level arguments whose schema allows a string somewhere, and which rules cover them. */
function argumentCoverage(policy: Policy, tool: string, definition: Json): { name: string; guards: string[] }[] {
  const schema = own(definition, "inputSchema");
  const properties = isRecord(schema) ? own(schema, "properties") : undefined;
  if (!isRecord(properties)) return [];
  const rules = policy.rulesFor(tool);
  return Object.keys(properties)
    .filter((name) => {
      const property = properties[name];
      if (!isRecord(property)) return true;
      const type = own(property, "type");
      const types = Array.isArray(type) ? type : [type];
      // No type, a string, or a container that may hold strings.
      return types.some((entry) => entry === undefined || entry === "string" || entry === "array" || entry === "object");
    })
    .map((name) => ({ name, guards: rules.filter((rule) => rule.arg.match(name) !== null).map((rule) => `arguments[${String(rule.index)}].${rule.kind}`) }));
}

function toEntry(policy: Policy, kind: EntryKind, definition: unknown): ReportEntry {
  const verdict: EntryVerdict = policy.entry(kind, definition);
  const entry: ReportEntry = { name: verdict.name, visible: verdict.ok, rule: verdict.rule, why: verdict.why, sha256: verdict.hash, bytes: verdict.bytes, notes: verdict.notes };
  if (kind === "tool" && isRecord(definition)) {
    const annotations = own(definition, "annotations");
    entry.readOnlyHint = isRecord(annotations) ? own(annotations, "readOnlyHint") : undefined;
    entry.arguments = argumentCoverage(policy, verdict.name, definition);
  }
  return entry;
}

export async function buildReport(options: ReportOptions): Promise<Report> {
  const { policy } = options;
  const child = startServer({ command: options.command, args: options.args, env: options.env, ...(options.cwd === undefined ? {} : { cwd: options.cwd }), stderr: "inherit" });
  const wire = new Wire(child, policy.frameBytes);
  try {
    const clientInfo = { name: NAME, version: VERSION };
    const meta = (version: string): Json => ({
      "io.modelcontextprotocol/protocolVersion": version,
      "io.modelcontextprotocol/clientInfo": clientInfo,
      "io.modelcontextprotocol/clientCapabilities": {},
    });

    // The stdio compatibility probe: server/discover first, initialize if that is not understood.
    let version = MODERN_VERSION;
    let discover = await wire.request("server/discover", { _meta: meta(version) }, options.startupTimeoutMs);
    if (discover.kind === "error" && discover.code === -32022 && isRecord(discover.data)) {
      const supported = own(discover.data, "supported");
      const newest = (Array.isArray(supported) ? supported : []).filter((entry): entry is string => typeof entry === "string" && entry >= "2026-").sort().at(-1);
      if (newest !== undefined) {
        version = newest;
        discover = await wire.request("server/discover", { _meta: meta(version) }, options.timeoutMs);
      }
    }

    let era: Report["era"];
    let handshake: Json;
    let request: (method: string, params: Json) => Promise<Outcome>;
    if (discover.kind === "result" && Array.isArray(own(discover.result, "supportedVersions"))) {
      era = "modern";
      handshake = discover.result;
      request = (method, params) => wire.request(method, { ...params, _meta: meta(version) }, options.timeoutMs);
    } else {
      if (discover.kind === "closed") throw new Error(discover.detail);
      const initialize = await wire.request("initialize", { protocolVersion: LEGACY_VERSION, capabilities: {}, clientInfo }, options.startupTimeoutMs);
      if (initialize.kind !== "result") throw new Error(`the server answered neither server/discover nor initialize: ${describe(initialize)}`);
      era = "legacy";
      handshake = initialize.result;
      const negotiated = own(handshake, "protocolVersion");
      version = typeof negotiated === "string" ? negotiated : LEGACY_VERSION;
      wire.notify("notifications/initialized");
      request = (method, params) => wire.request(method, params, options.timeoutMs);
    }

    const unavailable: string[] = [];
    const list = async (method: string, field: string, kind: EntryKind): Promise<ReportEntry[]> => {
      const entries: ReportEntry[] = [];
      let cursor: unknown = undefined;
      for (let page = 0; page < MAX_PAGES; page++) {
        const outcome = await request(method, typeof cursor === "string" ? { cursor } : {});
        if (outcome.kind !== "result") {
          unavailable.push(`${method}: ${describe(outcome)}`);
          return entries;
        }
        const items = own(outcome.result, field);
        if (Array.isArray(items)) for (const item of items) entries.push(toEntry(policy, kind, item));
        cursor = own(outcome.result, "nextCursor");
        if (typeof cursor !== "string") return entries;
      }
      unavailable.push(`${method}: more than ${String(MAX_PAGES)} pages; stopped`);
      return entries;
    };

    const instructionsText = own(handshake, "instructions");
    let instructions: Report["instructions"] = null;
    if (typeof instructionsText === "string") {
      const verdict = policy.instructions(instructionsText);
      instructions = { bytes: Buffer.byteLength(instructionsText), sha256: sha256(instructionsText), passed: verdict.ok, rule: verdict.rule };
    }
    const handshakeMeta = own(handshake, "_meta");
    const server = implementation(own(handshake, "serverInfo")) ?? implementation(isRecord(handshakeMeta) ? own(handshakeMeta, "io.modelcontextprotocol/serverInfo") : undefined);

    return {
      tool: { name: NAME, version: VERSION },
      era,
      protocolVersion: version,
      server,
      policySha256: policy.hash,
      instructions,
      tools: await list("tools/list", "tools", "tool"),
      resources: await list("resources/list", "resources", "resource"),
      resourceTemplates: await list("resources/templates/list", "resourceTemplates", "resourceTemplate"),
      prompts: await list("prompts/list", "prompts", "prompt"),
      unavailable,
    };
  } finally {
    await stopServer(child);
  }
}

function section(title: string, entries: ReportEntry[], policy: Policy, lines: string[]): void {
  const visible = entries.filter((entry) => entry.visible).length;
  lines.push("", `${title}: ${String(visible)} visible, ${String(entries.length - visible)} hidden`);
  const width = Math.min(40, Math.max(0, ...entries.map((entry) => printable(entry.name, 60).length)));
  for (const entry of entries) {
    const name = printable(entry.name, 60).padEnd(width);
    if (entry.visible) {
      const hint = title === "Tools" ? `  readOnlyHint: ${entry.readOnlyHint === undefined ? "absent" : printable(JSON.stringify(entry.readOnlyHint) ?? "", 12)}` : "";
      lines.push(`  visible  ${name}${hint}  ${String(entry.bytes)} B  ${entry.sha256.slice(0, 12)}`);
      if (policy.argumentRules.length > 0 && entry.arguments && entry.arguments.length > 0) {
        const guarded = entry.arguments.filter((arg) => arg.guards.length > 0);
        const unguarded = entry.arguments.filter((arg) => arg.guards.length === 0);
        if (guarded.length > 0) lines.push(`           guarded: ${guarded.map((arg) => `${printable(arg.name, 40)} (${arg.guards.join(", ")})`).join("; ")}`);
        if (unguarded.length > 0) lines.push(`           no guard: ${unguarded.map((arg) => printable(arg.name, 40)).join(", ")}`);
      }
    } else {
      lines.push(`  hidden   ${name}  ${entry.why} [${entry.rule}]`);
    }
    for (const note of entry.notes) lines.push(`           note: ${note}`);
  }
}

/** Plain text for a terminal. Every string from the server goes through `printable`. */
export function renderReport(report: Report, policy: Policy): string {
  const lines: string[] = [];
  const server = report.server ? `${printable(report.server.name, 60)} ${printable(report.server.version, 30)}` : "(did not say)";
  lines.push(`${NAME} ${VERSION} report`);
  lines.push(`server: ${server}, protocol ${printable(report.protocolVersion, 20)} (${report.era === "modern" ? "per-request metadata" : "initialize handshake"})`);
  lines.push(`policy: sha256 ${report.policySha256.slice(0, 12)}${policy.isEmpty ? " (no rules: everything known passes)" : ""}`);
  if (report.instructions) {
    const { bytes, passed, rule } = report.instructions;
    lines.push(`instructions: ${String(bytes)} B, sha256 ${report.instructions.sha256.slice(0, 12)}, ${passed ? "passed to the client as written" : `stripped [${rule}]`}`);
  } else lines.push("instructions: none");

  section("Tools", report.tools, policy, lines);
  section("Resources", report.resources, policy, lines);
  section("Resource templates", report.resourceTemplates, policy, lines);
  section("Prompts", report.prompts, policy, lines);

  lines.push("", "Also in force");
  const denied = policy.input.methods?.deny ?? [];
  const allowed = policy.input.methods?.allow ?? [];
  lines.push(`  methods: ${policy.passUnknownMethods ? "unknown methods pass" : "unknown methods are refused"}${allowed.length > 0 ? `; also allowed: ${allowed.join(", ")}` : ""}${denied.length > 0 ? `; denied: ${denied.join(", ")}` : ""}`);
  lines.push(`  known methods: ${String(KNOWN_METHODS.c2s.request.length + KNOWN_METHODS.c2s.notification.length)} from the client, ${String(KNOWN_METHODS.s2c.request.length + KNOWN_METHODS.s2c.notification.length)} from the server`);
  lines.push(`  size limits: request ${policy.requestBytes ?? "none"}, response ${policy.responseBytes ?? "none"}, frame ${String(policy.frameBytes)} bytes`);
  lines.push(`  argument rules: ${String(policy.argumentRules.length)}`);
  lines.push(`  secret redaction in results: ${policy.redactSecrets ? `on (${String(SECRET_FORMATS.length)} formats)` : "off"}`);

  for (const problem of report.unavailable) lines.push(`  not listed: ${printable(problem, 200)}`);

  lines.push("", "Read this before trusting the above");
  if (policy.readOnly) {
    lines.push("  Read-only mode goes by readOnlyHint, which is the server's own claim. A server that lies");
    lines.push("  about it gets its tool listed. Check the visible tools against source you trust.");
  }
  lines.push("  This is a filter on MCP messages, not a sandbox. The server process can do anything your");
  lines.push("  user can, whatever is listed here. Descriptions of visible entries reach the model as written.");
  return `${lines.join("\n")}\n`;
}
