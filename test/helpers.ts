import { spawn, type ChildProcess } from "node:child_process";
import { mkdtempSync, readFileSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { AuditFailure, type AuditRecord, type AuditSink } from "../src/audit.js";
import { Engine } from "../src/engine.js";
import { Policy, type PolicyInput } from "../src/policy.js";

export type Json = Record<string, unknown>;

export const CLI = fileURLToPath(new URL("../dist/cli.js", import.meta.url));
export const FIXTURE = fileURLToPath(new URL("./fixtures/server.mjs", import.meta.url));

export function tempDir(): string {
  return mkdtempSync(path.join(tmpdir(), "mcp-stickler-test-"));
}

export function readJsonl(file: string): Json[] {
  if (!existsSync(file)) return [];
  return readFileSync(file, "utf8")
    .split("\n")
    .filter((line) => line.length > 0)
    .map((line) => JSON.parse(line) as Json);
}

export const MODERN_META = {
  "io.modelcontextprotocol/protocolVersion": "2026-07-28",
  "io.modelcontextprotocol/clientInfo": { name: "test", version: "1" },
  "io.modelcontextprotocol/clientCapabilities": {},
};

// --- the engine, in memory --------------------------------------------------

export class MemoryAudit implements AuditSink {
  records: AuditRecord[] = [];
  failAfter = Infinity;
  write(record: AuditRecord): void {
    if (this.records.length >= this.failAfter) throw new AuditFailure("disk full");
    this.records.push(record);
  }
  close(): void {
    // Nothing to close.
  }
}

export interface Harness {
  engine: Engine;
  policy: Policy;
  toServer: Json[];
  toClient: Json[];
  rawToClient: string[];
  rawToServer: string[];
  audit: MemoryAudit;
  fatal: Error[];
  client(message: unknown): void;
  clientRaw(line: string | Buffer): void;
  server(message: unknown): void;
  serverRaw(line: string | Buffer): void;
  /** Take what has been sent to the server since the last call. */
  drainServer(): Json[];
  drainClient(): Json[];
}

export function harness(input: PolicyInput = {}, options: { audit?: AuditSink; logPayloads?: boolean; listTimeoutMs?: number; cwd?: string } = {}): Harness {
  const policy = new Policy(input, options.cwd);
  const audit = new MemoryAudit();
  const toServer: Json[] = [];
  const toClient: Json[] = [];
  const rawToClient: string[] = [];
  const rawToServer: string[] = [];
  const fatal: Error[] = [];
  const engine = new Engine({
    policy,
    audit: options.audit ?? audit,
    ...(options.logPayloads ? { logPayloads: true } : {}),
    listTimeoutMs: options.listTimeoutMs ?? 200,
    toServer: (line) => {
      rawToServer.push(line);
      toServer.push(JSON.parse(line) as Json);
    },
    toClient: (line) => {
      rawToClient.push(line);
      toClient.push(JSON.parse(line) as Json);
    },
    onFatal: (error) => fatal.push(error),
  });
  const bytes = (line: string | Buffer): Buffer => (typeof line === "string" ? Buffer.from(line) : line);
  return {
    engine,
    policy,
    toServer,
    toClient,
    rawToClient,
    rawToServer,
    audit,
    fatal,
    client: (message) => engine.clientLine(bytes(JSON.stringify(message))),
    clientRaw: (line) => engine.clientLine(bytes(line)),
    server: (message) => engine.serverLine(bytes(JSON.stringify(message))),
    serverRaw: (line) => engine.serverLine(bytes(line)),
    drainServer: () => toServer.splice(0),
    drainClient: () => toClient.splice(0),
  };
}

export const tool = (name: string, annotations?: Json, description = `The ${name} tool.`): Json => ({
  name,
  description,
  inputSchema: { type: "object" },
  ...(annotations ? { annotations } : {}),
});

export const req = (id: number | string, method: string, params?: Json): Json => ({ jsonrpc: "2.0", id, method, ...(params ? { params } : {}) });
export const call = (id: number | string, name: string, args: Json = {}): Json => req(id, "tools/call", { name, arguments: args });
export const result = (id: number | string, body: Json = {}): Json => ({ jsonrpc: "2.0", id, result: body });
export const note = (method: string, params?: Json): Json => ({ jsonrpc: "2.0", method, ...(params ? { params } : {}) });

// --- the real thing: CLI, child process, pipes --------------------------------

export interface Session {
  child: ChildProcess;
  dir: string;
  callsFile: string;
  logFile: string;
  stderr: () => string;
  /** Everything the client side has received, in order. */
  received: Json[];
  rawLines: string[];
  send(message: unknown): void;
  sendRaw(text: string): void;
  request(method: string, params?: Json, id?: number | string): Promise<Json>;
  waitFor(predicate: (message: Json) => boolean, ms?: number): Promise<Json>;
  calls(): Json[];
  log(): Json[];
  close(): Promise<{ code: number | null; signal: string | null }>;
  exited: Promise<{ code: number | null; signal: string | null }>;
}

export function startProxy(flags: string[], options: { modes?: string[]; fixtureArgs?: string[]; env?: Record<string, string>; command?: string[]; log?: boolean } = {}): Session {
  const dir = tempDir();
  const callsFile = path.join(dir, "calls.jsonl");
  const logFile = path.join(dir, "audit.jsonl");
  const command = options.command ?? [process.execPath, FIXTURE, ...(options.fixtureArgs ?? [])];
  const args = [CLI, ...flags, ...(options.log === false ? [] : ["--log", logFile]), "--env", `FIXTURE_CALLS=${callsFile}`, "--env", `FIXTURE_MODE=${(options.modes ?? []).join(",")}`, "--", ...command];
  const child = spawn(process.execPath, args, { stdio: ["pipe", "pipe", "pipe"], env: { ...process.env, ...options.env } });
  let stderr = "";
  child.stderr?.setEncoding("utf8");
  child.stderr?.on("data", (chunk: string) => (stderr += chunk));
  const received: Json[] = [];
  const rawLines: string[] = [];
  const waiters: { predicate: (message: Json) => boolean; resolve: (message: Json) => void }[] = [];
  let buffer = "";
  child.stdout?.setEncoding("utf8");
  child.stdout?.on("data", (chunk: string) => {
    buffer += chunk;
    for (let newline = buffer.indexOf("\n"); newline >= 0; newline = buffer.indexOf("\n")) {
      const line = buffer.slice(0, newline);
      buffer = buffer.slice(newline + 1);
      rawLines.push(line);
      const message = JSON.parse(line) as Json;
      received.push(message);
      for (let index = waiters.length - 1; index >= 0; index--) {
        const waiter = waiters[index];
        if (waiter?.predicate(message)) {
          waiters.splice(index, 1);
          waiter.resolve(message);
        }
      }
    }
  });
  child.stdin?.on("error", () => undefined);
  const exited = new Promise<{ code: number | null; signal: string | null }>((resolve) => child.once("exit", (code, signal) => resolve({ code, signal })));
  let nextId = 1000;
  const waitFor = (predicate: (message: Json) => boolean, ms = 8000): Promise<Json> => {
    const seen = received.find(predicate);
    if (seen) return Promise.resolve(seen);
    return new Promise<Json>((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error(`timed out waiting for a message. stderr: ${stderr}\nreceived: ${JSON.stringify(received).slice(0, 1500)}`)), ms);
      waiters.push({
        predicate,
        resolve: (message) => {
          clearTimeout(timer);
          resolve(message);
        },
      });
    });
  };
  const send = (message: unknown): void => void child.stdin?.write(`${JSON.stringify(message)}\n`);
  return {
    child,
    dir,
    callsFile,
    logFile,
    stderr: () => stderr,
    received,
    rawLines,
    send,
    sendRaw: (text) => void child.stdin?.write(text),
    request: (method, params, id) => {
      const requestId = id ?? nextId++;
      send({ jsonrpc: "2.0", id: requestId, method, ...(params ? { params } : {}) });
      return waitFor((message) => message["id"] === requestId && !("method" in message));
    },
    waitFor,
    calls: () => readJsonl(callsFile),
    log: () => readJsonl(logFile),
    close: () => {
      child.stdin?.end();
      return exited;
    },
    exited,
  };
}

export async function legacyHandshake(session: Session): Promise<Json> {
  const response = await session.request("initialize", { protocolVersion: "2025-11-25", capabilities: {}, clientInfo: { name: "test", version: "1" } });
  session.send({ jsonrpc: "2.0", method: "notifications/initialized" });
  return response;
}

export const sleep = (ms: number): Promise<void> => new Promise((resolve) => setTimeout(resolve, ms));
