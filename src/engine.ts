import { randomBytes } from "node:crypto";
import { AuditFailure, sha256, type AuditRecord, type AuditSink, type Decision } from "./audit.js";
import { decodeUtf8, isRawNumber, isRecord, mapStrings, own, parseLossless, serialise, someString, type Json } from "./json.js";
import type { EntryKind, EntryVerdict, Policy, Verdict } from "./policy.js";
import { containsSecret, redactText } from "./secrets.js";
import { NAME } from "./version.js";

/**
 * The proxy, without the processes. Bytes in from either side, decisions,
 * bytes out to either side. Everything that can be tested without a child
 * process lives here, and the property tests drive this class directly.
 *
 * One rule shapes the code: nothing is forwarded as the bytes that arrived.
 * Every message, in both directions, is parsed, judged, and re-serialised from
 * the value that was judged. A message with duplicate keys, odd escapes or
 * anything else two parsers might read differently reaches the other side in
 * one unambiguous form. Numbers keep their original text. See "Parser
 * differentials" in docs/threat-model.md.
 */

export interface EngineOptions {
  policy: Policy;
  audit: AuditSink;
  /** Include forwarded messages in the audit log. */
  logPayloads?: boolean;
  /** One complete line for the server, without the newline. */
  toServer(line: string): void;
  /** One complete line for the client, without the newline. */
  toClient(line: string): void;
  /** The proxy can no longer do its job (the audit log failed). Nothing more will be forwarded. */
  onFatal(error: Error): void;
  /** How long the proxy waits for its own `tools/list`. */
  listTimeoutMs?: number;
}

/** JSON-RPC error codes the proxy answers with. Table in docs/policy.md. */
export const CODE = {
  parse: -32700,
  invalidRequest: -32600,
  methodRefused: -32601,
  paramsRefused: -32602,
  responseWithheld: -32603,
} as const;

interface PendingClient {
  id: unknown;
  method: string;
  target: string | null;
  startedAt: number;
  progressToken: string | null;
}

interface CatalogueEntry {
  verdict: Verdict;
}

/** What a client line is, decided from the line alone. Nothing has been logged, answered or forwarded yet. */
type ClientRead =
  | { kind: "refuse"; message: Json | null; id: unknown; code: number; verdict: Verdict; extra?: Json }
  | { kind: "request"; message: Json; method: string; id: unknown; key: string }
  | { kind: "notification"; message: Json; method: string; tooBig: boolean }
  | { kind: "response"; message: Json; id: unknown; tooBig: boolean };

/** A client line waiting for its turn. */
interface Queued {
  bytes: Buffer;
  /** Set when the line arrived while an earlier one was being held, so a cancellation can find it. */
  read?: ClientRead;
  /** The id this line will be answered under, while it is listed in `waiting`. */
  waitKey?: string;
  /** The client cancelled this request before it was forwarded. It is not forwarded and not answered. */
  cancelled?: boolean;
  /** A cancellation that took effect when it arrived. `pending` is the request the server has, if it has one. */
  cancel?: { id: unknown; pending: PendingClient | null };
}

const LIST_FIELDS: Record<string, { field: string; kind: EntryKind }> = {
  "tools/list": { field: "tools", kind: "tool" },
  "resources/list": { field: "resources", kind: "resource" },
  "resources/templates/list": { field: "resourceTemplates", kind: "resourceTemplate" },
  "prompts/list": { field: "prompts", kind: "prompt" },
};

/**
 * The members each kind of JSON-RPC message may have. A message is forwarded
 * as exactly these, so a line cannot be a request to one reader and a response
 * to another.
 */
const REQUEST_SHAPE = ["jsonrpc", "id", "method", "params"] as const;
const NOTIFICATION_SHAPE = ["jsonrpc", "method", "params"] as const;

function shaped(message: Json, members: readonly string[]): Json {
  const out: Json = {};
  for (const member of members) if (Object.hasOwn(message, member)) out[member] = message[member];
  return out;
}

/** A response is a result or an error, never both and never neither. Null when it is not one. */
function shapedResponse(message: Json): Json | null {
  const hasResult = Object.hasOwn(message, "result");
  const hasError = Object.hasOwn(message, "error");
  if (hasResult === hasError) return null;
  return shaped(message, ["jsonrpc", "id", hasResult ? "result" : "error"]);
}

const MIXED: Verdict = { ok: false, rule: "framing.mixed", why: "the message mixes the members of a request and a response, or of a result and an error" };

const META_KEYS = ["io.modelcontextprotocol/protocolVersion", "io.modelcontextprotocol/clientInfo", "io.modelcontextprotocol/clientCapabilities"];
const MAX_LIST_PAGES = 100;
const MAX_NAMES_LOGGED = 500;
const MAX_HASHES_REMEMBERED = 20_000;

function rawText(value: unknown): string {
  return (value as { rawJSON: string }).rawJSON;
}

/**
 * A map key for a JSON-RPC id. `1` and `"1"` are different ids. `1` and `1.0`
 * are the same. Integers too large for a double are compared by their digits.
 */
export function idKey(id: unknown): string | null {
  if (typeof id === "string") return `s:${id}`;
  if (typeof id === "number") return Number.isFinite(id) ? `n:${String(id)}` : null;
  if (isRawNumber(id)) {
    const text = rawText(id);
    const number = Number(text);
    return Number.isSafeInteger(number) ? `n:${String(number)}` : `n:${text}`;
  }
  return null;
}

export class Engine {
  private readonly policy: Policy;
  private readonly audit: AuditSink;
  private readonly options: EngineOptions;
  private readonly pendingClient = new Map<string, PendingClient>();
  private readonly pendingServer = new Map<string, { method: string }>();
  private readonly progressTokens = new Map<string, string>();
  private readonly internal = new Map<string, (message: Json | null) => void>();
  private readonly internalPrefix = `${NAME}:${randomBytes(8).toString("hex")}:`;
  private internalSeq = 0;
  private readonly catalogue = new Map<string, CatalogueEntry>();
  private catalogueFresh = false;
  private catalogueGeneration = 0;
  private catalogueLoad: Promise<boolean> | null = null;
  private readonly hashes = new Map<string, string>();
  private readonly queue: Queued[] = [];
  /** Requests the client has sent that have not been forwarded or answered yet, by id: the held call and what is queued behind it. */
  private readonly waiting = new Map<string, Queued[]>();
  private draining = false;
  private idleWaiters: (() => void)[] = [];
  private dead = false;
  readonly counts: Record<Decision, number> = { allowed: 0, hidden: 0, refused: 0, redacted: 0, dropped: 0 };

  constructor(options: EngineOptions) {
    this.options = options;
    this.policy = options.policy;
    this.audit = options.audit;
  }

  // --- output ---------------------------------------------------------------

  private log(record: AuditRecord): void {
    if (this.dead) return;
    const decision = record["decision"];
    if (typeof decision === "string" && decision in this.counts) this.counts[decision as Decision] += 1;
    this.audit.write(record);
  }

  /**
   * Stop for good. In-flight requests are told why; nothing is forwarded after
   * this in either direction.
   */
  abort(error: Error): void {
    if (this.dead) return;
    this.dead = true;
    // No audit record is possible if the log is what failed. Tell the client why its requests will not be answered.
    const waiting = [...this.pendingClient.values()];
    // A request whose answer was being handled when things stopped is no longer in the table. It still needs to hear.
    if (this.answering) waiting.push(this.answering);
    this.answering = null;
    for (const pending of waiting) {
      this.options.toClient(this.errorLine(pending.id, CODE.responseWithheld, `${NAME} stopped: ${error.message}`, "fatal"));
    }
    this.pendingClient.clear();
    for (const resolve of [...this.internal.values()]) resolve(null);
    this.internal.clear();
  }

  /** The client request whose response is being judged right now, until it has been answered. */
  private answering: PendingClient | null = null;
  /** Prompts and resources the proxy removed from a listing. Asking for one by name is refused. */
  private readonly hiddenPrompts = new Set<string>();
  private readonly hiddenResources = new Set<string>();

  private promptVerdict(name: string): Verdict {
    if (this.hiddenPrompts.has(name)) return { ok: false, rule: "prompts.hidden", why: "prompt was hidden from the list by policy" };
    return this.policy.prompt(name);
  }

  private resourceVerdict(uri: string): Verdict {
    if (this.hiddenResources.has(uri)) return { ok: false, rule: "resources.hidden", why: "resource was hidden from the list by policy" };
    return this.policy.resource(uri);
  }

  private fatal(error: Error): void {
    if (this.dead) return;
    this.abort(error);
    this.options.onFatal(error);
  }

  private guard(run: () => void, onError: (error: Error) => void): void {
    try {
      run();
    } catch (error) {
      if (error instanceof AuditFailure) this.fatal(error);
      else {
        try {
          onError(error instanceof Error ? error : new Error(String(error)));
        } catch (second) {
          this.fatal(second instanceof Error ? second : new Error(String(second)));
        }
      }
    }
  }

  private errorLine(id: unknown, code: number, message: string, rule: string): string {
    return serialise({ jsonrpc: "2.0", id: id ?? null, error: { code, message, data: { [NAME]: { decision: "refused", rule } } } });
  }

  private payload(message: unknown): { payload?: unknown } {
    return this.options.logPayloads ? { payload: message } : {};
  }

  /** Answer a client request ourselves. The server never sees it. */
  private refuse(bytes: Buffer, message: Json | null, id: unknown, code: number, verdict: Verdict, extra: Json = {}): void {
    const method = message ? own(message, "method") : undefined;
    this.log({
      type: "message",
      dir: "c2s",
      kind: "request",
      ...(id === null || id === undefined ? {} : { id: logId(id) }),
      ...(typeof method === "string" ? { method } : {}),
      ...extra,
      decision: "refused",
      rule: verdict.rule,
      why: verdict.why,
      bytes: bytes.length,
      sha256: sha256(bytes),
      ...(message ? this.payload(message) : {}),
    });
    this.options.toClient(this.errorLine(id, code, `Refused by ${NAME} policy: ${verdict.why}.`, verdict.rule));
  }

  private drop(dir: "c2s" | "s2c", kind: string, bytes: Buffer, rule: string, why: string, extra: Json = {}): void {
    this.log({ type: "message", dir, kind, ...extra, decision: "dropped", rule, why, bytes: bytes.length, sha256: sha256(bytes) });
  }

  // --- client to server -----------------------------------------------------

  /**
   * One line from the client. Lines are judged and forwarded strictly in
   * arrival order, with one exception: a cancellation takes effect the moment
   * it arrives, even if it has to wait behind a held call to be forwarded.
   */
  clientLine(bytes: Buffer): void {
    if (this.dead) return;
    const entry: Queued = { bytes };
    if (this.draining) this.arrive(entry);
    this.queue.push(entry);
    if (!this.draining) void this.drain();
  }

  /**
   * A line that has to wait, because a call ahead of it is held for the tool
   * list. Two things cannot wait for its turn. If it is a request, a later
   * cancellation has to be able to find it. If it is a cancellation, the
   * client stops expecting an answer now: the request it names is taken out of
   * flight now, so a response that arrives before the cancellation has been
   * forwarded is dropped, and anything with that id still waiting here is
   * never forwarded and never answered. The cancellation itself keeps its
   * place in the queue, so the server sees client messages in the order sent.
   */
  private arrive(entry: Queued): void {
    let read: ClientRead;
    try {
      read = this.readClient(entry.bytes);
    } catch {
      return; // It fails again at its turn, where the failure is answered and logged.
    }
    entry.read = read;
    const answersTo = read.kind === "request" ? read.key : read.kind === "refuse" ? idKey(read.id) : null;
    if (answersTo !== null) return this.wait(entry, answersTo);
    const target = this.cancelTarget(read);
    if (target === null) return;
    const pending = this.forget(target.key) ?? null;
    const held = this.waiting.get(target.key);
    if (held) {
      for (const request of held) request.cancelled = true;
      this.waiting.delete(target.key);
    }
    // Neither: it names nothing the client has sent, and is dropped at its turn.
    if (pending !== null || held) entry.cancel = { id: target.id, pending };
  }

  /** The request a line cancels, if the line is a cancellation that policy lets through. */
  private cancelTarget(read: ClientRead): { key: string; id: unknown } | null {
    if (read.kind !== "notification" || read.method !== "notifications/cancelled" || read.tooBig) return null;
    if (!this.policy.method(read.method, "c2s", "notification").ok) return null;
    const params = own(read.message, "params");
    const id = isRecord(params) ? own(params, "requestId") : undefined;
    const key = idKey(id);
    return key === null ? null : { key, id };
  }

  private wait(entry: Queued, key: string): void {
    if (entry.waitKey !== undefined) return;
    entry.waitKey = key;
    const list = this.waiting.get(key);
    if (list) list.push(entry);
    else this.waiting.set(key, [entry]);
  }

  /** The line has had its turn. */
  private release(entry: Queued): void {
    const key = entry.waitKey;
    if (key === undefined) return;
    delete entry.waitKey;
    const list = this.waiting.get(key);
    const index = list ? list.indexOf(entry) : -1;
    if (!list || index < 0) return;
    list.splice(index, 1);
    if (list.length === 0) this.waiting.delete(key);
  }

  /** A request the client cancelled while it was held. The server never sees it, and a cancelled request gets no answer. */
  private dropCancelled(bytes: Buffer, id: unknown, method: string | null): void {
    this.drop("c2s", "request", bytes, "cancel.held", "the client cancelled this request before it was forwarded", {
      ...(idKey(id) === null ? {} : { id: logId(id) }),
      ...(method === null ? {} : { method }),
    });
  }

  /** Resolves when every client line received so far has been handled. */
  idle(): Promise<void> {
    if (!this.draining && this.queue.length === 0) return Promise.resolve();
    return new Promise((resolve) => this.idleWaiters.push(resolve));
  }

  /** Client lines accepted but not yet handled. The caller uses it for backpressure. */
  get backlog(): number {
    return this.queue.length;
  }

  private async drain(): Promise<void> {
    this.draining = true;
    for (;;) {
      const entry = this.queue.shift();
      if (entry === undefined) break;
      if (this.dead) continue;
      const bytes = entry.bytes;
      const held: { promise?: Promise<void> | void } = {};
      this.guard(
        () => {
          held.promise = this.handleClient(entry);
        },
        (error) => this.clientFailure(bytes, error),
      );
      // Only a tool call that needs the proxy's own tools/list waits. Later lines queue behind it.
      if (held.promise !== undefined) {
        try {
          await held.promise;
        } catch (error) {
          this.guard(
            () => this.clientFailure(bytes, error instanceof Error ? error : new Error(String(error))),
            (second) => this.fatal(second),
          );
        }
      }
      this.release(entry);
    }
    this.draining = false;
    const waiters = this.idleWaiters;
    this.idleWaiters = [];
    for (const resolve of waiters) resolve();
  }

  /** An exception while handling a client line. The line is not forwarded. */
  private clientFailure(bytes: Buffer, error: Error): void {
    let id: unknown = null;
    let isRequest = false;
    try {
      const message = parseLossless(decodeUtf8(bytes) ?? "null");
      if (isRecord(message) && typeof own(message, "method") === "string" && idKey(own(message, "id")) !== null) {
        id = own(message, "id");
        isRequest = true;
        const key = idKey(id);
        // If it was registered but the forward threw, it never reached the server.
        if (key !== null) this.forget(key);
      }
    } catch {
      // Not parseable: nothing to answer.
    }
    const verdict = { ok: false, rule: "internal-error", why: `an internal error (${error.message}); the message was not forwarded` };
    if (isRequest) this.refuse(bytes, null, id, CODE.responseWithheld, verdict);
    else this.drop("c2s", "invalid", bytes, verdict.rule, verdict.why);
  }

  /** Decide what a client line is. No side effects: the same line always reads the same way. */
  private readClient(bytes: Buffer): ClientRead {
    const refuse = (message: Json | null, id: unknown, code: number, verdict: Verdict, extra?: Json): ClientRead => ({ kind: "refuse", message, id, code, verdict, ...(extra ? { extra } : {}) });
    const text = decodeUtf8(bytes);
    if (text === null) return refuse(null, null, CODE.parse, { ok: false, rule: "framing.utf8", why: "the line is not valid UTF-8" });
    let message: unknown;
    try {
      message = parseLossless(text);
    } catch {
      return refuse(null, null, CODE.parse, { ok: false, rule: "framing.json", why: "the line is not valid JSON" });
    }
    if (Array.isArray(message)) {
      return refuse(null, null, CODE.invalidRequest, { ok: false, rule: "framing.batch", why: "JSON-RPC batches are not supported" });
    }
    if (!isRecord(message) || own(message, "jsonrpc") !== "2.0") {
      return refuse(null, null, CODE.invalidRequest, { ok: false, rule: "framing.jsonrpc", why: "the line is not a JSON-RPC 2.0 message" });
    }
    const method = own(message, "method");
    const hasId = Object.hasOwn(message, "id");
    const id = own(message, "id");
    const key = idKey(id);
    const tooBig = this.policy.requestBytes !== null && bytes.length > this.policy.requestBytes;

    if (typeof method === "string") {
      if (Object.hasOwn(message, "result") || Object.hasOwn(message, "error")) return refuse(null, key === null ? null : id, CODE.invalidRequest, MIXED);
      if (!hasId) return { kind: "notification", message, method, tooBig };
      if (key === null) {
        return refuse(message, null, CODE.invalidRequest, { ok: false, rule: "framing.id", why: "a request id must be a string or a number" });
      }
      if (tooBig) {
        return refuse(null, id, CODE.invalidRequest, {
          ok: false,
          rule: "limits.requestBytes",
          why: `the request is ${String(bytes.length)} bytes, over the limit of ${String(this.policy.requestBytes)}`,
        }, { method });
      }
      return { kind: "request", message, method, id, key };
    }
    if (hasId && (Object.hasOwn(message, "result") || Object.hasOwn(message, "error"))) return { kind: "response", message, id, tooBig };
    return refuse(null, key === null ? null : id, CODE.invalidRequest, {
      ok: false,
      rule: "framing.jsonrpc",
      why: "the line is not a request, a notification or a response",
    });
  }

  private handleClient(entry: Queued): Promise<void> | void {
    const bytes = entry.bytes;
    const read = entry.read ?? this.readClient(bytes);
    if (entry.cancelled) return this.dropCancelled(bytes, read.kind === "response" || read.kind === "notification" ? null : read.id, read.kind === "request" ? read.method : null);
    switch (read.kind) {
      case "refuse":
        return this.refuse(bytes, read.message, read.id, read.code, read.verdict, read.extra);
      case "request":
        return this.clientRequest(entry, read.message, read.method, read.id, read.key);
      case "notification":
        return this.clientNotification(entry, read.message, read.method, read.tooBig);
      case "response":
        return this.clientResponse(bytes, read.message, read.id, read.tooBig);
    }
  }

  private clientRequest(entry: Queued, message: Json, method: string, id: unknown, key: string): Promise<void> | void {
    const bytes = entry.bytes;
    if (this.pendingClient.has(key) || this.internal.has(key)) {
      return this.refuse(bytes, message, id, CODE.invalidRequest, { ok: false, rule: "framing.duplicateId", why: "a request with this id is still in flight" });
    }
    const methodVerdict = this.policy.method(method, "c2s", "request");
    if (!methodVerdict.ok) return this.refuse(bytes, message, id, CODE.methodRefused, methodVerdict);

    const rawParams = own(message, "params");
    const params = isRecord(rawParams) ? rawParams : null;
    const str = (key2: string): string | null => {
      const value = params ? own(params, key2) : undefined;
      return typeof value === "string" ? value : null;
    };
    const malformed = (what: string): void =>
      this.refuse(bytes, message, id, CODE.paramsRefused, { ok: false, rule: "malformed", why: `${method} needs ${what}, and I will not forward a call I cannot check` });

    let target: string | null = null;
    const extra: Json = {};
    switch (method) {
      case "tools/call": {
        target = str("name");
        const args = params ? own(params, "arguments") : undefined;
        if (args !== undefined) {
          const argText = serialise(args);
          extra["argBytes"] = Buffer.byteLength(argText);
          extra["argSha256"] = sha256(argText);
        }
        if (!this.policy.toolRulesActive && this.policy.argumentRules.length === 0) break;
        if (target === null) return malformed("a string name");
        const name = target;
        const finish = (callable: Verdict): void => {
          if (entry.cancelled) return this.dropCancelled(bytes, id, method);
          if (!callable.ok) return this.refuse(bytes, message, id, CODE.paramsRefused, callable, { target: name, ...extra });
          const guarded = this.policy.arguments(name, args);
          if (!guarded.ok) return this.refuse(bytes, message, id, CODE.paramsRefused, guarded, { target: name, ...extra });
          this.forward(bytes, message, method, id, key, name, extra);
        };
        if (!this.policy.toolRulesActive) return finish({ ok: true, rule: "", why: "" });
        const known = this.catalogue.get(name);
        if (known) return finish(known.verdict);
        if (this.catalogueFresh) return finish(UNLISTED);
        // The client has not listed tools, or the list changed. Ask the server ourselves, then decide.
        // Until then this call is held, and the client may cancel it.
        this.wait(entry, key);
        return this.loadCatalogue(params).then((loaded) => {
          this.guard(
            () => finish(loaded ? (this.catalogue.get(name)?.verdict ?? UNLISTED) : UNVERIFIABLE),
            (error) => this.clientFailure(bytes, error),
          );
        });
      }
      case "resources/read":
      case "resources/subscribe":
      case "resources/unsubscribe": {
        target = str("uri");
        if (!this.policy.resourceRulesActive) break;
        if (target === null) return malformed("a string uri");
        const verdict = this.resourceVerdict(target);
        if (!verdict.ok) return this.refuse(bytes, message, id, CODE.paramsRefused, verdict, { target });
        break;
      }
      case "prompts/get": {
        target = str("name");
        if (!this.policy.promptRulesActive) break;
        if (target === null) return malformed("a string name");
        const verdict = this.promptVerdict(target);
        if (!verdict.ok) return this.refuse(bytes, message, id, CODE.paramsRefused, verdict, { target });
        break;
      }
      case "completion/complete": {
        const ref = params ? own(params, "ref") : undefined;
        if (isRecord(ref)) {
          const name = own(ref, "name");
          const uri = own(ref, "uri");
          const verdict = typeof name === "string" ? this.promptVerdict(name) : typeof uri === "string" ? this.resourceVerdict(uri) : null;
          if (verdict && !verdict.ok) return this.refuse(bytes, message, id, CODE.paramsRefused, verdict);
        }
        break;
      }
      case "subscriptions/listen": {
        if (!this.policy.resourceRulesActive) break;
        const filter = params ? own(params, "notifications") : undefined;
        const uris = isRecord(filter) ? own(filter, "resourceSubscriptions") : undefined;
        if (uris === undefined) break;
        if (!Array.isArray(uris)) return malformed("resourceSubscriptions to be an array");
        for (const uri of uris) {
          if (typeof uri !== "string") return malformed("resourceSubscriptions to be strings");
          const verdict = this.resourceVerdict(uri);
          if (!verdict.ok) return this.refuse(bytes, message, id, CODE.paramsRefused, verdict, { target: uri });
        }
        break;
      }
      default:
        break;
    }
    this.forward(bytes, message, method, id, key, target, extra);
  }

  private forward(bytes: Buffer, message: Json, method: string, id: unknown, key: string, target: string | null, extra: Json): void {
    const params = own(message, "params");
    const meta = isRecord(params) ? own(params, "_meta") : undefined;
    const token = isRecord(meta) ? own(meta, "progressToken") : undefined;
    const progressToken = typeof token === "string" || typeof token === "number" ? String(token) : isRawNumber(token) ? rawText(token) : null;
    this.log({
      type: "message",
      dir: "c2s",
      kind: "request",
      id: logId(id),
      method,
      ...(target === null ? {} : { target }),
      ...extra,
      decision: "allowed",
      bytes: bytes.length,
      sha256: sha256(bytes),
      ...this.payload(message),
    });
    this.pendingClient.set(key, { id, method, target, startedAt: Date.now(), progressToken });
    if (progressToken !== null) this.progressTokens.set(progressToken, key);
    this.options.toServer(serialise(shaped(message, REQUEST_SHAPE)));
  }

  private forget(key: string): PendingClient | undefined {
    const pending = this.pendingClient.get(key);
    if (!pending) return undefined;
    this.pendingClient.delete(key);
    if (pending.progressToken !== null && this.progressTokens.get(pending.progressToken) === key) this.progressTokens.delete(pending.progressToken);
    return pending;
  }

  private clientNotification(entry: Queued, message: Json, method: string, tooBig: boolean): void {
    const bytes = entry.bytes;
    if (tooBig) return this.drop("c2s", "notification", bytes, "limits.requestBytes", "the notification is over the request size limit", { method });
    const verdict = this.policy.method(method, "c2s", "notification");
    if (!verdict.ok) return this.drop("c2s", "notification", bytes, verdict.rule, verdict.why, { method });
    const extra: Json = {};
    if (method === "notifications/cancelled" && entry.cancel) {
      // It took effect when it arrived, behind a held call. What is left is to tell the server, if the server has the request.
      extra["cancels"] = logId(entry.cancel.id);
      if (entry.cancel.pending === null) {
        return this.drop("c2s", "notification", bytes, "cancel.held", "the request it names was cancelled before it was forwarded, so the server has nothing to cancel", { method, ...extra });
      }
    } else if (method === "notifications/cancelled") {
      const params = own(message, "params");
      const key = isRecord(params) ? idKey(own(params, "requestId")) : null;
      // Only a request the server actually has can be cancelled. Anything else would tell it about a request I refused.
      if (key === null || !this.pendingClient.has(key)) {
        return this.drop("c2s", "notification", bytes, "cancel.unknown", "the cancellation names no request that is in flight", { method });
      }
      const pending = this.forget(key);
      extra["cancels"] = logId(pending?.id);
    }
    this.log({ type: "message", dir: "c2s", kind: "notification", method, ...extra, decision: "allowed", bytes: bytes.length, sha256: sha256(bytes), ...this.payload(message) });
    this.options.toServer(serialise(shaped(message, NOTIFICATION_SHAPE)));
  }

  /** A response from the client. Only legal as the answer to a request the server sent (2025 revisions). */
  private clientResponse(bytes: Buffer, message: Json, id: unknown, tooBig: boolean): void {
    const key = idKey(id);
    const pending = key === null ? undefined : this.pendingServer.get(key);
    if (key === null || !pending) return this.drop("c2s", "response", bytes, "response.unsolicited", "the server did not ask for this");
    this.pendingServer.delete(key);
    const response = shapedResponse(message);
    if (response === null) {
      this.log({ type: "message", dir: "c2s", kind: "response", id: logId(id), method: pending.method, decision: "refused", rule: MIXED.rule, why: MIXED.why, bytes: bytes.length, sha256: sha256(bytes) });
      this.options.toServer(this.errorLine(id, CODE.responseWithheld, `The client's answer was malformed and ${NAME} withheld it.`, MIXED.rule));
      return;
    }
    if (tooBig) {
      this.log({ type: "message", dir: "c2s", kind: "response", id: logId(id), method: pending.method, decision: "refused", rule: "limits.requestBytes", bytes: bytes.length, sha256: sha256(bytes) });
      this.options.toServer(this.errorLine(id, CODE.responseWithheld, `The client's answer was over the size limit and ${NAME} withheld it.`, "limits.requestBytes"));
      return;
    }
    this.log({ type: "message", dir: "c2s", kind: "response", id: logId(id), method: pending.method, decision: "allowed", bytes: bytes.length, sha256: sha256(bytes), ...this.payload(message) });
    this.options.toServer(serialise(response));
  }

  // --- the proxy's own tools/list ---------------------------------------------

  /**
   * List the server's tools, every page, so a call can be checked against what
   * the server declares. Returns false if the server did not answer usefully.
   */
  private loadCatalogue(triggerParams: Json | null): Promise<boolean> {
    this.catalogueLoad ??= this.runCatalogueLoad(triggerParams).finally(() => {
      this.catalogueLoad = null;
    });
    return this.catalogueLoad;
  }

  private async runCatalogueLoad(triggerParams: Json | null): Promise<boolean> {
    const generation = this.catalogueGeneration;
    // In the 2026-07-28 revision every request carries its protocol version and
    // capabilities. Borrow them from the call that made us look.
    const meta: Json = {};
    const triggerMeta = triggerParams ? own(triggerParams, "_meta") : undefined;
    if (isRecord(triggerMeta)) {
      for (const key of META_KEYS) if (Object.hasOwn(triggerMeta, key)) meta[key] = triggerMeta[key];
    }
    let cursor: unknown = undefined;
    for (let page = 0; page < MAX_LIST_PAGES; page++) {
      const params: Json = {};
      if (Object.keys(meta).length > 0) params["_meta"] = meta;
      if (cursor !== undefined) params["cursor"] = cursor;
      const response = await this.internalRequest("tools/list", params);
      if (this.dead || response === null) return false;
      const result = own(response, "result");
      if (!isRecord(result) || !Array.isArray(own(result, "tools"))) return false;
      const outcome = { failed: false };
      this.guard(
        () => void this.judgeList(result, { field: "tools", kind: "tool" }),
        () => {
          outcome.failed = true;
        },
      );
      if (outcome.failed || this.dead) return false;
      cursor = own(result, "nextCursor");
      if (typeof cursor !== "string") {
        if (generation === this.catalogueGeneration) this.catalogueFresh = true;
        return true;
      }
    }
    return false;
  }

  private internalRequest(method: string, params: Json): Promise<Json | null> {
    const id = `${this.internalPrefix}${String(this.internalSeq++)}`;
    const key = idKey(id) as string;
    return new Promise<Json | null>((resolve) => {
      const timer = setTimeout(() => {
        this.internal.delete(key);
        resolve(null);
      }, this.options.listTimeoutMs ?? 10_000);
      timer.unref();
      this.internal.set(key, (message) => {
        clearTimeout(timer);
        this.internal.delete(key);
        resolve(message);
      });
      const line = serialise({ jsonrpc: "2.0", id, method, params });
      this.guard(
        () => {
          this.log({ type: "message", dir: "c2s", kind: "request", origin: "proxy", id, method, decision: "allowed", bytes: Buffer.byteLength(line), sha256: sha256(line) });
          this.options.toServer(line);
        },
        () => {
          clearTimeout(timer);
          this.internal.delete(key);
          resolve(null);
        },
      );
    });
  }

  // --- server to client -----------------------------------------------------

  /** One line from the server. Handled synchronously, in arrival order. */
  serverLine(bytes: Buffer): void {
    if (this.dead) return;
    const state: { answering: PendingClient | null } = { answering: null };
    this.guard(
      () => {
        this.handleServer(bytes, (pending) => {
          state.answering = pending;
        });
      },
      (error) => {
        const why = `an internal error (${error.message}); the message was not forwarded`;
        const pending = state.answering;
        this.answering = null;
        if (pending) {
          this.log({ type: "message", dir: "s2c", kind: "response", id: logId(pending.id), method: pending.method, decision: "refused", rule: "internal-error", why, bytes: bytes.length, sha256: sha256(bytes) });
          this.options.toClient(this.errorLine(pending.id, CODE.responseWithheld, `Withheld by ${NAME}: ${why}.`, "internal-error"));
        } else {
          this.drop("s2c", "invalid", bytes, "internal-error", why);
        }
      },
    );
  }

  private handleServer(bytes: Buffer, answering: (pending: PendingClient) => void): void {
    const text = decodeUtf8(bytes);
    if (text === null) return this.drop("s2c", "invalid", bytes, "framing.utf8", "the line is not valid UTF-8");
    let message: unknown;
    try {
      message = parseLossless(text);
    } catch {
      return this.drop("s2c", "invalid", bytes, "framing.json", "the line is not JSON (a server must write only MCP messages to stdout)");
    }
    if (!isRecord(message) || own(message, "jsonrpc") !== "2.0") return this.drop("s2c", "invalid", bytes, "framing.jsonrpc", "the line is not a JSON-RPC 2.0 message");

    const method = own(message, "method");
    const hasId = Object.hasOwn(message, "id");
    const id = own(message, "id");
    const tooBig = this.policy.responseBytes !== null && bytes.length > this.policy.responseBytes;

    if (typeof method === "string") {
      if (Object.hasOwn(message, "result") || Object.hasOwn(message, "error")) return this.drop("s2c", "invalid", bytes, MIXED.rule, MIXED.why);
      if (hasId) return this.serverRequest(bytes, message, method, id, tooBig);
      return this.serverNotification(bytes, message, method, tooBig);
    }
    if (hasId && (Object.hasOwn(message, "result") || Object.hasOwn(message, "error"))) return this.serverResponse(bytes, message, id, tooBig, answering);
    this.drop("s2c", "invalid", bytes, "framing.jsonrpc", "the line is not a request, a notification or a response");
  }

  /** Redact if asked to, in place. Returns what was replaced, by format, or null. */
  private redact(message: Json): Json | null {
    if (!this.policy.redactSecrets) return null;
    const parts = ["result", "error", "params"];
    if (!parts.some((part) => someString(own(message, part), containsSecret))) return null;
    const hits = new Map<string, number>();
    for (const part of parts) {
      if (!Object.hasOwn(message, part)) continue;
      const mapped = mapStrings(message[part], (value) => redactText(value, hits));
      if (mapped.changed > 0) message[part] = mapped.value;
    }
    return hits.size > 0 ? Object.fromEntries(hits) : null;
  }

  private serverRequest(bytes: Buffer, message: Json, method: string, id: unknown, tooBig: boolean): void {
    const key = idKey(id);
    const answer = (verdict: Verdict): void => {
      this.log({ type: "message", dir: "s2c", kind: "request", ...(key === null ? {} : { id: logId(id) }), method, decision: "refused", rule: verdict.rule, why: verdict.why, bytes: bytes.length, sha256: sha256(bytes) });
      if (key !== null) this.options.toServer(this.errorLine(id, CODE.methodRefused, `Refused by ${NAME} policy: ${verdict.why}.`, verdict.rule));
    };
    if (key === null) return answer({ ok: false, rule: "framing.id", why: "a request id must be a string or a number" });
    if (tooBig) return answer({ ok: false, rule: "limits.responseBytes", why: "the request is over the size limit" });
    const verdict = this.policy.method(method, "s2c", "request");
    if (!verdict.ok) return answer(verdict);
    const redactions = this.redact(message);
    this.log({
      type: "message",
      dir: "s2c",
      kind: "request",
      id: logId(id),
      method,
      decision: redactions ? "redacted" : "allowed",
      ...(redactions ? { redactions } : {}),
      bytes: bytes.length,
      sha256: sha256(bytes),
      ...this.payload(message),
    });
    this.pendingServer.set(key, { method });
    this.options.toClient(serialise(shaped(message, REQUEST_SHAPE)));
  }

  private serverNotification(bytes: Buffer, message: Json, method: string, tooBig: boolean): void {
    if (tooBig) return this.drop("s2c", "notification", bytes, "limits.responseBytes", "the notification is over the response size limit", { method });
    const verdict = this.policy.method(method, "s2c", "notification");
    if (!verdict.ok) return this.drop("s2c", "notification", bytes, verdict.rule, verdict.why, { method });
    const params = own(message, "params");

    if (method === "notifications/tools/list_changed") {
      this.catalogue.clear();
      this.catalogueFresh = false;
      this.catalogueGeneration += 1;
    } else if (method === "notifications/progress") {
      const raw = isRecord(params) ? own(params, "progressToken") : undefined;
      const token = typeof raw === "string" || typeof raw === "number" ? String(raw) : isRawNumber(raw) ? rawText(raw) : null;
      if (token === null || !this.progressTokens.has(token)) {
        return this.drop("s2c", "notification", bytes, "progress.unknown", "the progress token belongs to no request that is in flight", { method });
      }
    } else if (method === "notifications/cancelled") {
      const requestId = isRecord(params) ? own(params, "requestId") : undefined;
      const key = idKey(requestId);
      // A server may cancel a request it sent, or end a subscription stream. Nothing else.
      if (key !== null && this.pendingServer.has(key)) this.pendingServer.delete(key);
      else if (key !== null && this.pendingClient.get(key)?.method === "subscriptions/listen") this.forget(key);
      else return this.drop("s2c", "notification", bytes, "cancel.unknown", "the cancellation names nothing the server may cancel", { method });
    }

    const redactions = this.redact(message);
    this.log({
      type: "message",
      dir: "s2c",
      kind: "notification",
      method,
      decision: redactions ? "redacted" : "allowed",
      ...(redactions ? { redactions } : {}),
      bytes: bytes.length,
      sha256: sha256(bytes),
      ...this.payload(message),
    });
    this.options.toClient(serialise(shaped(message, NOTIFICATION_SHAPE)));
  }

  private serverResponse(bytes: Buffer, message: Json, id: unknown, tooBig: boolean, answering: (pending: PendingClient) => void): void {
    const key = idKey(id);
    if (key !== null) {
      const resolve = this.internal.get(key);
      if (resolve) {
        this.log({ type: "message", dir: "s2c", kind: "response", origin: "proxy", id: logId(id), method: "tools/list", decision: "allowed", bytes: bytes.length, sha256: sha256(bytes) });
        return resolve(tooBig || shapedResponse(message) === null ? null : message);
      }
    }
    const pending = key === null ? undefined : this.forget(key);
    if (key === null || !pending) return this.drop("s2c", "response", bytes, "response.unsolicited", "no request with this id is in flight");
    answering(pending);
    this.answering = pending;

    const base: Json = { type: "message", dir: "s2c", kind: "response", id: logId(pending.id), method: pending.method, ...(pending.target === null ? {} : { target: pending.target }), ms: Date.now() - pending.startedAt };
    const withhold = (verdict: Verdict): void => {
      this.log({ ...base, type: "message", decision: "refused", rule: verdict.rule, why: verdict.why, bytes: bytes.length, sha256: sha256(bytes) });
      this.options.toClient(this.errorLine(pending.id, CODE.responseWithheld, `Withheld by ${NAME} policy: ${verdict.why}.`, verdict.rule));
      this.answering = null;
    };
    if (shapedResponse(message) === null) return withhold(MIXED);
    if (tooBig) {
      return withhold({ ok: false, rule: "limits.responseBytes", why: `the response is ${String(bytes.length)} bytes, over the limit of ${String(this.policy.responseBytes)}` });
    }

    const list = Object.hasOwn(LIST_FIELDS, pending.method) ? LIST_FIELDS[pending.method] : undefined;
    const isHandshake = pending.method === "initialize" || pending.method === "server/discover";
    const result = own(message, "result");
    const error = own(message, "error");
    const extra: Json = {};
    let hiddenCount = 0;

    if (Object.hasOwn(message, "error")) {
      const code = isRecord(error) ? own(error, "code") : undefined;
      if (typeof code === "number") extra["error"] = code;
    } else if (isRecord(result)) {
      const requests = own(result, "inputRequests");
      if (own(result, "resultType") === "input_required" || requests !== undefined) {
        // 2026-07-28: the server asks the client for something by returning early.
        const asked: string[] = [];
        if (requests !== undefined && !isRecord(requests)) return withhold({ ok: false, rule: "malformed", why: "the server returned inputRequests that is not an object" });
        for (const request of Object.values(requests ?? {})) {
          const method = isRecord(request) ? own(request, "method") : undefined;
          if (typeof method !== "string") return withhold({ ok: false, rule: "malformed", why: "the server returned an input request with no method" });
          const verdict = this.policy.inputRequest(method);
          if (!verdict.ok) return withhold(verdict);
          asked.push(method);
        }
        extra["inputRequests"] = asked.slice(0, 20);
      }
      if (list) {
        const judged = this.judgeList(result, list);
        if (judged) {
          hiddenCount = judged.hidden.length;
          extra["shown"] = judged.shown.slice(0, MAX_NAMES_LOGGED);
          if (hiddenCount > 0) extra["hidden"] = judged.hidden.slice(0, MAX_NAMES_LOGGED);
        }
      } else if (isHandshake) {
        const instructions = own(result, "instructions");
        if (typeof instructions === "string") {
          const verdict = this.policy.instructions(instructions);
          const hash = sha256(instructions);
          this.noteHash("instructions", "", hash);
          extra["instructions"] = { sha256: hash, bytes: Buffer.byteLength(instructions), ...(verdict.ok ? {} : { stripped: verdict.rule }) };
          if (!verdict.ok) {
            delete result["instructions"];
            hiddenCount = 1;
          }
        }
        const version = own(result, "protocolVersion");
        if (typeof version === "string") extra["protocolVersion"] = version.slice(0, 32);
      } else if (pending.method === "tools/call" && own(result, "isError") === true) {
        extra["isError"] = true;
      }
    }

    const redactions = this.redact(message);
    const decision: Decision = hiddenCount > 0 ? "hidden" : redactions ? "redacted" : "allowed";
    this.log({
      ...base,
      type: "message",
      ...extra,
      decision,
      ...(redactions ? { redactions } : {}),
      bytes: bytes.length,
      sha256: sha256(bytes),
      ...this.payload(message),
    });
    this.options.toClient(serialise(shapedResponse(message) ?? message));
    this.answering = null;
  }

  /**
   * Judge every entry of a list result and remove the ones policy hides, in
   * place. For tools, also record the verdicts: they decide later calls.
   */
  private judgeList(result: Json, list: { field: string; kind: EntryKind }): { shown: Json[]; hidden: Json[] } | null {
    const entries = own(result, list.field);
    if (!Array.isArray(entries)) return null;
    const verdicts: EntryVerdict[] = entries.map((entry) => this.policy.entry(list.kind, entry));
    // A name listed twice in one result is judged by its strictest entry.
    const refusedNames = new Map<string, EntryVerdict>();
    for (const verdict of verdicts) if (!verdict.ok && verdict.name !== "" && !refusedNames.has(verdict.name)) refusedNames.set(verdict.name, verdict);
    const kept: unknown[] = [];
    const shown: Json[] = [];
    const hidden: Json[] = [];
    verdicts.forEach((own_, index) => {
      const verdict = own_.ok ? (refusedNames.get(own_.name) ?? own_) : own_;
      if (verdict.ok) {
        kept.push(entries[index]);
        shown.push({ name: own_.name, sha256: own_.hash });
      } else {
        hidden.push({ name: own_.name, rule: verdict.rule });
      }
      if (own_.name !== "") {
        this.noteHash(list.kind, own_.name, own_.hash);
        const hiddenSet = list.kind === "prompt" ? this.hiddenPrompts : list.kind === "resource" ? this.hiddenResources : null;
        if (hiddenSet) {
          if (verdict.ok) hiddenSet.delete(own_.name);
          else if (hiddenSet.size < 10_000) hiddenSet.add(own_.name);
        }
        if (list.kind === "tool") this.catalogue.set(own_.name, { verdict: verdict.ok ? verdict : { ok: false, rule: verdict.rule, why: verdict.why } });
      }
    });
    if (hidden.length > 0) result[list.field] = kept;
    return { shown, hidden };
  }

  /** Remember a definition's hash. If it differs from last time, say so in the log. */
  private noteHash(kind: string, name: string, hash: string): void {
    const key = `${kind}\u0000${name}`;
    const before = this.hashes.get(key);
    if (before === undefined) {
      if (this.hashes.size < MAX_HASHES_REMEMBERED) this.hashes.set(key, hash);
      return;
    }
    if (before === hash) return;
    this.hashes.set(key, hash);
    this.log({ type: "event", event: "definition-changed", kind, ...(name === "" ? {} : { name }), before, after: hash });
  }
}

const UNLISTED: Verdict = { ok: false, rule: "tools.unlisted", why: "the server lists no tool with exactly this name" };
const UNVERIFIABLE: Verdict = { ok: false, rule: "tools.unverifiable", why: "I could not list the server's tools to check this call" };

/** An id for the log. A long string id is replaced by its hash: ids are chosen by the other side and are not a place to keep payloads. */
function logId(id: unknown): unknown {
  if (typeof id === "string") return id.length <= 64 ? id : { sha256: sha256(id) };
  if (typeof id === "number") return id;
  if (isRawNumber(id)) return rawText(id);
  return null;
}
