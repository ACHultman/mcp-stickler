import { createHash } from "node:crypto";
import { readFileSync, realpathSync, statSync } from "node:fs";
import path from "node:path";
import { GlobSet } from "./glob.js";
import { checkDeny, checkPath, checkUrl, parseHostEntry, type PathRule, type UrlRule } from "./guards.js";
import { isRecord, own, serialise, someString, type Json } from "./json.js";
import { firstHiddenChar } from "./text.js";

/** A policy that cannot be understood. The caller exits; nothing is forwarded. */
export class PolicyError extends Error {}

export interface ListRule {
  allow?: string[];
  deny?: string[];
}

export interface ArgumentRuleInput {
  /** Glob over tool names. Default `*`. */
  tool?: string;
  /** Glob over argument keys, at any depth. */
  arg: string;
  path?: { roots: string[] };
  url?: { hosts: string[]; schemes?: string[] };
  /** A regular expression; a string under `arg` that matches is refused. */
  deny?: string;
  flags?: string;
}

/** The policy file, and what the flags build. Every key is optional. */
export interface PolicyInput {
  readOnly?: boolean;
  tools?: ListRule;
  resources?: ListRule;
  prompts?: ListRule;
  methods?: ListRule & { unknown?: "refuse" | "pass" };
  limits?: { requestBytes?: number; responseBytes?: number; frameBytes?: number; definitionBytes?: number };
  arguments?: ArgumentRuleInput[];
  redactSecrets?: boolean;
  instructions?: "pass" | "strip";
  hiddenText?: "pass" | "refuse";
  log?: { path?: string; payloads?: boolean };
  passEnv?: string[] | "all";
}

export const DEFAULT_FRAME_BYTES = 64 * 1024 * 1024;

export type Direction = "c2s" | "s2c";
export type MessageKind = "request" | "notification";

/**
 * Methods this proxy understands well enough to vouch for. The union of the
 * 2025-11-25 and 2026-07-28 schemas, by direction, without the experimental
 * tasks methods.
 */
export const KNOWN_METHODS: Record<Direction, Record<MessageKind, readonly string[]>> = {
  c2s: {
    request: [
      "initialize",
      "ping",
      "server/discover",
      "tools/list",
      "tools/call",
      "resources/list",
      "resources/templates/list",
      "resources/read",
      "resources/subscribe",
      "resources/unsubscribe",
      "prompts/list",
      "prompts/get",
      "completion/complete",
      "logging/setLevel",
      "subscriptions/listen",
    ],
    notification: ["notifications/initialized", "notifications/cancelled", "notifications/progress", "notifications/roots/list_changed"],
  },
  s2c: {
    request: ["ping", "sampling/createMessage", "elicitation/create", "roots/list"],
    notification: [
      "notifications/cancelled",
      "notifications/progress",
      "notifications/message",
      "notifications/tools/list_changed",
      "notifications/resources/list_changed",
      "notifications/prompts/list_changed",
      "notifications/resources/updated",
      "notifications/subscriptions/acknowledged",
      "notifications/elicitation/complete",
    ],
  },
};

/** Methods a server may ask for inside an `input_required` result (2026-07-28). */
export const KNOWN_INPUT_REQUESTS: readonly string[] = ["sampling/createMessage", "elicitation/create", "roots/list"];

export interface Verdict {
  ok: boolean;
  /** Short machine-readable rule name, for the audit log. */
  rule: string;
  /** One sentence for a human or a model. Empty when ok. */
  why: string;
}

const OK: Verdict = { ok: true, rule: "", why: "" };

function no(rule: string, why: string): Verdict {
  return { ok: false, rule, why };
}

interface CompiledArgumentRule {
  index: number;
  tool: GlobSet;
  arg: GlobSet;
  argGlob: string;
  kind: "path" | "url" | "deny";
  path?: PathRule;
  url?: UrlRule;
  deny?: RegExp;
}

// --- validation -----------------------------------------------------------

function fail(where: string, problem: string): never {
  throw new PolicyError(`${where}: ${problem}`);
}

function keys(value: unknown, where: string, allowed: readonly string[]): Json {
  if (!isRecord(value)) fail(where, "must be an object");
  for (const key of Object.keys(value)) {
    if (!allowed.includes(key)) fail(where, `unknown key "${key}" (known: ${allowed.join(", ")})`);
  }
  return value;
}

function strings(value: unknown, where: string): string[] {
  if (!Array.isArray(value) || !value.every((item): item is string => typeof item === "string" && item.length > 0)) {
    fail(where, "must be an array of non-empty strings");
  }
  return value;
}

function bool(value: unknown, where: string): boolean {
  if (typeof value !== "boolean") fail(where, "must be true or false");
  return value;
}

function bytes(value: unknown, where: string): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value <= 0) fail(where, "must be a positive whole number of bytes");
  return value;
}

function oneOf<T extends string>(value: unknown, where: string, options: readonly T[]): T {
  if (typeof value !== "string" || !(options as readonly string[]).includes(value)) fail(where, `must be one of: ${options.join(", ")}`);
  return value as T;
}

function listRule(value: unknown, where: string, extra: readonly string[] = []): ListRule {
  const record = keys(value, where, ["allow", "deny", ...extra]);
  const allow = own(record, "allow");
  if (Array.isArray(allow) && allow.length === 0) {
    fail(`${where}.allow`, "is empty. An allow list with nothing on it would allow everything, which is surely not what was meant. Remove the key or list something");
  }
  const rule: ListRule = {};
  if (own(record, "allow") !== undefined) rule.allow = strings(own(record, "allow"), `${where}.allow`);
  if (own(record, "deny") !== undefined) rule.deny = strings(own(record, "deny"), `${where}.deny`);
  return rule;
}

/** Check the shape of a policy. Throws `PolicyError` on anything unrecognised. */
export function validatePolicy(value: unknown, where = "policy"): PolicyInput {
  const record = keys(value, where, [
    "$schema",
    "readOnly",
    "tools",
    "resources",
    "prompts",
    "methods",
    "limits",
    "arguments",
    "redactSecrets",
    "instructions",
    "hiddenText",
    "log",
    "passEnv",
  ]);
  const policy: PolicyInput = {};
  const get = (key: string): unknown => own(record, key);

  if (get("readOnly") !== undefined) policy.readOnly = bool(get("readOnly"), `${where}.readOnly`);
  for (const key of ["tools", "resources", "prompts"] as const) {
    if (get(key) !== undefined) policy[key] = listRule(get(key), `${where}.${key}`);
  }
  if (get("methods") !== undefined) {
    const methods: PolicyInput["methods"] = listRule(get("methods"), `${where}.methods`, ["unknown"]);
    const unknown = own(get("methods") as Json, "unknown");
    if (unknown !== undefined) methods.unknown = oneOf(unknown, `${where}.methods.unknown`, ["refuse", "pass"]);
    policy.methods = methods;
  }
  if (get("limits") !== undefined) {
    const limits = keys(get("limits"), `${where}.limits`, ["requestBytes", "responseBytes", "frameBytes", "definitionBytes"]);
    policy.limits = {};
    for (const key of ["requestBytes", "responseBytes", "frameBytes", "definitionBytes"] as const) {
      if (own(limits, key) !== undefined) policy.limits[key] = bytes(own(limits, key), `${where}.limits.${key}`);
    }
  }
  if (get("arguments") !== undefined) {
    const list = get("arguments");
    if (!Array.isArray(list)) fail(`${where}.arguments`, "must be an array of rules");
    policy.arguments = list.map((entry, index) => argumentRule(entry, `${where}.arguments[${String(index)}]`));
  }
  if (get("redactSecrets") !== undefined) policy.redactSecrets = bool(get("redactSecrets"), `${where}.redactSecrets`);
  if (get("instructions") !== undefined) policy.instructions = oneOf(get("instructions"), `${where}.instructions`, ["pass", "strip"]);
  if (get("hiddenText") !== undefined) policy.hiddenText = oneOf(get("hiddenText"), `${where}.hiddenText`, ["pass", "refuse"]);
  if (get("log") !== undefined) {
    const log = keys(get("log"), `${where}.log`, ["path", "payloads"]);
    policy.log = {};
    const logPath = own(log, "path");
    if (logPath !== undefined) {
      if (typeof logPath !== "string" || logPath.length === 0) fail(`${where}.log.path`, "must be a non-empty string");
      policy.log.path = logPath;
    }
    if (own(log, "payloads") !== undefined) policy.log.payloads = bool(own(log, "payloads"), `${where}.log.payloads`);
  }
  if (get("passEnv") !== undefined) {
    policy.passEnv = get("passEnv") === "all" ? "all" : strings(get("passEnv"), `${where}.passEnv`);
  }
  return policy;
}

function argumentRule(value: unknown, where: string): ArgumentRuleInput {
  const record = keys(value, where, ["tool", "arg", "path", "url", "deny", "flags"]);
  const arg = own(record, "arg");
  if (typeof arg !== "string" || arg.length === 0) fail(`${where}.arg`, "must be a non-empty glob over argument names");
  const rule: ArgumentRuleInput = { arg };
  const tool = own(record, "tool");
  if (tool !== undefined) {
    if (typeof tool !== "string" || tool.length === 0) fail(`${where}.tool`, "must be a non-empty glob over tool names");
    rule.tool = tool;
  }
  const kinds = ["path", "url", "deny"].filter((kind) => own(record, kind) !== undefined);
  if (kinds.length !== 1) fail(where, "must have exactly one of: path, url, deny");
  if (own(record, "path") !== undefined) {
    const inner = keys(own(record, "path"), `${where}.path`, ["roots"]);
    const roots = strings(own(inner, "roots"), `${where}.path.roots`);
    if (roots.length === 0) fail(`${where}.path.roots`, "needs at least one directory");
    rule.path = { roots };
  }
  if (own(record, "url") !== undefined) {
    const inner = keys(own(record, "url"), `${where}.url`, ["hosts", "schemes"]);
    const hosts = strings(own(inner, "hosts"), `${where}.url.hosts`);
    if (hosts.length === 0) fail(`${where}.url.hosts`, "needs at least one host");
    rule.url = { hosts };
    if (own(inner, "schemes") !== undefined) rule.url.schemes = strings(own(inner, "schemes"), `${where}.url.schemes`);
  }
  if (own(record, "deny") !== undefined) {
    const deny = own(record, "deny");
    if (typeof deny !== "string" || deny.length === 0) fail(`${where}.deny`, "must be a regular expression");
    rule.deny = deny;
  }
  const flags = own(record, "flags");
  if (flags !== undefined) {
    if (rule.deny === undefined) fail(`${where}.flags`, "only applies to a deny pattern");
    if (typeof flags !== "string" || !/^[imsu]*$/.test(flags)) fail(`${where}.flags`, "may contain only i, m, s, u");
    rule.flags = flags;
  }
  return rule;
}

/**
 * Read a policy file. Relative paths inside it (path roots, the log) are made
 * absolute against the file's own directory, so the policy means the same
 * thing wherever the proxy is started from.
 */
export function loadPolicyFile(file: string): PolicyInput {
  const absolute = path.resolve(file);
  let text: string;
  try {
    text = readFileSync(absolute, "utf8");
  } catch (error) {
    throw new PolicyError(`cannot read policy file ${absolute}: ${(error as Error).message}`);
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch (error) {
    throw new PolicyError(`policy file ${absolute} is not valid JSON: ${(error as Error).message}`);
  }
  const policy = validatePolicy(parsed, path.basename(absolute));
  const base = path.dirname(absolute);
  for (const rule of policy.arguments ?? []) {
    if (rule.path) rule.path.roots = rule.path.roots.map((root) => path.resolve(base, root));
  }
  if (policy.log?.path !== undefined) policy.log.path = path.resolve(base, policy.log.path);
  return policy;
}

function mergeList(a: ListRule | undefined, b: ListRule | undefined): ListRule | undefined {
  if (!a && !b) return undefined;
  const allow = [...(a?.allow ?? []), ...(b?.allow ?? [])];
  const deny = [...(a?.deny ?? []), ...(b?.deny ?? [])];
  return { ...(allow.length > 0 ? { allow } : {}), ...(deny.length > 0 ? { deny } : {}) };
}

/**
 * Combine the file with the flags. Lists are joined, so a flag can add an
 * allow or a deny entry but cannot remove one from the file. Single values
 * from flags replace the file's.
 */
export function mergePolicy(file: PolicyInput, flags: PolicyInput): PolicyInput {
  const merged: PolicyInput = { ...file };
  for (const key of ["readOnly", "redactSecrets", "instructions", "hiddenText"] as const) {
    if (flags[key] !== undefined) Object.assign(merged, { [key]: flags[key] });
  }
  for (const key of ["tools", "resources", "prompts"] as const) {
    const list = mergeList(file[key], flags[key]);
    if (list) merged[key] = list;
  }
  const methods = mergeList(file.methods, flags.methods);
  const unknown = flags.methods?.unknown ?? file.methods?.unknown;
  if (methods || unknown) merged.methods = { ...methods, ...(unknown ? { unknown } : {}) };
  if (file.limits || flags.limits) merged.limits = { ...file.limits, ...flags.limits };
  if (file.arguments || flags.arguments) merged.arguments = [...(file.arguments ?? []), ...(flags.arguments ?? [])];
  if (file.log || flags.log) merged.log = { ...file.log, ...flags.log };
  if (flags.passEnv !== undefined) {
    merged.passEnv = flags.passEnv === "all" || file.passEnv === "all" ? "all" : [...(file.passEnv ?? []), ...flags.passEnv];
  }
  return merged;
}

// --- the compiled policy --------------------------------------------------

function sha256(text: string): string {
  return createHash("sha256").update(text).digest("hex");
}

/** Serialise with sorted keys, so the hash does not depend on key order. */
export function stable(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(stable).join(",")}]`;
  if (isRecord(value)) {
    return `{${Object.keys(value)
      .sort()
      .map((key) => `${JSON.stringify(key)}:${stable(value[key])}`)
      .join(",")}}`;
  }
  return serialise(value) ?? "null";
}

export interface EntryVerdict extends Verdict {
  name: string;
  /** SHA-256 of the entry's definition, keys sorted. */
  hash: string;
  bytes: number;
  /** Things worth a human's attention that did not change the verdict. */
  notes: string[];
}

export type EntryKind = "tool" | "resource" | "resourceTemplate" | "prompt";

const NAME_FIELD: Record<EntryKind, string> = { tool: "name", resource: "uri", resourceTemplate: "uriTemplate", prompt: "name" };

export class Policy {
  readonly input: PolicyInput;
  readonly hash: string;
  readonly readOnly: boolean;
  readonly redactSecrets: boolean;
  readonly stripInstructions: boolean;
  readonly refuseHiddenText: boolean;
  readonly passUnknownMethods: boolean;
  readonly frameBytes: number;
  readonly requestBytes: number | null;
  readonly responseBytes: number | null;
  readonly definitionBytes: number | null;
  readonly argumentRules: readonly CompiledArgumentRule[];
  /** True when a `tools/call` must be checked against what the server listed. */
  readonly toolRulesActive: boolean;
  readonly resourceRulesActive: boolean;
  readonly promptRulesActive: boolean;
  private readonly lists: Record<"tools" | "resources" | "prompts" | "methods", { allow: GlobSet; deny: GlobSet }>;

  /**
   * @param cwd the working directory the server runs in. Relative path
   * arguments are resolved against it.
   */
  constructor(
    input: PolicyInput,
    readonly cwd: string = process.cwd(),
  ) {
    this.input = validatePolicy(input);
    this.hash = sha256(stable(this.input));
    this.readOnly = input.readOnly ?? false;
    this.redactSecrets = input.redactSecrets ?? false;
    this.stripInstructions = input.instructions === "strip";
    this.refuseHiddenText = input.hiddenText === "refuse";
    this.passUnknownMethods = input.methods?.unknown === "pass";
    this.frameBytes = input.limits?.frameBytes ?? DEFAULT_FRAME_BYTES;
    this.requestBytes = input.limits?.requestBytes ?? null;
    this.responseBytes = input.limits?.responseBytes ?? null;
    this.definitionBytes = input.limits?.definitionBytes ?? null;
    const compileList = (rule: ListRule | undefined): { allow: GlobSet; deny: GlobSet } => ({
      allow: new GlobSet(rule?.allow ?? []),
      deny: new GlobSet(rule?.deny ?? []),
    });
    this.lists = {
      tools: compileList(input.tools),
      resources: compileList(input.resources),
      prompts: compileList(input.prompts),
      methods: compileList(input.methods),
    };
    this.argumentRules = (input.arguments ?? []).map((rule, index) => this.compileArgumentRule(rule, index));
    this.toolRulesActive =
      this.readOnly ||
      this.lists.tools.allow.size > 0 ||
      this.lists.tools.deny.size > 0 ||
      this.definitionBytes !== null ||
      this.refuseHiddenText ||
      // An argument rule is chosen by tool name. It only means something if the name is one the server listed, exactly.
      this.argumentRules.length > 0;
    const entryRules = this.definitionBytes !== null || this.refuseHiddenText;
    this.resourceRulesActive = this.lists.resources.allow.size > 0 || this.lists.resources.deny.size > 0 || entryRules;
    this.promptRulesActive = this.lists.prompts.allow.size > 0 || this.lists.prompts.deny.size > 0 || entryRules;
  }

  /** True when the policy changes nothing a bare proxy would not. */
  get isEmpty(): boolean {
    return (
      !this.toolRulesActive &&
      !this.resourceRulesActive &&
      !this.promptRulesActive &&
      this.lists.methods.deny.size === 0 &&
      this.argumentRules.length === 0 &&
      !this.redactSecrets &&
      !this.stripInstructions &&
      this.requestBytes === null &&
      this.responseBytes === null
    );
  }

  private compileArgumentRule(rule: ArgumentRuleInput, index: number): CompiledArgumentRule {
    const where = `arguments[${String(index)}]`;
    const base = { index, tool: new GlobSet([rule.tool ?? "*"]), arg: new GlobSet([rule.arg]), argGlob: rule.arg };
    if (rule.path) {
      const roots = rule.path.roots.map((root) => {
        const absolute = path.resolve(this.cwd, root);
        try {
          if (!statSync(absolute).isDirectory()) fail(`${where}.path.roots`, `${absolute} is not a directory`);
          return realpathSync.native(absolute);
        } catch (error) {
          if (error instanceof PolicyError) throw error;
          return fail(`${where}.path.roots`, `${absolute} does not exist or cannot be read`);
        }
      });
      return { ...base, kind: "path", path: { roots } };
    }
    if (rule.url) {
      const hosts = rule.url.hosts.map((text) => parseHostEntry(text) ?? fail(`${where}.url.hosts`, `"${text}" is not a host, a host glob, or host:port`));
      const schemes = (rule.url.schemes ?? ["https"]).map((scheme) => scheme.toLowerCase().replace(/:$/, ""));
      return { ...base, kind: "url", url: { hosts, schemes } };
    }
    try {
      return { ...base, kind: "deny", deny: new RegExp(rule.deny ?? "", rule.flags ?? "") };
    } catch (error) {
      return fail(`${where}.deny`, `does not compile: ${(error as Error).message}`);
    }
  }

  private listed(list: "tools" | "resources" | "prompts", subject: string, noun: string): Verdict {
    const { allow, deny } = this.lists[list];
    const denied = deny.match(subject);
    if (denied !== null) return no(`${list}.deny`, `${noun} is on the deny list (${denied})`);
    if (allow.size > 0 && allow.match(subject) === null) return no(`${list}.allow`, `${noun} is not on the allow list`);
    return OK;
  }

  method(method: string, direction: Direction, kind: MessageKind): Verdict {
    const denied = this.lists.methods.deny.match(method);
    if (denied !== null) return no("methods.deny", `method ${method} is on the deny list (${denied})`);
    if (KNOWN_METHODS[direction][kind].includes(method)) return OK;
    if (this.lists.methods.allow.match(method) !== null) return OK;
    if (this.passUnknownMethods) return OK;
    return no("methods.unknown", `method ${method} is not one I know, so I refuse it by default; --allow-method '${method}' lets it through`);
  }

  /** A method named inside an `input_required` result. */
  inputRequest(method: string): Verdict {
    const denied = this.lists.methods.deny.match(method);
    if (denied !== null) return no("methods.deny", `the server asked for ${method}, which is on the deny list (${denied})`);
    if (KNOWN_INPUT_REQUESTS.includes(method) || this.lists.methods.allow.match(method) !== null || this.passUnknownMethods) return OK;
    return no("methods.unknown", `the server asked for ${method}, which is not a method I know`);
  }

  prompt(name: string): Verdict {
    return this.listed("prompts", name, "prompt");
  }

  /**
   * A resource URI. With resource rules active, a URI that contains dot
   * segments or backslashes, raw or percent-encoded, is refused before any
   * glob is tried: `file:///project/../etc/passwd` matches `file:///project/*`.
   */
  resource(uri: string): Verdict {
    if (!this.resourceRulesActive) return OK;
    // Every spelling a server might reduce this URI to by percent-decoding once, twice or three times.
    const forms = [uri];
    for (let round = 0; round < 4; round++) {
      let decoded: string;
      try {
        decoded = decodeURIComponent(forms.at(-1) as string);
      } catch {
        return no("resources.uri", "resource URI has malformed percent-encoding");
      }
      if (decoded === forms.at(-1)) break;
      if (round === 3) return no("resources.uri", "resource URI is percent-encoded more than three times over");
      forms.push(decoded);
    }
    for (const form of forms) {
      // Control characters include tab, CR and LF, which URL parsers delete: "sec\tret" is "secret" to them.
      // eslint-disable-next-line no-control-regex -- control characters are the point
      if (form.includes("\\") || /(^|\/)\.\.?(\/|$|[?#])/.test(form) || /[\u0000-\u001f\u007f]/.test(form)) {
        return no("resources.uri", "resource URI contains dot segments, a backslash or a control character");
      }
    }
    // The deny list is tried against every decoded form, ignoring case, so that
    // `NOTE://secret/1` and `note://%73ecret/1` do not walk past `note://secret/*`.
    // The allow list is tried against the URI exactly as sent.
    const { allow, deny } = this.lists.resources;
    for (const form of forms) {
      const denied = deny.matchIgnoringCase(form);
      if (denied !== null) return no("resources.deny", `resource is on the deny list (${denied})`);
    }
    if (allow.size > 0 && allow.match(uri) === null) return no("resources.allow", "resource is not on the allow list");
    return OK;
  }

  /**
   * Judge one listed entry. The whole definition is judged, not just its name:
   * annotations for read-only mode, serialised size, and every string in it for
   * hidden characters.
   */
  entry(kind: EntryKind, definition: unknown): EntryVerdict {
    const text = stable(definition);
    const base = { hash: sha256(text), bytes: Buffer.byteLength(text), notes: [] as string[] };
    if (!isRecord(definition)) return { ...no("malformed", "entry is not an object"), name: "", ...base };
    const nameValue = own(definition, NAME_FIELD[kind]);
    if (typeof nameValue !== "string" || nameValue.length === 0) return { ...no("malformed", `entry has no ${NAME_FIELD[kind]}`), name: "", ...base };
    const name = nameValue;
    const result = (verdict: Verdict): EntryVerdict => ({ ...verdict, name, ...base });

    let hidden: string | null = null;
    someString(
      definition,
      (value) => {
        hidden = firstHiddenChar(value);
        return hidden !== null;
      },
      true,
    );
    if (hidden !== null) base.notes.push(`contains a hidden or control character (${hidden as string})`);

    if (kind === "tool") {
      const verdict = this.listed("tools", name, "tool");
      if (!verdict.ok) return result(verdict);
      const annotations = own(definition, "annotations");
      const hint = isRecord(annotations) ? own(annotations, "readOnlyHint") : undefined;
      if (this.readOnly && hint !== true) {
        return result(no("readOnly", hint === undefined ? "tool does not declare readOnlyHint, and read-only mode is on" : "tool is not declared read-only, and read-only mode is on"));
      }
      if (hint === true && isRecord(annotations) && own(annotations, "destructiveHint") === true) {
        base.notes.push("declares both readOnlyHint and destructiveHint");
      }
    } else if (kind === "prompt") {
      const verdict = this.prompt(name);
      if (!verdict.ok) return result(verdict);
    } else {
      const verdict = kind === "resource" ? this.resource(name) : this.listed("resources", name, "resource template");
      if (!verdict.ok) return result(verdict);
    }

    if (this.definitionBytes !== null && base.bytes > this.definitionBytes) {
      return result(no("limits.definitionBytes", `definition is ${String(base.bytes)} bytes, over the limit of ${String(this.definitionBytes)}`));
    }
    if (this.refuseHiddenText && hidden !== null) {
      return result(no("hiddenText", `definition contains a hidden or control character (${hidden as string})`));
    }
    return result(OK);
  }

  /** Server `instructions`: null to pass, or why they are stripped. */
  instructions(text: string): Verdict {
    if (this.stripInstructions) return no("instructions", "instructions are stripped by policy");
    if (this.definitionBytes !== null && Buffer.byteLength(text) > this.definitionBytes) return no("limits.definitionBytes", "instructions are over the size limit");
    if (this.refuseHiddenText && firstHiddenChar(text) !== null) return no("hiddenText", "instructions contain a hidden or control character");
    return OK;
  }

  /** Argument rules that apply to a tool, for the report. */
  rulesFor(tool: string): readonly CompiledArgumentRule[] {
    return this.argumentRules.filter((rule) => rule.tool.match(tool) !== null);
  }

  /** Run every argument rule that applies. The first failure wins. */
  arguments(tool: string, args: unknown): Verdict {
    const rules = this.rulesFor(tool);
    if (rules.length === 0 || args === undefined) return OK;
    let verdict: Verdict = OK;
    if (!isRecord(args)) return no("arguments", "arguments is not an object, so I cannot check it");
    const visit = (value: unknown, active: readonly CompiledArgumentRule[]): boolean => {
      if (typeof value === "string") {
        for (const rule of active) {
          const reason =
            rule.kind === "path" && rule.path
              ? checkPath(value, rule.path, this.cwd)
              : rule.kind === "url" && rule.url
                ? checkUrl(value, rule.url)
                : rule.deny
                  ? checkDeny(value, rule.deny)
                  : "matched a rule I could not evaluate";
          if (reason !== null) {
            verdict = no(`arguments[${String(rule.index)}].${rule.kind}`, `an argument matching "${rule.argGlob}" ${reason}`);
            return true;
          }
        }
        return false;
      }
      if (Array.isArray(value)) return value.some((item) => visit(item, active));
      if (isRecord(value)) {
        for (const childKey of Object.keys(value)) {
          const matched = rules.filter((rule) => rule.arg.match(childKey) !== null && !active.includes(rule));
          if (visit(value[childKey], matched.length > 0 ? [...active, ...matched] : active)) return true;
        }
      }
      return false;
    };
    visit(args, []);
    return verdict;
  }
}
