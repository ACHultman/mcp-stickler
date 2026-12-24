import path from "node:path";
import { environmentFor, type InheritEnv } from "./env.js";
import { loadPolicyFile, mergePolicy, Policy, PolicyError, type ArgumentRuleInput, type PolicyInput } from "./policy.js";
import { EXIT_NOT_STARTED, runProxy } from "./proxy.js";
import { buildReport, renderReport } from "./report.js";
import { SECRET_FORMATS } from "./secrets.js";
import { NAME, VERSION } from "./version.js";

const HELP = `${NAME} ${VERSION}
A policy proxy for MCP stdio servers. It starts the server you name, presents
itself to the client as that server, and enforces what you allow.

Usage
  ${NAME} [options] -- <command> [args...]          run as a proxy
  ${NAME} report [options] -- <command> [args...]   show what the policy would
                                                        hide, then exit. Lists only;
                                                        calls nothing.
  ${NAME} formats                                   list the secret formats

  The command is run on this machine, as you. This filters MCP messages. It is
  not a sandbox: see docs/threat-model.md.

Tools, resources, prompts
  --read-only              list and allow only tools whose annotations say
                           readOnlyHint: true. That is the server's own claim.
  --allow-tool <globs>     only these tools (comma-separated, repeatable)
  --deny-tool <globs>      never these tools; deny beats allow
  --allow-resource <glob>  only resources whose URI matches (repeatable)
  --deny-resource <glob>   never these resource URIs
  --allow-prompt <globs>   only these prompts
  --deny-prompt <globs>    never these prompts
  Globs: * is any run of characters, ? is one. Case-sensitive.

Methods
  --deny-method <globs>    refuse these methods in either direction, for
                           example 'sampling/*' or 'elicitation/*'
  --allow-method <globs>   let these through although I do not know them
  --unknown-methods <refuse|pass>   default refuse

Arguments and results
  --path-arg <names>       argument names that hold paths (comma-separated)
  --path-root <dir>        a directory those paths must stay inside (repeatable)
  --url-arg <names>        argument names that hold URLs
  --url-host <hosts>       hosts those URLs may name: host, *.host, host:port
  --url-scheme <schemes>   default https
  --deny-arg-pattern <re>  refuse a call if any string argument matches
  --max-request-bytes <n>  largest message from the client (k and m suffixes)
  --max-response-bytes <n> largest message from the server
  --max-frame-bytes <n>    hard cap on one line; past it the session ends
                           (default 64m)
  --redact-secrets         replace well-known token formats in what the server
                           sends before the client sees it

Server text
  --strip-instructions     remove the server's instructions from the handshake
  --max-definition-bytes <n>  hide any tool, prompt or resource whose
                           definition is larger than this
  --refuse-hidden-text     hide any entry containing bidi controls, Unicode
                           tag characters or control characters

Policy file
  --config <file>          JSON with the same settings; flags add to it. There
                           is no default location. See docs/policy.md.

Audit log
  --log <file>             append one JSON line per message and decision
  --log-payloads           include message bodies (the log becomes sensitive)

Server process
  --env K=V                set a variable for the server; repeatable
  --pass-env <names>       also hand it these variables from my environment
  --pass-all-env           hand it my whole environment, secrets included
  --cwd <dir>              working directory for the server

Report
  --json                   print the report as JSON
  --timeout <ms>           per-request deadline (default 10000)
  --startup-timeout <ms>   deadline for the first reply (default 30000)

Exit codes: the server's own; 1 if I ended the session; 2 if I could not start.
`;

class UsageError extends Error {}

export interface Parsed {
  command: "proxy" | "report" | "formats" | "help" | "version";
  target: string[];
  flags: PolicyInput;
  configPath: string | null;
  env: Record<string, string>;
  passEnv: string[];
  passAllEnv: boolean;
  cwd: string | null;
  json: boolean;
  timeoutMs: number;
  startupTimeoutMs: number;
}

function parseBytes(flag: string, text: string): number {
  const match = /^([0-9]+)([km]?)$/i.exec(text);
  if (!match?.[1]) throw new UsageError(`${flag} needs a whole number of bytes, optionally with k or m.`);
  const unit = match[2]?.toLowerCase();
  const value = Number(match[1]) * (unit === "k" ? 1024 : unit === "m" ? 1024 * 1024 : 1);
  if (!Number.isSafeInteger(value) || value <= 0) throw new UsageError(`${flag} needs a positive number.`);
  return value;
}

function commaList(text: string, flag: string): string[] {
  const items = text
    .split(",")
    .map((part) => part.trim())
    .filter((part) => part.length > 0);
  // `--allow-tool "$UNSET"` must not quietly become "no allow list".
  if (items.length === 0) throw new UsageError(`${flag} was given nothing. An empty list is not a rule; I will not guess what was meant.`);
  return items;
}

/** A resource URI glob. Not split on commas, because URIs contain them. */
function oneGlob(text: string, flag: string): string[] {
  if (text.trim().length === 0) throw new UsageError(`${flag} was given nothing. An empty glob is not a rule; I will not guess what was meant.`);
  return [text];
}

export function parseArgs(argv: string[]): Parsed {
  const parsed: Parsed = {
    command: "proxy",
    target: [],
    flags: {},
    configPath: null,
    env: {},
    passEnv: [],
    passAllEnv: false,
    cwd: null,
    json: false,
    timeoutMs: 10_000,
    startupTimeoutMs: 30_000,
  };
  const flags = parsed.flags;
  const pathArgs: string[] = [];
  const pathRoots: string[] = [];
  const urlArgs: string[] = [];
  const urlHosts: string[] = [];
  const urlSchemes: string[] = [];
  const denyPatterns: string[] = [];

  let index = 0;
  const value = (flag: string): string => {
    const next = argv[++index];
    if (next === undefined) throw new UsageError(`${flag} needs a value.`);
    return next;
  };
  const milliseconds = (flag: string): number => {
    const number = Number(value(flag));
    if (!Number.isFinite(number) || number <= 0) throw new UsageError(`${flag} needs a positive number of milliseconds.`);
    return number;
  };
  const addTo = (list: "tools" | "resources" | "prompts" | "methods", side: "allow" | "deny", items: string[]): void => {
    const rule = (flags[list] ??= {});
    (rule[side] ??= []).push(...items);
  };

  if (argv[0] === "report" || argv[0] === "formats") {
    parsed.command = argv[0];
    index = 1;
  }

  for (; index < argv.length; index++) {
    const arg = argv[index] as string;
    if (arg === "--") {
      parsed.target = argv.slice(index + 1);
      break;
    }
    switch (arg) {
      case "-h":
      case "--help":
        parsed.command = "help";
        return parsed;
      case "-v":
      case "--version":
        parsed.command = "version";
        return parsed;
      case "--read-only":
        flags.readOnly = true;
        break;
      case "--allow-tool":
        addTo("tools", "allow", commaList(value(arg), arg));
        break;
      case "--deny-tool":
        addTo("tools", "deny", commaList(value(arg), arg));
        break;
      case "--allow-resource":
        addTo("resources", "allow", oneGlob(value(arg), arg));
        break;
      case "--deny-resource":
        addTo("resources", "deny", oneGlob(value(arg), arg));
        break;
      case "--allow-prompt":
        addTo("prompts", "allow", commaList(value(arg), arg));
        break;
      case "--deny-prompt":
        addTo("prompts", "deny", commaList(value(arg), arg));
        break;
      case "--allow-method":
        addTo("methods", "allow", commaList(value(arg), arg));
        break;
      case "--deny-method":
        addTo("methods", "deny", commaList(value(arg), arg));
        break;
      case "--unknown-methods": {
        const mode = value(arg);
        if (mode !== "refuse" && mode !== "pass") throw new UsageError("--unknown-methods takes refuse or pass.");
        (flags.methods ??= {}).unknown = mode;
        break;
      }
      case "--path-arg":
        pathArgs.push(...commaList(value(arg), arg));
        break;
      case "--path-root":
        pathRoots.push(path.resolve(value(arg)));
        break;
      case "--url-arg":
        urlArgs.push(...commaList(value(arg), arg));
        break;
      case "--url-host":
        urlHosts.push(...commaList(value(arg), arg));
        break;
      case "--url-scheme":
        urlSchemes.push(...commaList(value(arg), arg));
        break;
      case "--deny-arg-pattern":
        denyPatterns.push(value(arg));
        break;
      case "--max-request-bytes":
        (flags.limits ??= {}).requestBytes = parseBytes(arg, value(arg));
        break;
      case "--max-response-bytes":
        (flags.limits ??= {}).responseBytes = parseBytes(arg, value(arg));
        break;
      case "--max-frame-bytes":
        (flags.limits ??= {}).frameBytes = parseBytes(arg, value(arg));
        break;
      case "--max-definition-bytes":
        (flags.limits ??= {}).definitionBytes = parseBytes(arg, value(arg));
        break;
      case "--redact-secrets":
        flags.redactSecrets = true;
        break;
      case "--strip-instructions":
        flags.instructions = "strip";
        break;
      case "--refuse-hidden-text":
        flags.hiddenText = "refuse";
        break;
      case "--config":
        parsed.configPath = value(arg);
        break;
      case "--log":
        (flags.log ??= {}).path = path.resolve(value(arg));
        break;
      case "--log-payloads":
        (flags.log ??= {}).payloads = true;
        break;
      case "--env": {
        const pair = value(arg);
        const equals = pair.indexOf("=");
        if (equals <= 0) throw new UsageError("--env takes NAME=value.");
        parsed.env[pair.slice(0, equals)] = pair.slice(equals + 1);
        break;
      }
      case "--pass-env":
        parsed.passEnv.push(...commaList(value(arg), arg));
        break;
      case "--pass-all-env":
        parsed.passAllEnv = true;
        break;
      case "--cwd":
        parsed.cwd = path.resolve(value(arg));
        break;
      case "--json":
        parsed.json = true;
        break;
      case "--timeout":
        parsed.timeoutMs = milliseconds(arg);
        break;
      case "--startup-timeout":
        parsed.startupTimeoutMs = milliseconds(arg);
        break;
      default:
        // An unknown flag is an error, not a guess. A typo in a policy flag must not become "no policy".
        throw new UsageError(arg.startsWith("-") ? `Unknown option ${arg}.` : `Unexpected "${arg}". The server command goes after "--".`);
    }
  }

  const rules: ArgumentRuleInput[] = [];
  if (pathArgs.length > 0 || pathRoots.length > 0) {
    if (pathArgs.length === 0 || pathRoots.length === 0) throw new UsageError("--path-arg and --path-root go together.");
    for (const arg of pathArgs) rules.push({ arg, path: { roots: [...pathRoots] } });
  }
  if (urlArgs.length > 0 || urlHosts.length > 0 || urlSchemes.length > 0) {
    if (urlArgs.length === 0 || urlHosts.length === 0) throw new UsageError("--url-arg and --url-host go together.");
    for (const arg of urlArgs) rules.push({ arg, url: { hosts: [...urlHosts], ...(urlSchemes.length > 0 ? { schemes: [...urlSchemes] } : {}) } });
  }
  for (const deny of denyPatterns) rules.push({ arg: "*", deny });
  if (rules.length > 0) flags.arguments = rules;
  if (parsed.passAllEnv) flags.passEnv = "all";
  else if (parsed.passEnv.length > 0) flags.passEnv = parsed.passEnv;
  return parsed;
}

export async function main(argv: string[]): Promise<number> {
  let parsed: Parsed;
  let policy: Policy;
  let input: PolicyInput;
  try {
    parsed = parseArgs(argv);
    if (parsed.command === "help") {
      process.stdout.write(HELP);
      return 0;
    }
    if (parsed.command === "version") {
      process.stdout.write(`${VERSION}\n`);
      return 0;
    }
    if (parsed.command === "formats") {
      for (const format of SECRET_FORMATS) process.stdout.write(`${format.id.padEnd(28)}${format.what}\n`);
      return 0;
    }
    if (parsed.target.length === 0) throw new UsageError(`Nothing to run. Usage: ${NAME} [options] -- <command> [args...]`);
    // Any failure from here to the end of this block means no server is started.
    input = mergePolicy(parsed.configPath === null ? {} : loadPolicyFile(parsed.configPath), parsed.flags);
    policy = new Policy(input, parsed.cwd ?? process.cwd());
  } catch (error) {
    if (error instanceof UsageError || error instanceof PolicyError) {
      process.stderr.write(`${NAME}: ${error.message}\n${error instanceof UsageError ? `Try ${NAME} --help.\n` : "Nothing was started.\n"}`);
      return EXIT_NOT_STARTED;
    }
    throw error;
  }

  const [command, ...args] = parsed.target as [string, ...string[]];
  const inherit: InheritEnv = input.passEnv ?? "default";
  const cwd = parsed.cwd === null ? {} : { cwd: parsed.cwd };

  if (parsed.command === "report") {
    try {
      const report = await buildReport({ command, args, env: environmentFor({ inherit, set: parsed.env }), ...cwd, policy, timeoutMs: parsed.timeoutMs, startupTimeoutMs: parsed.startupTimeoutMs });
      process.stdout.write(parsed.json ? `${JSON.stringify(report, null, 2)}\n` : renderReport(report, policy));
      return 0;
    } catch (error) {
      process.stderr.write(`${NAME}: could not report: ${(error as Error).message}\n`);
      return EXIT_NOT_STARTED;
    }
  }

  if (policy.isEmpty) process.stderr.write(`${NAME}: no policy rules given. Known methods pass; unknown methods are ${policy.passUnknownMethods ? "passed" : "refused"}.\n`);
  return runProxy({
    command,
    args,
    policy,
    inherit,
    env: parsed.env,
    ...cwd,
    ...(input.log?.path === undefined ? {} : { logPath: input.log.path }),
    ...(input.log?.payloads ? { logPayloads: true } : {}),
  });
}
