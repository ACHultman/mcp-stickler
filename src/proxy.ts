import { randomUUID } from "node:crypto";
import path from "node:path";
import type { Readable, Writable } from "node:stream";
import { AuditFailure, AuditFile, NoAudit, sha256, type AuditSink } from "./audit.js";
import { EOF_GRACE_MS, startServer, stopServer } from "./child.js";
import { Engine } from "./engine.js";
import { environmentFor, type InheritEnv } from "./env.js";
import { FrameTooLarge, LineSplitter } from "./framing.js";
import { stable, type Policy } from "./policy.js";
import { NAME, VERSION } from "./version.js";

export interface ProxyOptions {
  command: string;
  args: string[];
  policy: Policy;
  inherit: InheritEnv;
  env: Record<string, string>;
  cwd?: string;
  logPath?: string;
  logPayloads?: boolean;
  stdin?: Readable;
  stdout?: Writable;
  /** Where the proxy's own diagnostics go. */
  warn?: (message: string) => void;
}

/** How long after the server exits its stdout may keep arriving. */
const EXIT_DRAIN_MS = 1000;
const BACKLOG_HIGH_WATER = 256;

/** Exit codes: the server's own, or 1 when the proxy ended the session, or 2 when it never started. */
export const EXIT_FATAL = 1;
export const EXIT_NOT_STARTED = 2;

/**
 * Run a session: start the server, pump both directions through the engine,
 * and shut down in order. Resolves with the exit code.
 */
export async function runProxy(options: ProxyOptions): Promise<number> {
  const stdin = options.stdin ?? process.stdin;
  const stdout = options.stdout ?? process.stdout;
  const warn = options.warn ?? ((message: string) => process.stderr.write(`${NAME}: ${message}\n`));
  const policy = options.policy;
  const session = randomUUID();

  // The log first. If it cannot be opened, the server is never started.
  let audit: AuditSink;
  try {
    audit = options.logPath === undefined ? new NoAudit() : new AuditFile(options.logPath, session);
    const childEnv = environmentFor({ inherit: options.inherit, set: options.env });
    audit.write({
      type: "session",
      version: VERSION,
      pid: process.pid,
      command: path.basename(options.command),
      commandSha256: sha256(stable([options.command, ...options.args])),
      ...(options.logPayloads ? { argv: [options.command, ...options.args] } : {}),
      cwd: options.cwd ?? process.cwd(),
      envNames: Object.keys(childEnv).sort(),
      policySha256: policy.hash,
      policy: policy.input,
    });
  } catch (error) {
    warn(error instanceof AuditFailure ? error.message : `cannot start: ${(error as Error).message}`);
    return EXIT_NOT_STARTED;
  }

  const child = startServer({
    command: options.command,
    args: options.args,
    env: environmentFor({ inherit: options.inherit, set: options.env }),
    ...(options.cwd === undefined ? {} : { cwd: options.cwd }),
    stderr: "inherit",
  });

  return new Promise<number>((resolve) => {
    let finished = false;
    let fatalReason: string | null = null;
    let graceTimer: NodeJS.Timeout | null = null;

    const finish = (code: number, reason: string): void => {
      if (finished) return;
      finished = true;
      if (graceTimer) clearTimeout(graceTimer);
      try {
        audit.write({ type: "end", reason, exitCode: code, counts: engine.counts });
      } catch {
        // The log already failed; that is why we are here.
      }
      audit.close();
      void stopServer(child, 0).then(() => {
        // Let stdout drain before the caller exits the process.
        if (stdout.writableLength === 0) resolve(code);
        else stdout.once("drain", () => resolve(code));
      });
    };

    const fatal = (message: string): void => {
      if (fatalReason !== null || finished) return;
      fatalReason = message;
      engine.abort(new Error(message));
      warn(`stopping: ${message}`);
      finish(EXIT_FATAL, message);
    };

    /** The client closed its side. Pass the EOF on, keep delivering answers, and give the server a moment to leave. */
    const clientClosed = (): void => {
      void engine.idle().then(() => {
        if (finished) return;
        child.stdin?.end();
        graceTimer = setTimeout(() => finish(0, "client closed stdin; server did not exit and was stopped"), EOF_GRACE_MS);
      });
    };

    const engine = new Engine({
      policy,
      audit,
      ...(options.logPayloads ? { logPayloads: true } : {}),
      toServer: (line) => {
        const target = child.stdin;
        if (finished || !target || target.destroyed || target.writableEnded) return;
        if (!target.write(`${line}\n`)) {
          stdin.pause();
          target.once("drain", () => stdin.resume());
        }
      },
      toClient: (line) => {
        if (finished) return;
        if (!stdout.write(`${line}\n`) && child.stdout && !child.stdout.isPaused()) {
          child.stdout.pause();
          stdout.once("drain", () => child.stdout?.resume());
        }
      },
      onFatal: (error) => fatal(error.message),
    });

    const fromClient = new LineSplitter(policy.frameBytes);
    const fromServer = new LineSplitter(policy.frameBytes);

    stdin.on("data", (chunk: Buffer) => {
      if (finished) return;
      try {
        for (const line of fromClient.push(chunk)) engine.clientLine(line);
      } catch (error) {
        fatal(error instanceof FrameTooLarge ? `the client sent ${error.message}` : (error as Error).message);
        return;
      }
      if (engine.backlog > BACKLOG_HIGH_WATER) {
        stdin.pause();
        void engine.idle().then(() => stdin.resume());
      }
    });
    stdin.on("end", () => {
      const last = fromClient.flush();
      if (last && !finished) engine.clientLine(last);
      clientClosed();
    });
    stdin.on("error", clientClosed);
    stdout.on("error", () => finish(0, "client stopped reading"));

    child.stdout?.on("data", (chunk: Buffer) => {
      if (finished) return;
      try {
        for (const line of fromServer.push(chunk)) engine.serverLine(line);
      } catch (error) {
        fatal(error instanceof FrameTooLarge ? `the server sent ${error.message}` : (error as Error).message);
      }
    });
    child.once("error", (error) => {
      warn(`could not start ${options.command}: ${error.message}`);
      finish(EXIT_NOT_STARTED, `could not start: ${error.message}`);
    });
    child.stdout?.once("end", () => {
      const last = fromServer.flush();
      if (last && !finished) engine.serverLine(last);
    });
    const serverGone = (code: number | null, signal: NodeJS.Signals | null): void => {
      if (finished) return;
      const reason = `server exited (${signal ?? `code ${String(code)}`})`;
      // Whatever was still waiting will never be answered by the server. Say so, then go.
      engine.abort(new Error("the server exited"));
      finish(code ?? (signal === null ? 0 : EXIT_FATAL), reason);
    };
    // `close` fires after the exit and after stdout has been read to the end. That is the normal path.
    child.once("close", serverGone);
    // But `close` waits for every holder of the pipe. A server that exits and leaves a helper holding its stdout
    // would keep this proxy alive with requests nobody can answer. Give the pipe a moment to drain, then stop.
    child.once("exit", (code, signal) => {
      const timer = setTimeout(() => serverGone(code, signal), EXIT_DRAIN_MS);
      timer.unref();
    });
  });
}
