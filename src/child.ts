import { spawn, spawnSync, type ChildProcess } from "node:child_process";
import crossSpawn from "cross-spawn";

/**
 * Starting and stopping the server process on all three operating systems.
 * The approach is mcp-pedant's: a process group on POSIX so wrappers like
 * `npx` take their children with them, `taskkill /T /F` on Windows where
 * there are no groups and no SIGTERM.
 */

const WINDOWS = process.platform === "win32";
export const EOF_GRACE_MS = 2000;
export const TERM_GRACE_MS = 2000;

const live = new Set<ChildProcess>();
let handlersInstalled = false;

function taskkill(pid: number): void {
  spawnSync("taskkill", ["/pid", String(pid), "/T", "/F"], { stdio: "ignore", windowsHide: true, timeout: 5000 });
}

export function killTree(child: ChildProcess, signal: NodeJS.Signals): void {
  if (child.pid === undefined || child.exitCode !== null || child.signalCode !== null) return;
  try {
    if (WINDOWS) taskkill(child.pid);
    else process.kill(-child.pid, signal);
  } catch {
    try {
      child.kill(signal);
    } catch {
      // Already gone.
    }
  }
}

/** Nothing this process started outlives it, however it ends. */
function installHandlers(): void {
  if (handlersInstalled) return;
  handlersInstalled = true;
  process.on("exit", () => {
    for (const child of live) killTree(child, "SIGKILL");
  });
  // SIGKILL cannot be caught. A proxy killed that way leaves the server to notice its stdin closing.
  const signals: NodeJS.Signals[] = process.platform === "win32" ? ["SIGINT", "SIGTERM", "SIGHUP", "SIGBREAK"] : ["SIGINT", "SIGTERM", "SIGHUP", "SIGQUIT", "SIGUSR2"];
  for (const signal of signals) {
    try {
      process.once(signal, () => {
        for (const child of live) killTree(child, "SIGKILL");
        process.exit(signal === "SIGINT" ? 130 : 143);
      });
    } catch {
      // A signal this platform does not have.
    }
  }
}

export interface SpawnOptions {
  command: string;
  args: string[];
  env: Record<string, string>;
  cwd?: string;
  /** Where the server's stderr goes. The proxy passes it straight through. */
  stderr: "inherit" | "pipe" | "ignore";
}

export function startServer(options: SpawnOptions): ChildProcess {
  installHandlers();
  // On Windows most launchers (npx, uvx) are .cmd shims that CreateProcess
  // cannot run. cross-spawn resolves the shim and quotes for cmd.exe. No shell
  // sees the arguments unescaped on any platform.
  const start = WINDOWS ? crossSpawn : spawn;
  const child = start(options.command, options.args, {
    stdio: ["pipe", "pipe", options.stderr],
    env: options.env,
    cwd: options.cwd,
    shell: false,
    detached: !WINDOWS,
    windowsHide: true,
  });
  live.add(child);
  child.once("exit", () => {
    // Keep it in `live` until its group is cleaned up by `stopServer`.
  });
  // A server that has exited makes writes fail with EPIPE. That is handled by the exit path.
  child.stdin?.on("error", () => undefined);
  return child;
}

function exited(child: ChildProcess): boolean {
  return child.exitCode !== null || child.signalCode !== null || child.pid === undefined;
}

function waitForExit(child: ChildProcess, ms: number): Promise<boolean> {
  if (exited(child)) return Promise.resolve(true);
  return new Promise<boolean>((resolve) => {
    const timer = setTimeout(() => {
      child.off("exit", onExit);
      resolve(false);
    }, ms);
    const onExit = (): void => {
      clearTimeout(timer);
      resolve(true);
    };
    child.once("exit", onExit);
  });
}

/**
 * Shut down as the stdio transport describes: close stdin, wait, then
 * escalate. Returns true if the server left on its own after EOF.
 */
export async function stopServer(child: ChildProcess, graceMs = EOF_GRACE_MS): Promise<boolean> {
  let graceful = true;
  if (!exited(child)) {
    child.stdin?.end();
    graceful = await waitForExit(child, graceMs);
    if (!graceful) {
      killTree(child, "SIGTERM");
      if (!(await waitForExit(child, TERM_GRACE_MS))) {
        killTree(child, "SIGKILL");
        await waitForExit(child, TERM_GRACE_MS);
      }
    }
  }
  // The server is gone; make sure nothing it started is left. On Windows the
  // tree went down with its root above.
  if (child.pid !== undefined && !WINDOWS) {
    try {
      process.kill(-child.pid, "SIGKILL");
    } catch {
      // No group left.
    }
  }
  live.delete(child);
  return graceful;
}
