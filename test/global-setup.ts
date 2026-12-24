import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";

/** The process tests run the built CLI, so build it once before anything else. */
export default function setup(): void {
  // scripts/mutate.mjs runs the in-memory tests against deliberately broken source, which need not compile.
  if (process.env["STICKLER_SKIP_BUILD"] === "1") return;
  const root = fileURLToPath(new URL("..", import.meta.url));
  const tsc = fileURLToPath(new URL("../node_modules/typescript/bin/tsc", import.meta.url));
  execFileSync(process.execPath, [tsc, "-p", "tsconfig.build.json"], { cwd: root, stdio: "inherit" });
}
