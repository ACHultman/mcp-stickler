#!/usr/bin/env node
// Do the tests notice when the enforcement is taken out?
//
// Each mutant below removes or weakens one check in the source. The in-memory
// tests (engine, property, policy, framing) are run against it. A mutant that
// the tests still pass with is a check nothing is testing. The source file is
// restored after each one, and on any exit.
//
//   node scripts/mutate.mjs            run them all
//   node scripts/mutate.mjs <substr>   only mutants whose name contains this
import { spawnSync } from "node:child_process";
import { readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("..", import.meta.url));
const E = "src/engine.ts";
const P = "src/policy.ts";
const G = "src/guards.ts";
const pass = '{ ok: true, rule: "", why: "" }';

const mutants = [
  ["forward a tool call the policy refused", E, "if (!callable.ok) return this.refuse(", "if (callable === null) return this.refuse("],
  ["skip the argument guards", E, "if (!guarded.ok) return this.refuse(", "if (guarded === null) return this.refuse("],
  ["treat a tool the server never listed as callable", E, "if (this.catalogueFresh) return finish(UNLISTED);", `if (this.catalogueFresh) return finish(${pass});`],
  ["call through when the tool list could not be loaded", E, "?? UNLISTED) : UNVERIFIABLE)", `?? UNLISTED) : ${pass})`],
  ["do not wait for the tool list before handling later lines", E, "await held.promise;", "void held.promise;"],
  ["leave hidden entries in a list result", E, "if (hidden.length > 0) result[list.field] = kept;", ""],
  ["deliver a response nobody asked for", E, 'if (key === null || !pending) return this.drop("s2c", "response", bytes, "response.unsolicited", "no request with this id is in flight");', "if (key === null || !pending) { this.options.toClient(serialise(message)); return; }"],
  ["keep a cancelled request answerable", E, 'const pending = this.forget(key);\n      extra["cancels"]', 'const pending = this.pendingClient.get(key);\n      extra["cancels"]'],
  ["let a cancellation wait behind a held call before it counts", E, "const pending = this.forget(target.key) ?? null;", "const pending = null;"],
  ["forward a held call the client cancelled", E, "if (entry.cancelled) return this.dropCancelled(bytes, id, method);", ""],
  ["judge a queued request the client cancelled as if it had not", E, "if (entry.cancelled) return this.dropCancelled(bytes, read.kind", "if (entry.cancelled && bytes === null) return this.dropCancelled(bytes, read.kind"],
  ["tell the server about the cancellation of a request it never got", E, "if (entry.cancel.pending === null) {", "if (entry.cancel === null) {"],
  ["forward the client's bytes instead of the judged value", E, "this.options.toServer(serialise(shaped(message, REQUEST_SHAPE)));", "this.options.toServer(bytes.toString());"],
  ["forward the server's bytes instead of the judged value", E, "this.options.toClient(serialise(shapedResponse(message) ?? message));", "this.options.toClient(bytes.toString());"],
  ["accept a response with both result and error", E, "if (shapedResponse(message) === null) return withhold(MIXED);", ""],
  ["accept a server request that also carries a result", E, 'if (Object.hasOwn(message, "result") || Object.hasOwn(message, "error")) return this.drop("s2c", "invalid", bytes, MIXED.rule, MIXED.why);', ""],
  ["let a hidden prompt be fetched by name", E, "if (this.hiddenPrompts.has(name)) return", "if (this.hiddenPrompts.has(name) && name === null) return"],
  ["let a hidden resource be read by URI", E, "if (this.hiddenResources.has(uri)) return", "if (this.hiddenResources.has(uri) && uri === null) return"],
  ["never redact", E, "if (!this.policy.redactSecrets) return null;", "if (message !== null) return null;"],
  ["ignore the response size limit", E, "if (tooBig) {\n      return withhold(", "if (tooBig && bytes === null) {\n      return withhold("],
  ["deliver progress for any token", E, "if (token === null || !this.progressTokens.has(token)) {", "if (token === null) {"],
  ["pass an input_required that asks for a denied method", E, "const verdict = this.policy.inputRequest(method);\n          if (!verdict.ok) return withhold(verdict);", "const verdict = this.policy.inputRequest(method);\n          if (verdict === null) return withhold(verdict);"],
  ["let methods I do not know through", P, 'return no("methods.unknown", `method ${method}', `if (method !== "") return OK;\n    return no("methods.unknown", \`method \${method}`],
  ["read-only: accept any truthy readOnlyHint", P, "if (this.readOnly && hint !== true) {", "if (this.readOnly && !hint) {"],
  ["resource deny list: match case exactly, undecoded", P, "const denied = deny.matchIgnoringCase(form);", "const denied = deny.match(uri);"],
  ["accept an empty allow list", P, "if (Array.isArray(allow) && allow.length === 0) {", "if (Array.isArray(allow) && allow.length < 0) {"],
  ["argument rules do not require a listed tool", P, "this.argumentRules.length > 0;", "false;"],
  ["path guard: cancel .. against the text before following symlinks", G, "real = realpathDeepest(path.isAbsolute(candidate) ? candidate : `${cwd}${path.sep}${candidate}`);", "real = realpathDeepest(path.resolve(cwd, candidate));"],
  ["URL guard: do not check credentials", G, 'if (url.username !== "" || url.password !== "") return "carries credentials";', ""],
  ["URL guard: any port", G, 'if (entry.port === null ? url.port === "" : url.port === entry.port) return null;', "return null;"],
];

const only = process.argv[2];
const originals = new Map();
const restore = () => {
  for (const [file, text] of originals) writeFileSync(root + file, text);
};
process.on("exit", restore);
process.on("SIGINT", () => process.exit(130));

let survived = 0;
for (const [name, file, find, replace] of mutants) {
  if (only && !name.includes(only)) continue;
  const original = originals.get(file) ?? readFileSync(root + file, "utf8");
  originals.set(file, original);
  if (original.split(find).length !== 2) {
    console.log(`STALE     ${name} (the text to mutate was found ${String(original.split(find).length - 1)} times in ${file})`);
    survived++;
    continue;
  }
  writeFileSync(root + file, original.replace(find, () => replace));
  const run = spawnSync(process.execPath, ["node_modules/vitest/vitest.mjs", "run", "test/engine.test.ts", "test/property.test.ts", "test/policy.test.ts", "test/framing.test.ts"], {
    cwd: root,
    encoding: "utf8",
    env: { ...process.env, STICKLER_SKIP_BUILD: "1", NO_COLOR: "1" },
  });
  writeFileSync(root + file, original);
  const failed = /Tests\s+(\d+) failed/.exec(run.stdout)?.[1];
  if (run.status !== 0 && failed) console.log(`killed    ${name} (${failed} tests failed)`);
  else if (run.status !== 0) {
    console.log(`BROKEN    ${name} (the run failed without a failing test)\n${run.stdout.slice(-600)}${run.stderr.slice(-600)}`);
    survived++;
  } else {
    console.log(`SURVIVED  ${name}`);
    survived++;
  }
}
console.log(survived === 0 ? "\nEvery mutant was killed." : `\n${String(survived)} mutant(s) not killed.`);
process.exit(survived === 0 ? 0 : 1);
