import { mkdirSync, mkdtempSync, realpathSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { getDefaultEnvironment } from "@modelcontextprotocol/client/stdio";
import { DEFAULT_ENV_POSIX, DEFAULT_ENV_WINDOWS, environmentFor } from "../src/env.js";
import { GlobSet, globToRegExp } from "../src/glob.js";
import { checkUrl, parseHostEntry, type HostEntry } from "../src/guards.js";
import { loadPolicyFile, mergePolicy, Policy, PolicyError, validatePolicy } from "../src/policy.js";
import { containsSecret, redactText, SECRET_FORMATS } from "../src/secrets.js";
import { hasHiddenText, printable } from "../src/text.js";
import { tool } from "./helpers.js";

describe("globs", () => {
  it("* is any run, ? is one, everything else is literal", () => {
    expect(globToRegExp("read_*").test("read_file")).toBe(true);
    expect(globToRegExp("read_*").test("xread_file")).toBe(false);
    expect(globToRegExp("a?c").test("abc")).toBe(true);
    expect(globToRegExp("a?c").test("ac")).toBe(false);
    expect(globToRegExp("a.b").test("axb")).toBe(false);
    expect(globToRegExp("a+b(c)[d]{e}|f^$\\").test("a+b(c)[d]{e}|f^$\\")).toBe(true);
    expect(globToRegExp("note://public/*").test("note://public/a/b\nc")).toBe(true);
    expect(globToRegExp("Read").test("read")).toBe(false);
    expect(new GlobSet(["a", "b*"]).match("bc")).toBe("b*");
    expect(new GlobSet([]).match("a")).toBeNull();
  });
});

describe("policy validation fails closed", () => {
  const bad: [string, unknown][] = [
    ["a top-level typo", { readonly: true }],
    ["a string where a boolean goes", { readOnly: "true" }],
    ["an unknown list key", { tools: { alow: ["x"] } }],
    ["a list that is not an array", { tools: { deny: "write_*" } }],
    ["an empty glob", { tools: { deny: [""] } }],
    ["a bad unknown-method mode", { methods: { unknown: "allow" } }],
    ["a negative limit", { limits: { responseBytes: -1 } }],
    ["a fractional limit", { limits: { responseBytes: 1.5 } }],
    ["an argument rule with no kind", { arguments: [{ arg: "path" }] }],
    ["an argument rule with two kinds", { arguments: [{ arg: "x", deny: "a", url: { hosts: ["a.com"] } }] }],
    ["an argument rule with no arg", { arguments: [{ deny: "a" }] }],
    ["path roots that are empty", { arguments: [{ arg: "p", path: { roots: [] } }] }],
    ["an array", []],
    ["null", null],
    ["bad instructions mode", { instructions: "truncate" }],
    ["bad regex flags", { arguments: [{ arg: "x", deny: "a", flags: "g" }] }],
  ];
  for (const [what, value] of bad) {
    it(`rejects ${what}`, () => {
      expect(() => validatePolicy(value)).toThrow(PolicyError);
    });
  }

  it("rejects a regex that does not compile, a root that does not exist, and a malformed host, at construction", () => {
    expect(() => new Policy({ arguments: [{ arg: "x", deny: "(" }] })).toThrow(PolicyError);
    expect(() => new Policy({ arguments: [{ arg: "p", path: { roots: ["/no/such/dir/anywhere"] } }] })).toThrow(PolicyError);
    expect(() => new Policy({ arguments: [{ arg: "u", url: { hosts: ["https://a.com/"] } }] })).toThrow(PolicyError);
  });

  it("rejects a file that is missing, not JSON, or has an unknown key", () => {
    const dir = mkdtempSync(path.join(tmpdir(), "stickler-policy-"));
    expect(() => loadPolicyFile(path.join(dir, "missing.json"))).toThrow(/cannot read/);
    writeFileSync(path.join(dir, "broken.json"), "{ readOnly: true ");
    expect(() => loadPolicyFile(path.join(dir, "broken.json"))).toThrow(/not valid JSON/);
    writeFileSync(path.join(dir, "typo.json"), '{"readOnly":true,"tolls":{}}');
    expect(() => loadPolicyFile(path.join(dir, "typo.json"))).toThrow(/unknown key "tolls"/);
  });

  it("resolves relative paths in a file against the file, and merges flags by adding", () => {
    const dir = mkdtempSync(path.join(tmpdir(), "stickler-policy-"));
    mkdirSync(path.join(dir, "data"));
    writeFileSync(path.join(dir, "p.json"), JSON.stringify({ tools: { deny: ["a"] }, arguments: [{ arg: "path", path: { roots: ["data"] } }], log: { path: "audit.jsonl" } }));
    const file = loadPolicyFile(path.join(dir, "p.json"));
    expect(file.arguments?.[0]?.path?.roots).toEqual([path.join(dir, "data")]);
    expect(file.log?.path).toBe(path.join(dir, "audit.jsonl"));
    const merged = mergePolicy(file, { tools: { deny: ["b"], allow: ["c"] }, readOnly: true });
    expect(merged.tools).toEqual({ allow: ["c"], deny: ["a", "b"] });
    expect(merged.readOnly).toBe(true);
  });
});

describe("judging entries", () => {
  it("read-only means the boolean true and nothing else", () => {
    const policy = new Policy({ readOnly: true });
    expect(policy.entry("tool", tool("a", { readOnlyHint: true })).ok).toBe(true);
    for (const hint of [false, "true", 1, null, {}, []]) expect(policy.entry("tool", tool("a", { readOnlyHint: hint })).ok).toBe(false);
    expect(policy.entry("tool", tool("a")).ok).toBe(false);
    expect(policy.entry("tool", tool("a", { readOnlyHint: true, destructiveHint: true })).notes[0]).toMatch(/both/);
    // An inherited property is not a declaration.
    const sneaky = { name: "a", inputSchema: {}, annotations: Object.create({ readOnlyHint: true }) as object };
    expect(policy.entry("tool", sneaky).ok).toBe(false);
  });

  it("deny beats allow, and an allow list excludes everything else", () => {
    const policy = new Policy({ tools: { allow: ["read_*", "list"], deny: ["read_secret"] } });
    expect(policy.entry("tool", tool("read_file")).ok).toBe(true);
    expect(policy.entry("tool", tool("read_secret")).rule).toBe("tools.deny");
    expect(policy.entry("tool", tool("write")).rule).toBe("tools.allow");
    expect(policy.entry("tool", { description: "nameless" }).rule).toBe("malformed");
    expect(policy.entry("tool", "not an object").rule).toBe("malformed");
  });

  it("size and hidden-text refusals look at the whole definition", () => {
    const sized = new Policy({ limits: { definitionBytes: 300 } });
    expect(sized.entry("tool", tool("a")).ok).toBe(true);
    expect(sized.entry("tool", { ...tool("a"), inputSchema: { type: "object", properties: { x: { description: "y".repeat(400) } } } }).rule).toBe("limits.definitionBytes");
    const strict = new Policy({ hiddenText: "refuse" });
    expect(strict.entry("tool", tool("a", undefined, "plain")).ok).toBe(true);
    expect(strict.entry("tool", tool("a", undefined, "hid\u{e0041}den")).rule).toBe("hiddenText");
    expect(strict.entry("tool", { ...tool("a"), inputSchema: { properties: { "k\u202e": {} } } }).rule).toBe("hiddenText");
    expect(strict.entry("prompt", { name: "p", description: "\u001b[2K" }).rule).toBe("hiddenText");
    // Without the switch it is a note, not a refusal.
    expect(new Policy({}).entry("tool", tool("a", undefined, "hid\u{e0041}den")).notes[0]).toMatch(/U\+E0041/);
  });

  it("hashes do not depend on key order", () => {
    const policy = new Policy({});
    expect(policy.entry("tool", { name: "a", description: "d" }).hash).toBe(policy.entry("tool", { description: "d", name: "a" }).hash);
    expect(policy.entry("tool", { name: "a", description: "d" }).hash).not.toBe(policy.entry("tool", { name: "a", description: "e" }).hash);
  });

  it("resource URIs with dot segments are refused before any glob is tried", () => {
    const policy = new Policy({ resources: { allow: ["file:///project/*"] } });
    expect(policy.resource("file:///project/a.txt").ok).toBe(true);
    expect(policy.resource("file:///etc/passwd").ok).toBe(false);
    for (const uri of ["file:///project/../etc/passwd", "file:///project/%2e%2e/etc/passwd", "file:///project/%2E%2E%2Fetc", "file:///project/a/..", "file:///project/.\\x", "file:///project/%zz", "file:///project/./a", "file:///project/a%00"]) {
      expect(policy.resource(uri).ok, uri).toBe(false);
    }
    // No resource rules: not this proxy's business.
    expect(new Policy({}).resource("file:///project/../x").ok).toBe(true);
  });

  it("methods: known pass, unknown refused, deny wins, wrong direction is unknown", () => {
    const policy = new Policy({ methods: { deny: ["sampling/*"], allow: ["tasks/*"] } });
    expect(policy.method("tools/call", "c2s", "request").ok).toBe(true);
    expect(policy.method("tools/call", "s2c", "request").ok).toBe(false);
    expect(policy.method("x/y", "c2s", "request").rule).toBe("methods.unknown");
    expect(policy.method("tasks/get", "c2s", "request").ok).toBe(true);
    expect(policy.method("sampling/createMessage", "s2c", "request").rule).toBe("methods.deny");
    expect(policy.inputRequest("sampling/createMessage").ok).toBe(false);
    expect(policy.inputRequest("elicitation/create").ok).toBe(true);
    expect(policy.inputRequest("x/y").ok).toBe(false);
    expect(new Policy({ methods: { unknown: "pass" } }).method("x/y", "c2s", "request").ok).toBe(true);
    // constructor and __proto__ are not methods just because objects have them.
    expect(policy.method("constructor", "c2s", "request").ok).toBe(false);
  });
});

describe("argument guards", () => {
  const dir = realpathSync(mkdtempSync(path.join(tmpdir(), "stickler-roots-")));
  const root = path.join(dir, "project");
  const outside = path.join(dir, "outside");
  mkdirSync(root);
  mkdirSync(outside);
  writeFileSync(path.join(outside, "secret.txt"), "s");
  let symlinks = true;
  try {
    symlinkSync(outside, path.join(root, "link"), "dir");
  } catch {
    symlinks = false; // Windows without the privilege.
  }
  const policy = new Policy({ arguments: [{ arg: "path*", path: { roots: [root] } }] }, root);
  const check = (value: unknown): boolean => policy.arguments("any", { path: value }).ok;

  it("accepts paths inside the root, existing or not, relative or absolute", () => {
    expect(check(path.join(root, "a.txt"))).toBe(true);
    expect(check("a.txt")).toBe(true);
    expect(check("sub/dir/new.txt")).toBe(true);
    expect(check(root)).toBe(true);
    expect(check(`file://${root.startsWith("/") ? "" : "/"}${root.replaceAll("\\", "/")}/a.txt`)).toBe(true);
  });

  it("refuses paths that leave it", () => {
    expect(check(path.join(outside, "secret.txt"))).toBe(false);
    expect(check("../outside/secret.txt")).toBe(false);
    expect(check(path.join(root, "..", "outside"))).toBe(false);
    expect(check(`${root}-sibling/x`)).toBe(false);
    expect(check("~/x")).toBe(false);
    expect(check("a\0b")).toBe(false);
    expect(check("")).toBe(false);
    expect(check("file:///etc/passwd")).toBe(false);
    expect(check("file://remote-host/share/x")).toBe(false);
  });

  it.skipIf(!symlinks)("follows symlinks at check time", () => {
    expect(check(path.join(root, "link", "secret.txt"))).toBe(false);
    expect(check("link/not-yet-created.txt")).toBe(false);
  });

  it.skipIf(!symlinks)("applies .. to where a symlink leads, as the kernel does, not to the text", () => {
    // root/away -> outside/deep, so root/away/../secret.txt is outside/secret.txt.
    mkdirSync(path.join(outside, "deep"), { recursive: true });
    symlinkSync(path.join(outside, "deep"), path.join(root, "away"), "dir");
    expect(check("away/../secret.txt")).toBe(false);
    expect(check(`${root}${path.sep}away${path.sep}..${path.sep}secret.txt`)).toBe(false);
    // And .. that stays inside still works.
    mkdirSync(path.join(root, "sub"), { recursive: true });
    expect(check("sub/../a.txt")).toBe(true);
    expect(check("not-there/../a.txt")).toBe(true);
    expect(check("not-there/../../outside/secret.txt")).toBe(false);
  });

  it.skipIf(!symlinks)("refuses a symlink whose target does not exist yet", () => {
    symlinkSync(path.join(outside, "to-be-created.txt"), path.join(root, "dangling"), "file");
    expect(check("dangling")).toBe(false);
    expect(check(path.join(root, "dangling"))).toBe(false);
  });

  it("refuses a path with whitespace at either end", () => {
    expect(check(" a.txt")).toBe(false);
    expect(check("a.txt\n")).toBe(false);
    expect(check(" file:///etc/passwd")).toBe(false);
  });

  it("checks every string under a matching key, at any depth, and ignores other keys", () => {
    const outsidePath = path.join(outside, "x");
    expect(policy.arguments("t", { paths: ["a", outsidePath] }).ok).toBe(false);
    expect(policy.arguments("t", { options: { path: outsidePath } }).ok).toBe(false);
    expect(policy.arguments("t", { path: { nested: [{ deep: outsidePath }] } }).ok).toBe(false);
    expect(policy.arguments("t", { other: outsidePath, path: "a" }).ok).toBe(true);
    expect(policy.arguments("t", { path: 5 }).ok).toBe(true);
    expect(policy.arguments("t", undefined).ok).toBe(true);
    expect(policy.arguments("t", "a string").ok).toBe(false);
    expect(policy.arguments("t", ["x"]).ok).toBe(false);
  });

  it("the refusal does not echo the value", () => {
    const verdict = policy.arguments("t", { path: "/etc/very-secret-name" });
    expect(verdict.why).not.toContain("very-secret-name");
    expect(verdict.rule).toBe("arguments[0].path");
  });

  it("rules can be scoped to tools", () => {
    const scoped = new Policy({ arguments: [{ tool: "fetch*", arg: "*", deny: "internal" }] });
    expect(scoped.arguments("fetch_url", { q: "http://internal/" }).ok).toBe(false);
    expect(scoped.arguments("search", { q: "http://internal/" }).ok).toBe(true);
  });

  const hosts = ["api.github.com", "*.example.com", "localhost:3000"].map((text) => parseHostEntry(text) as HostEntry);
  const url = (value: string, schemes = ["https"]): boolean => checkUrl(value, { hosts, schemes }) === null;

  it("URL guard: allowed hosts on default ports", () => {
    expect(url("https://api.github.com/repos")).toBe(true);
    expect(url("https://API.GitHub.com/")).toBe(true);
    expect(url("https://a.b.example.com/x?y=1#z")).toBe(true);
    expect(url("http://localhost:3000/", ["http"])).toBe(true);
    expect(url("https://api.github.com:443/")).toBe(true); // 443 is the default; the parser drops it
  });

  it("URL guard: everything else", () => {
    const refused = [
      "http://api.github.com/", // scheme
      "https://evil.com/",
      "https://example.com/", // *.example.com does not match the apex
      "https://api.github.com.evil.com/",
      "https://api.github.com@evil.com/",
      "https://evil.com@api.github.com/", // credentials, even with a good host
      "https://user:pw@api.github.com/",
      "https://api.github.com:8443/",
      "https://api.github.com./", // trailing dot
      "https://api.github.com\\@evil.com/",
      "https://api.github.com /",
      "https://api.github.com\t/",
      "https://api.github.com/\u00e9",
      "https://\u0430pi.github.com/", // Cyrillic a
      "//api.github.com/",
      "api.github.com",
      "javascript:alert(1)",
      "file:///etc/passwd",
      "https://127.0.0.1/",
      "https://0x7f.0.0.1/",
      "https://[::1]/",
      "https:/api.github.com@evil.com",
      "",
    ];
    for (const value of refused) expect(url(value), value).toBe(false);
    expect(url("http://localhost:3001/", ["http"])).toBe(false);
    expect(url("http://localhost/", ["http"])).toBe(false);
  });
});

describe("secret formats", () => {
  const samples: Record<string, string> = {
    "private-key": "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\n-----END OPENSSH PRIVATE KEY-----",
    "aws-access-key-id": "AKIAIOSFODNN7EXAMPLE",
    "github-token": `ghp_${"a".repeat(36)}`,
    "github-fine-grained-token": `github_pat_${"A".repeat(22)}_${"b".repeat(59)}`,
    "gitlab-token": `glpat-${"x".repeat(20)}`,
    "slack-token": "xoxb-123456789012-abcdefABCDEF1234",
    "stripe-secret-key": `sk_live_${"a1".repeat(12)}`,
    "anthropic-api-key": `sk-ant-api03-${"A".repeat(90)}`,
    "openai-api-key": `sk-proj-${"A".repeat(48)}`,
    "google-api-key": `AIza${"B".repeat(35)}`,
    "npm-token": `npm_${"c".repeat(36)}`,
  };

  it("has a sample for every format, and each sample is caught as that format only", () => {
    expect(Object.keys(samples).sort()).toEqual(SECRET_FORMATS.map((format) => format.id).sort());
    for (const [id, sample] of Object.entries(samples)) {
      const hits = new Map<string, number>();
      const out = redactText(`before ${sample} after`, hits);
      expect(out, id).toBe(`before [redacted:${id}] after`);
      expect([...hits.keys()], id).toEqual([id]);
      expect(containsSecret(sample)).toBe(true);
    }
  });

  it("leaves ordinary text alone", () => {
    const innocent = [
      "ghp_tooshort",
      "AKIA1234",
      "the task_id is sk-1234 and the desk-lamp is on",
      "npm_config_registry=https://registry.npmjs.org/",
      "xoxb is a prefix Slack uses",
      "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----",
      "-----BEGIN PUBLIC KEY-----\nMIIB\n-----END PUBLIC KEY-----",
      "AIzaShort",
      `xAKIAIOSFODNN7EXAMPLE`, // no boundary before
      `AKIAIOSFODNN7EXAMPLEX`, // too long
      "a".repeat(5000),
      "sk_test_4eC39HqLyjWDarjtT1zdp7dc",
      "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl", // a JWT: deliberately not on the list
    ];
    for (const text of innocent) {
      const hits = new Map<string, number>();
      expect(redactText(text, hits), text.slice(0, 40)).toBe(text);
      expect(hits.size).toBe(0);
    }
  });

  it("catches several in one string and counts them", () => {
    const hits = new Map<string, number>();
    const out = redactText(`${samples["github-token"]} and ${samples["github-token"]}\n${samples["npm-token"]}`, hits);
    expect(out).toBe("[redacted:github-token] and [redacted:github-token]\n[redacted:npm-token]");
    expect(hits.get("github-token")).toBe(2);
  });
});

describe("hidden text", () => {
  it("flags what hides or reorders, not what emoji and scripts need", () => {
    for (const bad of ["\u0000", "\u001b[31m", "\u202e", "\u2066", "\u{e0041}", "\u200b", "\ufeff", "\u0085", "\ud800", "\u2028"]) expect(hasHiddenText(`a${bad}b`), JSON.stringify(bad)).toBe(true);
    for (const fine of ["plain", "tab\there\nnewline\r\n", "naïve café 日本語 العربية", "👨‍👩‍👧 family", "✈️", "\u0915\u094d\u200d\u0937"]) expect(hasHiddenText(fine), fine).toBe(false);
  });

  it("printable makes them visible and bounded", () => {
    expect(printable("a\u001b[2Jb\nc")).toBe("a\\u{1b}[2Jb\\nc");
    expect(printable("x".repeat(500), 10)).toBe(`${"x".repeat(10)}…`);
  });
});

describe("the server's environment", () => {
  const parent = { PATH: "/bin", HOME: "/h", GITHUB_TOKEN: "ghp_x", AWS_SECRET_ACCESS_KEY: "s", BASH_FUNC_x: "() { :; }", SHELL: "() evil" };

  it("default: the short list only", () => {
    expect(environmentFor({}, parent, "linux")).toEqual({ PATH: "/bin", HOME: "/h" });
  });
  it("named variables are added; explicit values win", () => {
    expect(environmentFor({ inherit: ["GITHUB_TOKEN", "MISSING"], set: { HOME: "/other", X: "1" } }, parent, "linux")).toEqual({ PATH: "/bin", HOME: "/other", GITHUB_TOKEN: "ghp_x", X: "1" });
  });
  it("all means all", () => {
    expect(environmentFor({ inherit: "all" }, parent, "linux")).toEqual(parent);
  });
  it("Windows names are matched without regard to case", () => {
    expect(environmentFor({ inherit: ["github_token"] }, { Path: "C:\\x", SystemRoot: "C:\\Windows", GITHUB_TOKEN: "t", Secret: "s" }, "win32")).toEqual({ Path: "C:\\x", SystemRoot: "C:\\Windows", GITHUB_TOKEN: "t" });
  });
  it("the list is the SDK's list", () => {
    const mine = process.platform === "win32" ? DEFAULT_ENV_WINDOWS : DEFAULT_ENV_POSIX;
    const everything = Object.fromEntries([...DEFAULT_ENV_WINDOWS, ...DEFAULT_ENV_POSIX, "EXTRA_SECRET"].map((name) => [name, "v"]));
    const saved = process.env;
    process.env = everything;
    try {
      expect(Object.keys(getDefaultEnvironment()).sort()).toEqual([...mine].sort());
    } finally {
      process.env = saved;
    }
  });
});

describe("resource URIs spelled another way", () => {
  it("a deny list holds against case and percent-encoding", () => {
    const policy = new Policy(validatePolicy({ resources: { deny: ["note://secret/*"] } }, "test"));
    for (const uri of ["note://secret/1", "NOTE://secret/1", "note://SECRET/1", "note://%73ecret/1", "note://%2573ecret/1", "Note://%53ecret/1"]) {
      expect(policy.resource(uri), uri).toMatchObject({ ok: false, rule: "resources.deny" });
    }
    expect(policy.resource("note://public/1").ok).toBe(true);
  });

  it("an allow list is exact, and encoded dot segments are refused however deep the encoding", () => {
    const policy = new Policy(validatePolicy({ resources: { allow: ["note://public/*"] } }, "test"));
    expect(policy.resource("note://public/1").ok).toBe(true);
    expect(policy.resource("NOTE://public/1")).toMatchObject({ ok: false, rule: "resources.allow" });
    for (const uri of ["note://public/%2e%2e/secret/1", "note://public/%252e%252e/secret/1", "note://public/%25252e%25252e/secret/1", "note://public/%2525252525252e./x"]) {
      expect(policy.resource(uri), uri).toMatchObject({ ok: false, rule: "resources.uri" });
    }
  });

  it("documented limit: a different URI structure for the same thing is not recognised by a deny list", () => {
    const policy = new Policy(validatePolicy({ resources: { deny: ["note://secret/*"] } }, "test"));
    expect(policy.resource("note:/secret/1").ok).toBe(true);
  });
});

describe("review findings", () => {
  it("an empty allow list is an error, not an allow-everything", () => {
    expect(() => validatePolicy({ tools: { allow: [] } }, "test")).toThrow(/empty/);
    expect(() => validatePolicy({ prompts: { allow: [] } }, "test")).toThrow(/empty/);
    expect(() => validatePolicy({ tools: { deny: [] } }, "test")).not.toThrow();
  });

  it("a resource URI with characters a URL parser deletes is refused", () => {
    const policy = new Policy(validatePolicy({ resources: { deny: ["note://secret/*"], allow: ["note://*", "file:///project/*"] } }, "test"));
    for (const uri of ["note://sec\tret/1", "note://secret\n/1", "file:///project/.\t./etc/passwd", "note://sec%09ret/1", "note://a\u007fb"]) {
      expect(policy.resource(uri), JSON.stringify(uri)).toMatchObject({ ok: false, rule: "resources.uri" });
    }
  });

  it("a URL whose host has characters other parsers stop at is refused", () => {
    const rule = { hosts: [parseHostEntry("*.allowed.com") as HostEntry], schemes: ["https"] };
    expect(checkUrl("https://api.allowed.com/x", rule)).toBeNull();
    for (const url of ["https://evil.com;.allowed.com/", "https://evil.com'.allowed.com/", "https://evil.com{.allowed.com/", "https://evil.com%3b.allowed.com/", "https://evil.com_.allowed.com/"]) {
      expect(checkUrl(url, rule), url).not.toBeNull();
    }
  });

  it("redaction catches a token that follows an escape code, a literal backslash-n or a percent escape", () => {
    const token = `ghp_${"a1B2".repeat(9)}`;
    for (const text of [`\u001b[32m${token}`, `line1\\n${token}`, `token%3D${token}`, `x${token}`]) {
      const hits = new Map<string, number>();
      expect(redactText(text, hits), JSON.stringify(text)).not.toContain(token);
    }
    // The two upper-case prefixes still need not to be mid-word.
    expect(containsSecret("XXAKIAIOSFODNN7EXAMPLE and more text")).toBe(false);
    expect(containsSecret("KEY\\nAKIAIOSFODNN7EXAMPLE")).toBe(false);
    expect(containsSecret("KEY=AKIAIOSFODNN7EXAMPLE and more")).toBe(true);
  });

  it("private key blocks: found, bounded, and linear in hostile input", () => {
    const key = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXk\n-----END OPENSSH PRIVATE KEY-----";
    const hits = new Map<string, number>();
    expect(redactText(`a ${key} b ${key} c`, hits)).toBe("a [redacted:private-key] b [redacted:private-key] c");
    expect(hits.get("private-key")).toBe(2);
    // A certificate footer in between does not end the block early or hide it.
    expect(redactText("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END CERTIFICATE-----\nBBBB\n-----END PRIVATE KEY-----", new Map())).toBe("[redacted:private-key]");
    // A header with no footer within 20,000 characters is left alone.
    const far = `-----BEGIN PRIVATE KEY-----${"x".repeat(30_000)}-----END PRIVATE KEY-----`;
    expect(redactText(far, new Map())).toBe(far);
    // Two megabytes of headers used to take about two seconds.
    const hostile = "-----BEGIN PRIVATE KEY-----".repeat(80_000) + "-----END PRIVATE KEY-----";
    const started = performance.now();
    containsSecret(hostile);
    redactText(hostile, new Map());
    expect(performance.now() - started).toBeLessThan(500);
  });
});

