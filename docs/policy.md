# Policy reference

A policy is what the flags build, or a JSON file passed with `--config`, or both. With both, lists are joined and single values from flags win. There is no default file location. A file the proxy cannot read, cannot parse, or that has a key or value it does not know stops it before the server starts.

## The file

Every key is optional. An empty object is a valid policy that still refuses unknown methods and still starts the server with a minimal environment.

```json
{
  "readOnly": true,
  "tools": { "allow": ["read_*", "search_files"], "deny": ["read_media_file"] },
  "resources": { "allow": ["file:///home/me/project/*"] },
  "prompts": { "deny": ["*"] },
  "methods": { "deny": ["sampling/*", "elicitation/*"], "allow": [], "unknown": "refuse" },
  "arguments": [
    { "arg": "path", "path": { "roots": ["."] } },
    { "tool": "fetch", "arg": "url", "url": { "hosts": ["api.github.com", "*.example.com"], "schemes": ["https"] } },
    { "arg": "*", "deny": "BEGIN [A-Z ]*PRIVATE KEY", "flags": "i" }
  ],
  "limits": { "requestBytes": 1048576, "responseBytes": 4194304, "frameBytes": 67108864, "definitionBytes": 8192 },
  "redactSecrets": true,
  "instructions": "strip",
  "hiddenText": "refuse",
  "log": { "path": "audit.jsonl", "payloads": false },
  "passEnv": ["GITHUB_TOKEN"]
}
```

Relative paths in `arguments[].path.roots` and `log.path` are resolved against the directory of the policy file. A `$schema` key is tolerated and ignored.

| Key | Flag | Meaning |
|---|---|---|
| `readOnly` | `--read-only` | Show and allow only tools whose `annotations.readOnlyHint` is the boolean `true`. |
| `tools.allow`, `tools.deny` | `--allow-tool`, `--deny-tool` | Globs over tool names. Deny beats allow. An allow list that is present but empty is an error, in the file and on the command line: `--allow-tool "$UNSET"` should not become "allow everything". |
| `resources.allow`, `resources.deny` | `--allow-resource`, `--deny-resource` | Globs over resource URIs. |
| `prompts.allow`, `prompts.deny` | `--allow-prompt`, `--deny-prompt` | Globs over prompt names. |
| `methods.deny` | `--deny-method` | Globs over JSON-RPC methods, either direction. |
| `methods.allow` | `--allow-method` | Methods to let through although they are not on the known list. |
| `methods.unknown` | `--unknown-methods` | `refuse` (default) or `pass`. |
| `arguments` | `--path-arg` with `--path-root`, `--url-arg` with `--url-host` and `--url-scheme`, `--deny-arg-pattern` | Argument guards. See below. |
| `limits.requestBytes` | `--max-request-bytes` | Largest message from the client. Over it: refused with `-32600`. |
| `limits.responseBytes` | `--max-response-bytes` | Largest message from the server. Over it: a response is replaced with a `-32603` error; a notification or request is dropped. |
| `limits.frameBytes` | `--max-frame-bytes` | Most bytes buffered without a newline. Over it the session ends. Default 64 MiB. |
| `limits.definitionBytes` | `--max-definition-bytes` | Hide any listed tool, prompt, resource or template whose definition serialises larger than this. Applied to `instructions` too. |
| `redactSecrets` | `--redact-secrets` | Replace the formats below in everything the server sends. |
| `instructions` | `--strip-instructions` | `pass` (default) or `strip`. |
| `hiddenText` | `--refuse-hidden-text` | `pass` (default) or `refuse`. |
| `log.path`, `log.payloads` | `--log`, `--log-payloads` | See [audit-log.md](audit-log.md). |
| `passEnv` | `--pass-env`, `--pass-all-env` | Names of variables to hand to the server, or `"all"`. |

Sizes on the command line take `k` and `m` suffixes (1024 and 1024²). In the file they are plain numbers of bytes.

## Globs

`*` is any run of characters, including none and including `/`. `?` is exactly one character. Everything else is literal. Matching covers the whole string and is case-sensitive.

There is one exception to case-sensitivity, and it only ever refuses more. `resources.deny` is tried, ignoring case, against the URI as sent and against the URI percent-decoded up to three times. `NOTE://secret/1` and `note://%73ecret/1` are both caught by `note://secret/*`. A URI with dot segments, a backslash or a control character (tab and newline included, which URL parsers delete) in any of those forms is refused outright when any resource rule is on. `resources.allow` is matched against the URI exactly as sent.

Prompts and resources are matched by the name or URI the client sends, not against the set the server listed. The threat model says what that leaves open. Prefer allow lists for them.

## How tool rules are applied

When `readOnly`, `tools.allow`, `tools.deny`, `limits.definitionBytes`, `hiddenText: "refuse"` or any argument rule is set, a tool rule is "active", and two things follow. (Argument rules count because they are chosen by tool name, and a name only means something if it is one the server listed.)

1. Every `tools/list` result is filtered, on every page.
2. A `tools/call` is forwarded only if it names, byte for byte, a tool the server has listed and the policy left visible. If the proxy has not seen the list yet, it asks for it itself (all pages), holding the client's later messages in order until it has. If the server will not answer within 10 seconds, the call is refused. After `notifications/tools/list_changed`, the proxy forgets what it knew and asks again before the next call.

If a server lists the same name twice in one result, the strictest verdict applies to the name.

With no tool rule active, calls pass without a listing.

## Argument guards

Each rule names a tool glob (default `*`), an argument-name glob, and exactly one check. The argument name is matched against object keys at any depth inside `arguments`, so `path` covers `arguments.path` and `arguments.options.path`. Under a matching key, every string is checked, including strings inside arrays and nested objects. A matching key whose value holds no string passes. If any rule applies to a tool and `arguments` is not an object, the call is refused.

**`path`**: the string must name a location inside one of `roots`. The proxy refuses an empty string, a NUL, a leading `~`, and whitespace at either end. A `file:` URL is converted to a path first. It then walks the path from the server's working directory the way the operating system would: one component at a time, following each symlink as it meets it, and applying `..` to the real directory reached so far (so `link/../x` is the parent of wherever `link` points, not `x`). Components that do not exist yet are kept as written. A symlink whose target does not exist is refused. The result must be inside a root (roots are themselves resolved once at startup and must exist). This is a check at one moment by one program. See the threat model for what that does not cover.

**`url`**: the string must parse as a URL with an allowed scheme (default `https` only), no username or password, and a host on the list. Host entries are `host`, `*.host` (subdomains, not the bare host), or either with `:port`. Without a port in the entry only the scheme's default port is allowed. Strings with a backslash, a control character, whitespace or any non-ASCII character are refused before parsing, and a parsed host with anything but letters, digits, dots and hyphens (or a bracketed IPv6 address) is refused after, because those are where URL parsers disagree. The proxy does not resolve names and does not know about redirects.

**`deny`**: a JavaScript regular expression (`flags` may be any of `i`, `m`, `s`, `u`). A string that matches is refused. `--deny-arg-pattern` makes a rule with `"arg": "*"`, which covers every string in the arguments.

A refusal names the rule (`arguments[0].path`), never the value.

The `report` subcommand prints, for each visible tool, which string parameters in its schema a guard covers and which none does.

## Methods

Known methods are forwarded unless denied. Anything else is refused unless allowed by name or `methods.unknown` is `pass`.

| Direction | Requests | Notifications |
|---|---|---|
| client to server | `initialize`, `ping`, `server/discover`, `tools/list`, `tools/call`, `resources/list`, `resources/templates/list`, `resources/read`, `resources/subscribe`, `resources/unsubscribe`, `prompts/list`, `prompts/get`, `completion/complete`, `logging/setLevel`, `subscriptions/listen` | `notifications/initialized`, `notifications/cancelled`, `notifications/progress`, `notifications/roots/list_changed` |
| server to client | `ping`, `sampling/createMessage`, `elicitation/create`, `roots/list` | `notifications/cancelled`, `notifications/progress`, `notifications/message`, `notifications/tools/list_changed`, `notifications/resources/list_changed`, `notifications/prompts/list_changed`, `notifications/resources/updated`, `notifications/subscriptions/acknowledged`, `notifications/elicitation/complete` |

This is the union of the 2025-11-25 and 2026-07-28 schemas by direction, without the `tasks/*` methods. Inside a 2026-07-28 `input_required` result, the methods a server may ask for are `sampling/createMessage`, `elicitation/create` and `roots/list`; a result that asks for a denied or unknown one is replaced with an error.

A refused request from the server is answered by the proxy on the client's behalf with `-32601`. A refused notification is dropped.

## What a refusal looks like

```json
{"jsonrpc":"2.0","id":2,"error":{"code":-32602,"message":"Refused by mcp-stickler policy: tool is not declared read-only, and read-only mode is on.","data":{"mcp-stickler":{"decision":"refused","rule":"readOnly"}}}}
```

| Code | When |
|---|---|
| `-32700` | The client's line is not valid UTF-8 or not JSON. |
| `-32600` | Not a JSON-RPC 2.0 message, a batch, a bad id, an id already in flight, a message that is both a request and a response, or over `limits.requestBytes`. |
| `-32601` | Method denied or unknown. |
| `-32602` | Tool, resource, prompt or arguments refused. |
| `-32603` | The server's response was withheld (too large, malformed, or it asked for a refused method), or the proxy stopped, or the server exited with the request unanswered. |

Rule names in `error.data` and in the log: `readOnly`, `tools.allow`, `tools.deny`, `tools.unlisted`, `tools.unverifiable`, `resources.allow`, `resources.deny`, `resources.uri`, `resources.hidden`, `prompts.allow`, `prompts.deny`, `prompts.hidden`, `methods.deny`, `methods.unknown`, `arguments[n].path`, `arguments[n].url`, `arguments[n].deny`, `arguments`, `limits.requestBytes`, `limits.responseBytes`, `limits.definitionBytes`, `hiddenText`, `instructions`, `malformed`, `framing.utf8`, `framing.json`, `framing.jsonrpc`, `framing.mixed`, `framing.batch`, `framing.id`, `framing.duplicateId`, `response.unsolicited`, `progress.unknown`, `cancel.unknown`, `cancel.held`.

## Secret formats

`mcp-stickler formats` prints this list. A match is replaced with `[redacted:<id>]`.

| Id | What it matches |
|---|---|
| `private-key` | A PEM private key block, `-----BEGIN ... PRIVATE KEY-----` to its `END` line |
| `aws-access-key-id` | `AKIA` or `ASIA` followed by 16 upper-case letters or digits |
| `github-token` | `ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_` tokens |
| `github-fine-grained-token` | `github_pat_` tokens |
| `gitlab-token` | `glpat-` tokens |
| `slack-token` | `xoxb-`, `xoxp-`, `xoxa-`, `xoxr-`, `xoxs-` tokens |
| `stripe-secret-key` | `sk_live_` and `rk_live_` keys |
| `anthropic-api-key` | `sk-ant-` keys |
| `openai-api-key` | `sk-proj-`, `sk-svcacct-`, `sk-admin-` keys, and the legacy form containing `T3BlbkFJ` |
| `google-api-key` | `AIza` followed by 35 characters |
| `npm-token` | `npm_` tokens |

Chosen because each has a fixed prefix and length, so a match is almost never anything else. A private key block is matched when its `END` line comes within 20,000 characters of its `BEGIN` line. The two formats with plain upper-case prefixes (`AKIA`/`ASIA` and `AIza`) must not follow a letter or digit; the rest are matched wherever the prefix appears, including straight after an ANSI colour code or a literal `\n`. Not on the list, on purpose: AWS secret access keys (40 base64 characters with no marker), JWTs (too many are not secrets), passwords, connection strings, and anything found by entropy. Redaction runs on each string value of a server message after JSON decoding, so a token written with `\u` escapes is still caught. A token split across two strings, base64-encoded, inside binary content, or used as an object key is not.

## Hidden text

With `hiddenText: "refuse"`, a listed entry is hidden if any string in its definition (name, title, description, schema, annotations) contains one of:

- C0 control characters other than tab, line feed and carriage return; DEL; the C1 controls
- bidirectional controls U+202A to U+202E and U+2066 to U+2069, and the marks U+200E, U+200F, U+061C
- the Unicode Tags block, U+E0000 to U+E007F
- zero-width space U+200B, word joiner U+2060, U+FEFF
- line and paragraph separators U+2028, U+2029
- interlinear annotation controls U+FFF9 to U+FFFB
- lone surrogates

Not on the list: zero-width joiner and non-joiner (U+200D, U+200C) and variation selectors. Emoji and several scripts need them. Without the setting, the `report` subcommand still notes any entry that contains one of these.

This applies to listed definitions and to `instructions`. It does not apply to tool results.

## Environment

The server process starts with these variables from the proxy's own environment and no others:

- POSIX: `HOME`, `LOGNAME`, `PATH`, `SHELL`, `TERM`, `USER`
- Windows: `APPDATA`, `COMSPEC`, `HOMEDRIVE`, `HOMEPATH`, `LOCALAPPDATA`, `PATH`, `PATHEXT`, `PROCESSOR_ARCHITECTURE`, `PROGRAMDATA`, `PROGRAMFILES`, `PROGRAMFILES(X86)`, `PROGRAMW6432`, `SYSTEMDRIVE`, `SYSTEMROOT`, `TEMP`, `USERNAME`, `USERPROFILE`, `WINDIR`

That is the list the official SDK uses for stdio servers, and the same flags as `mcp-pedant`: `--pass-env NAME` adds a variable by name, `--env K=V` sets one, `--pass-all-env` hands over everything. The names (not the values) the server received are written to the audit log.

Note where the variables come from. If your MCP client starts `mcp-stickler` with a minimal environment of its own, a variable must be in the client's `env` block for `--pass-env` to find it.
