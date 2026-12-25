# Audit log

`--log <file>` appends one JSON object per line. The file is opened in append mode and created with mode 0600 if it does not exist. Each record is written with a synchronous write before the message it describes is forwarded. If the file cannot be opened, the server is not started. If a write fails mid-session, the proxy stops forwarding, answers waiting requests with an error, and exits 1.

By default a record holds sizes and SHA-256 hashes, not payloads. `--log-payloads` adds the message itself under `message`, and the server's argv to the session record. A log with payloads contains whatever your tools returned.

## Records

Every record has `ts` (ISO 8601), `session` (a UUID per run), `seq` (0, 1, 2, ... within the session) and `type`.

### `session`

First record of a run.

```json
{"ts":"2026-12-24T09:50:53.015Z","session":"1cb32019-...","seq":0,"type":"session","version":"0.1.0","pid":16743,"command":"node","commandSha256":"d26e5fe3...","cwd":"/work","envNames":["HOME","LOGNAME","PATH","SHELL","TERM","USER"],"policySha256":"555753db...","policy":{"readOnly":true,"log":{"path":"/work/audit.jsonl"}}}
```

`command` is the basename of the server command. `commandSha256` is a hash of the full command and arguments, so two runs of the same server can be matched without the log holding a path or a token passed as an argument. `policy` is the effective policy after merging file and flags.

### `message`

One per JSON-RPC message, in either direction, including the ones the proxy sends itself.

```json
{"ts":"...","session":"...","seq":6,"type":"message","dir":"c2s","kind":"request","id":2,"method":"tools/call","target":"write_file","argBytes":26,"argSha256":"c58c76e9...","decision":"refused","rule":"readOnly","why":"tool is not declared read-only, and read-only mode is on","bytes":116,"sha256":"7d63a77c..."}
{"ts":"...","session":"...","seq":8,"type":"message","dir":"s2c","kind":"response","id":3,"method":"tools/call","target":"list_allowed_directories","ms":4,"decision":"allowed","bytes":362,"sha256":"70dcc6c3..."}
```

| Field | Meaning |
|---|---|
| `dir` | `c2s` (client to server) or `s2c` |
| `kind` | `request`, `notification`, `response`, or `invalid` |
| `origin` | `"proxy"` when the proxy sent the request itself (its own `tools/list`) or the record is the answer to one |
| `id` | The JSON-RPC id. A string id longer than 64 characters is replaced by `{"sha256": ...}`. |
| `method` | For a response, the method of the request it answers |
| `target` | Tool name, resource URI or prompt name |
| `argBytes`, `argSha256` | Size and hash of the serialised `arguments` of a `tools/call` |
| `decision` | See below |
| `rule`, `why` | For anything not simply allowed: the rule name (listed in [policy.md](policy.md#what-a-refusal-looks-like)) and one sentence |
| `shown` | For a list result: `name` and definition `sha256` of each entry delivered (first 500) |
| `hidden` | For a filtered list: `name` and `rule` of each entry removed (first 500) |
| `isError` | `true` when a tool result said so |
| `cancels` | On a client's `notifications/cancelled`: the id of the request it cancelled |
| `redactions` | For a redacted message: count per format id |
| `ms` | For a response: time since the request was forwarded |
| `protocolVersion`, `instructions` | On the response to `initialize` or `server/discover`. `instructions` holds `sha256`, `bytes`, and `stripped` (the rule) if they were removed |
| `bytes`, `sha256` | Size and hash of the line as it arrived |
| `message` | The parsed message. Only with `--log-payloads`. |

### Decisions

| `decision` | Meaning |
|---|---|
| `allowed` | Forwarded. |
| `hidden` | A list or handshake result was forwarded with entries or `instructions` removed. |
| `redacted` | Forwarded with secrets replaced. |
| `refused` | Not forwarded. If it was a request, the proxy answered it with an error. |
| `dropped` | Not forwarded and nobody was told: stdout noise, an unsolicited or duplicate response, progress for a token not in flight, a refused notification, a request the client cancelled before the proxy had forwarded it (`cancel.held`), and the cancellation of such a request, which the server has no use for. |

A message that was both filtered and redacted is recorded as `hidden`, with `redactions` present.

### `event`

Things that are not messages.

```json
{"ts":"...","session":"...","seq":41,"type":"event","event":"definition-changed","kind":"tool","name":"read_note","before":"9f2c...","after":"41ab..."}
```

`definition-changed` means the server listed a tool, prompt, resource or its `instructions` with a different definition than earlier in the same session. Nothing is blocked. It is there so you can see it.

### `end`

Last record of a run that ended in an orderly way.

```json
{"ts":"...","session":"...","seq":9,"type":"end","reason":"server exited (code 0)","exitCode":0,"counts":{"allowed":7,"hidden":0,"refused":1,"redacted":0,"dropped":0}}
```

A session with no `end` record was killed, or the log failed.

## Reading it

```sh
# everything that was refused, and why
jq -c 'select(.decision=="refused") | {ts, method, target, rule}' audit.jsonl

# which tools were called, how often
jq -r 'select(.dir=="c2s" and .method=="tools/call" and .decision=="allowed") | .target' audit.jsonl | sort | uniq -c

# did any definition change mid-session
jq -c 'select(.event=="definition-changed")' audit.jsonl
```

To check whether a particular payload is the one in the log, hash the exact line (without its newline) and compare with `sha256`.

## What the log is not

It is a file owned by you. It is not signed, hash-chained or sent anywhere. Anything that can write the file can alter it, including an agent with a shell tool. Hashes of short arguments can be guessed by trying candidates. If you need tamper evidence, point `--log` at a location the agent cannot write, or ship the lines elsewhere as they are written.
