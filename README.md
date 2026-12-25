# mcp-stickler

[![CI](https://github.com/ACHultman/mcp-stickler/actions/workflows/ci.yml/badge.svg)](https://github.com/ACHultman/mcp-stickler/actions/workflows/ci.yml)

A policy proxy for MCP servers. It starts the server you name, stands between it and your client, and enforces what the agent is allowed to do: which tools it sees, which it can call, with what arguments, and what comes back. It writes down every decision.

<picture>
  <source media="(prefers-color-scheme: dark) and (max-width: 640px)" srcset=".github/readme/hero-dark-narrow.svg">
  <source media="(prefers-color-scheme: dark)" srcset=".github/readme/hero-dark.svg">
  <source media="(max-width: 640px)" srcset=".github/readme/hero-light-narrow.svg">
  <img src=".github/readme/hero-light.svg" width="836" alt="Terminal output of mcp-stickler report in read-only mode, run against the official filesystem reference server, version 2.5.0. Tools: 10 visible, 8 hidden. Four visible tools are listed, each with readOnlyHint true, the size of its definition and a hash of it. Two hidden tools, write_file and append_file, are listed with the reason: tool is not declared read-only, and read-only mode is on. The rest is cut. The output ends with the section Read this before trusting the above: read-only mode goes by readOnlyHint, which is the server's own claim, and this is a filter on MCP messages, not a sandbox.">
</picture>

```sh
npx -y github:ACHultman/mcp-stickler#v0.1.1 --read-only -- npx -y @modelcontextprotocol/server-filesystem@2.5.0 ~/project
```

Node 22 or later. `~/project` has to exist. npm 12 needs `--allow-git=root` after `-y`. More under [Install](#install).

Here is the reference filesystem server (2.5.0), listed directly and then through that command. The second column is what the model is told exists.

```
direct (18 tools)             through --read-only (10 tools)
read_file                     read_file
read_text_file                read_text_file
read_media_file               read_media_file
read_multiple_files           read_multiple_files
write_file
append_file
edit_file
create_directory
list_directory                list_directory
list_directory_with_sizes     list_directory_with_sizes
directory_tree                directory_tree
move_file
copy_file
delete_file
delete_directory
search_files                  search_files
get_file_info                 get_file_info
list_allowed_directories      list_allowed_directories
```

A model that calls `write_file` anyway gets this, and the server never sees the call:

```json
{"jsonrpc":"2.0","id":2,"error":{"code":-32602,"message":"Refused by mcp-stickler policy: tool is not declared read-only, and read-only mode is on.","data":{"mcp-stickler":{"decision":"refused","rule":"readOnly"}}}}
```

Read this part before relying on it. **Read-only mode goes by `readOnlyHint`, which is the server's own claim about itself.** It holds a cooperative server to its word and treats a tool with no annotation as writing. A server that lies gets its tool listed. And **this is a filter on MCP messages, not a sandbox**: the server is an ordinary process running as you, and can do anything you can whatever the proxy refuses. The [threat model](docs/threat-model.md) says what this stops and, at the same length, what it does not.

It is the companion to [mcp-pedant](https://github.com/ACHultman/mcp-pedant). That one tells you what is wrong with a server. This one limits what a server can be asked to do.

## Install

Node 22 or later. There is nothing on npm yet; run it from the tag.

```sh
npx -y github:ACHultman/mcp-stickler#v0.1.1 --help
```

npm 12 wants `--allow-git=root` before it will install from a git URL:

```sh
npx -y --allow-git=root github:ACHultman/mcp-stickler#v0.1.1 --help
```

Pin by tag. A 40-character commit SHA in that position fails on npm 10.

## Use it with a client

Everything before the first `--` configures the proxy. Everything after is the server command, unchanged.

Claude Code:

```sh
claude mcp add files -- npx -y github:ACHultman/mcp-stickler#v0.1.1 --read-only --log ~/.mcp-audit/files.jsonl -- npx -y @modelcontextprotocol/server-filesystem ~/project
```

`.mcp.json`, or any client that takes a command and arguments:

```json
{
  "mcpServers": {
    "files": {
      "command": "npx",
      "args": [
        "-y", "github:ACHultman/mcp-stickler#v0.1.1",
        "--read-only",
        "--path-arg", "path,paths", "--path-root", "/home/me/project",
        "--redact-secrets",
        "--log", "/home/me/.mcp-audit/files.jsonl",
        "--",
        "npx", "-y", "@modelcontextprotocol/server-filesystem", "/home/me/project"
      ]
    }
  }
}
```

On npm 12, put `--allow-git=root` after `-y` in either form.

The server gets a minimal environment (PATH, HOME and a few others), not yours. If it needs a token, name it: `--pass-env GITHUB_TOKEN`. The variable has to be in the environment the client gives the proxy, so put it in the client's `env` block too.

## See what a policy would do first

`report` starts the server, lists what it offers, shows what the policy would hide, and exits. It lists only. It calls nothing.

```
$ mcp-stickler report --read-only -- npx -y @modelcontextprotocol/server-filesystem@2.5.0 ~/project
mcp-stickler 0.1.1 report
server: secure-filesystem-server 2.5.0, protocol 2026-07-28 (per-request metadata)
policy: sha256 35c66871ea08
instructions: none

Tools: 10 visible, 8 hidden
  visible  read_file                  readOnlyHint: true  1009 B  0e9babed8e13
  visible  read_text_file             readOnlyHint: true  1516 B  624e8abbfc4c
  visible  read_media_file            readOnlyHint: true  1672 B  764a0cefb130
  visible  read_multiple_files        readOnlyHint: true  1004 B  c7f1382cbb9e
  hidden   write_file                 tool is not declared read-only, and read-only mode is on [readOnly]
  ...
```

The hash after each visible entry is of its whole definition. Save two reports and diff them to see whether a server changed a description between versions. `--json` gives the same thing for a script.

## What you can ask for

The full reference, including the policy file, is [docs/policy.md](docs/policy.md).

| | Flags |
|---|---|
| Read-only | `--read-only` |
| Tools, resources, prompts by name or glob | `--allow-tool`, `--deny-tool`, `--allow-resource`, `--deny-resource`, `--allow-prompt`, `--deny-prompt` |
| Methods | `--deny-method 'sampling/*'`, `--allow-method`, `--unknown-methods` |
| Paths must stay inside a directory | `--path-arg path,paths --path-root ~/project` |
| URLs must name a listed host | `--url-arg url --url-host api.github.com` |
| Refuse arguments matching a pattern | `--deny-arg-pattern 'DROP TABLE'` |
| Size limits | `--max-request-bytes`, `--max-response-bytes`, `--max-frame-bytes`, `--max-definition-bytes` |
| Redact secret-shaped strings in results | `--redact-secrets` |
| Server text | `--strip-instructions`, `--refuse-hidden-text` |
| Environment for the server | `--pass-env NAME`, `--env K=V`, `--pass-all-env` |
| Audit log | `--log file.jsonl`, `--log-payloads` |
| Same settings from a file | `--config policy.json` |

A few things worth knowing:

- **With any tool rule on, the callable set is the shown set.** A call must name exactly a tool the server listed and the policy left visible. A deny list for `write_file` is not defeated by a server that also answers to `Write_File`. Prompts and resources are matched by name instead, which is weaker; use allow lists for those.
- **Redaction covers eleven formats** with fixed prefixes: PEM private keys, AWS access key IDs, and GitHub (classic and fine-grained), GitLab, Slack, Stripe, Anthropic, OpenAI, Google and npm tokens. `mcp-stickler formats` lists them. It does not catch AWS secret keys, JWTs, passwords, or anything encoded. It is for the tool that reads a `.env` by accident.
- **Methods I do not know are refused by default**, in both directions, with an error that names the flag to allow them. Otherwise an extension method could be a second way to run a tool. The tasks methods are in this category.
- **Descriptions pass through as the server wrote them.** I do not truncate them (cutting a sentence can change its meaning) or scan them for injection (I could not tell you what that guarantees). Hidden tools contribute no text at all, definition hashes are logged so changes show, and two mechanical refusals are available: definitions over a size, and definitions containing invisible or bidirectional control characters.
- **It fails closed.** A policy that does not parse, an unknown flag, a log that cannot be opened: exit 2 and the server is never started. A log write that fails mid-session ends the session.

## Audit log

One JSON line per message and decision, appended, written before the message is forwarded. Hashes and sizes by default, not payloads.

```json
{"ts":"2026-12-24T09:50:53.115Z","session":"1cb32019-50e8-4efd-9bbb-a7641cff26b1","seq":6,"type":"message","dir":"c2s","kind":"request","id":2,"method":"tools/call","target":"write_file","argBytes":26,"argSha256":"c58c76e9...","decision":"refused","rule":"readOnly","why":"tool is not declared read-only, and read-only mode is on","bytes":116,"sha256":"7d63a77c..."}
{"ts":"2026-12-24T09:50:53.119Z","session":"1cb32019-50e8-4efd-9bbb-a7641cff26b1","seq":8,"type":"message","dir":"s2c","kind":"response","id":3,"method":"tools/call","target":"list_allowed_directories","ms":4,"decision":"allowed","bytes":362,"sha256":"70dcc6c3..."}
```

Decisions are `allowed`, `hidden`, `redacted`, `refused` and `dropped`. The format is in [docs/audit-log.md](docs/audit-log.md). It is a plain file: not signed, not chained. Something that can write it can change it.

## Threat model, in brief

The whole thing is [docs/threat-model.md](docs/threat-model.md). I wrote it before the code.

| Against | What holds | What does not |
|---|---|---|
| A model that has been prompt-injected, or a user poking around | A hidden tool, resource or prompt is not listed and cannot be called. Arguments that break a guard do not reach the server. Unknown methods are refused. | Anything it can do through tools you left visible. A read-only tool can still carry data out in its arguments. Guards check the argument names you listed, not the ones you forgot. |
| A buggy server | Oversized results are withheld. Stdout noise, duplicate and unsolicited responses, and answers after a cancellation are dropped. Listed secret formats are redacted if you ask. | A tool wrongly annotated read-only. |
| A malicious server | It does not get your environment. It cannot forge answers to requests that were refused or never made. It cannot ask for sampling or elicitation if you deny them. Hidden tools add nothing to the model's context. | **Nearly everything else.** It runs as you and can read your files and open sockets without being asked. It can lie in `readOnlyHint`. Its descriptions and results reach the model as written, injection included. Redaction will not stop it. You need an OS sandbox for this adversary. |
| Someone reading the log later | Every request and decision is there, in order, with hashes. | Tamper evidence. |

Not in 0.1: Streamable HTTP. Fronting a remote server means holding OAuth tokens, checking `Origin`, and mirroring routing headers, and I would rather not ship that half-tested in a security tool.

## What it costs

On an M-series Mac with Node 24, measured by `npm run bench` against a trivial server, so these are the proxy's own cost and nothing else:

| | Direct | Through the proxy | With every check and the log on |
|---|---|---|---|
| Small `tools/call`, median round trip | 12 µs | 33 µs | 48 µs |
| 1 MB text result | 0.8 ms | 2.1 ms | 3.4 ms |
| 16 MB text result | 11.5 ms | 33.0 ms | 51.2 ms |
| 2.6 MB of JSON numbers (50,000 rows) | 7.0 ms | 59.1 ms | 62.5 ms |

About 20 to 35 microseconds a call. Large text passes at 300 to 480 MB/s. Number-heavy results are the slow case, around 45 MB/s, because every number's original text is kept so that re-serialising cannot change a digit.

## How it was checked

[docs/verification.md](docs/verification.md) maps each claim to its test. In short: unit tests, property tests over random interleavings with an independent oracle, fuzzing of the parser, a hostile fixture server driven through a real process on both protocol eras, the official SDK client in each negotiation mode, and 30 mutation checks that the tests fail when a piece of enforcement is removed. A separate adversarial review found nine things, which are fixed and listed. After 0.1.0 the property tests found a case where a cancellation did not count while a call was held. It is fixed in 0.1.1 and written up in the same place. It was also run in read-only mode around the reference filesystem server and four of my own servers, and `mcp-pedant` reports the same findings for a server wrapped and unwrapped.

## Prior art

Plenty: [docs/prior-art.md](docs/prior-art.md). Several small wrappers filter tools by name, a few do read-only from annotations, and gateways such as agentgateway and ToolHive do far more for organisations. If your client already has per-tool permissions (Claude Code does), that covers blocking tools by name for that one client. What I could not find in one tested package was the combination here, with the limits written down.

## Development

```sh
npm ci
npm run check     # lint, typecheck, build, test
npm run bench
```

One runtime dependency (`cross-spawn`, for starting commands correctly on Windows). The proxy core is its own JSON-RPC framing; the official SDK is a dev dependency used only as a test client.

[CONTRIBUTING.md](CONTRIBUTING.md) says what a bug report or a new rule needs, [SECURITY.md](SECURITY.md) says how to report a vulnerability, and [CHANGELOG.md](CHANGELOG.md) says what changed.

## Related

- [mcp-pedant](https://github.com/ACHultman/mcp-pedant): the reviewer. It audits an MCP server and cites the spec for each finding.
- [mcp-stickler](https://github.com/ACHultman/mcp-stickler): the proxy. It sits between a client and a stdio server and enforces a policy.
- [careful-mcp-server](https://github.com/ACHultman/careful-mcp-server): the starter. It writes a TypeScript MCP server that passes the review.
- [claude-plugins](https://github.com/ACHultman/claude-plugins): the marketplace. It installs my MCP servers as Claude Code plugins.

## Licence

MIT. Adam Hultman.
