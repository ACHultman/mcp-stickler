# Changelog

## 0.1.0

First release. stdio servers only.

- Read-only mode from `readOnlyHint: true`. A tool with no annotation counts as writing.
- Allow and deny lists for tools, resources, prompts and methods, by name or glob.
- The callable set is the shown set: with any tool rule on, a call must name exactly a tool the server listed and policy left visible.
- Argument guards: paths inside roots, URL hosts on a list, deny patterns.
- Size limits for requests, responses, single lines and listed definitions.
- Optional redaction of eleven secret formats in what the server sends.
- Unknown methods refused by default, in both directions.
- Minimal environment for the server process, with variables passed by name.
- Append-only JSONL audit log of every message and decision, hashes and sizes by default.
- `report` subcommand: list what a policy would show and hide without calling anything.
- Both protocol eras: the 2025 `initialize` handshake and 2026-07-28 per-request metadata.
- Every message is re-serialised from the value that was judged, in both directions, with only the members its kind may have.
