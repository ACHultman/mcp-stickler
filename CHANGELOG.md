# Changelog

## 0.1.1

### Fixed

- A cancellation sent while the proxy was holding a tool call did not count until the held call was finished. A call is held when a tool rule is on and the proxy has to list the server's tools itself before it can judge the call; later client lines wait behind it. If the server answered the cancelled request during that wait, the answer was delivered to the client, and the cancellation was then dropped as `cancel.unknown` and never reached the server. So a response the client had cancelled could still arrive, and the server kept working, for as long as the proxy's own `tools/list` took (it has a ten second timeout on each page). The repo's property test found it. It was not a policy bypass: the response belonged to a request the proxy had allowed and was filtered, size-checked and redacted as usual. Now a cancellation counts from the moment the proxy reads it, and is forwarded in its place among the other client messages.

### Changed

- A request the client cancels while the proxy is still holding it is dropped: not forwarded, and not answered, since a cancelled request gets no answer. That covers the held call and anything queued behind it. The server is not sent the cancellation either, because it never had the request. Before, the request was forwarded or refused when its turn came and the cancellation followed it. Both lines are logged as `dropped` with the new rule `cancel.held`.

### Tests

- The property oracle requires that a cancelled request gets no answer at all (P6), cancels requests the proxy is holding, and has its server answer cancelled requests late. The session that found the bug is pinned. `STICKLER_PROPERTY_RUNS` and `STICKLER_PROPERTY_SEED` allow long runs.
- Four more mutation checks, 30 in all.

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
