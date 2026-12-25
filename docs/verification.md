# Verification

Each claim in the [threat model](threat-model.md), and the test that holds it. Test names are quoted as they appear in the files under `test/`. `npm test` runs all of them; CI runs them on Linux, macOS and Windows with Node 22 and 24.

There are four kinds of test here, and they catch different things.

- **`engine.test.ts`, `policy.test.ts`**: the decision logic in memory, one behaviour per test.
- **`property.test.ts`, `framing.test.ts`**: random input. Hundreds of generated sessions and malformed lines, checked against properties rather than examples. This is the kind that found the bug fixed in 0.1.1; see "Found after 0.1.0".
- **`stdio.test.ts`**: the built CLI as a real child process, wrapping a fixture server that is a real child process, over real pipes. The fixture (`test/fixtures/server.mjs`) speaks both protocol eras, misbehaves on request, and appends everything it is asked to do to a file, so a test can assert that something did *not* reach it.
- **`sdk.test.ts`**: the official client SDK as the client.

## Claims

### The model or user asks for something policy does not allow

| Claim | Test |
|---|---|
| A hidden tool is not in any list result | engine: "filters tools/list to tools declaring readOnlyHint: true"; stdio: "read-only: write tools vanish from the list and cannot be called; reads work", "pagination: cursors pass through, every page is filtered" |
| A call for a tool the client was not shown never reaches the server | engine: "refuses a call to a hidden tool without the server seeing it, and allows a visible one", "refuses names the server never listed, including near misses a lenient server would accept"; stdio: "a deny list holds against a server that is lenient about names" (with a control run showing the fixture does accept the wrong case); property P1, P5 |
| The proxy lists tools itself when it has to, in order, and refuses if it cannot | engine: "lists the tools itself when the client calls before listing, holding later messages in order", "refuses the call if the server will not list its tools", "forgets what it knew when the server says the list changed"; stdio: "a call before any listing makes the proxy page through the list itself" |
| An argument rule for one tool cannot be dodged with another spelling of its name | engine: "a rule scoped to one tool is not sidestepped by a spelling the server would accept" |
| Refused reads, subscriptions and gets never reach the server | engine: "checks reads, subscriptions, listens, gets and completions", "a prompt or resource hidden from a listing cannot be fetched by name"; stdio: "resources and prompts: lists filtered, reads and gets checked"; policy: "a deny list holds against case and percent-encoding", "a resource URI with characters a URL parser deletes is refused" |
| Arguments that break a guard never reach the server | policy: the "argument guards" group, including "applies .. to where a symlink leads, as the kernel does, not to the text" and "refuses a symlink whose target does not exist yet"; stdio: "argument guards: paths outside the root and hosts off the list never reach the server" |
| What is forwarded is the value that was checked | engine: "client messages are re-serialised from what was checked: duplicate keys cannot split the proxy and the server", "members that belong to no message kind are not forwarded, in either direction" |
| Unknown methods are refused | engine: "refuses unknown requests and drops unknown notifications, in both directions"; stdio: "an unknown method with side effects never reaches the server unless allowed by name" |
| Exactly one answer to a refused request, from the proxy | engine: "does not deliver a forged response to a request it refused"; property P4 |

### Accidents

| Claim | Test |
|---|---|
| Oversized results are withheld | engine: "withholds an oversized response and drops an oversized notification"; stdio: "large messages pass intact in both directions; the limits withhold them" |
| A line over the frame cap ends the session | framing: "throws once a line passes the cap, whether in one chunk or many"; stdio: "a line past the frame cap ends the session with a reason" |
| Stdout noise does not reach the client | engine: "noise from the server is dropped, and logged"; stdio: "a hostile server: noise, forged and duplicate answers, awkward notifications, unknown notifications"; framing: "from the server: never throws, and with nothing in flight delivers no response at all" |
| Unsolicited and duplicate responses are dropped | engine: "delivers a response only to a request that is in flight, once", "treats 1 and 1.0 as one id, 1 and \"1\" as two, and huge integers by their digits"; property P4 |
| Nothing arrives for a cancelled request, from the moment the proxy reads the cancellation | engine: "cancellation: forwarded for a request in flight, after which a late answer is dropped", and the tests under "cancellation while a call is held", which cover a cancellation queued behind a held call in both eras, its place among the other client messages, progress, the held call itself, requests queued behind it, a cancellation that arrives before its request, one for a request already refused, duplicates, the proxy's own `tools/list`, id reuse before and after, a cancellation policy refuses, and the proxy stopping; stdio: "cancellation reaches the server, and a server that ignores it cannot answer anyway", "a cancellation sent while a call is held counts at once, in both eras"; property P6 |
| Listed secret formats are redacted | policy: the "secret formats" group, "redaction catches a token that follows an escape code, a literal backslash-n or a percent escape", "private key blocks: found, bounded, and linear in hostile input"; engine: "redacts secrets in results, errors and notifications, and says how many in the log", "redacts a secret that was written with JSON escapes"; stdio: "redaction: secrets are replaced, numbers elsewhere in the same message keep their digits" |
| `readOnlyHint` must be the boolean `true` | policy and engine read-only tests; the fixture's `string_hint` tool declares `"true"` and is hidden in every stdio and SDK run |

### A server that is trying

| Claim | Test |
|---|---|
| The server does not inherit the environment | stdio: "the server does not see the parent's variables unless they are passed by name"; policy: "the server's environment" group, which also compares the default list with the SDK's |
| No delivery for a refused, unsent, answered or cancelled request | as above; stdio hostile-server test |
| Denied sampling, elicitation and roots never reach the client | engine: "server requests (2025 revisions): known ones round-trip, denied ones are answered for the client", "input_required (2026-07-28): a denied or unknown embedded request turns the result into an error"; stdio: "server-to-client requests round-trip, and are answered for the client when denied", "input_required passes, unless it asks for a denied method" |
| A parsing difference cannot show the client what the proxy hid | engine: "a server cannot use duplicate keys to show the client a list the proxy did not judge", "a server cannot use duplicate keys to make the proxy and the client see different messages"; stdio: "a list with duplicate keys is delivered as the one list the proxy judged" |
| One line cannot be two kinds of message | engine: "a response with both a result and an error is withheld, not forwarded with its result unjudged", "a server message cannot be a request to the proxy and a response to the client" |
| Hidden-text and size refusals, instruction stripping | engine: the "server text" group; stdio: "hidden text and oversized definitions are hidden when those refusals are on; instructions are stripped on request" |
| A changed definition is logged | engine: "logs a definition that changes between listings"; stdio: "list-changed: the notification passes, the proxy re-reads, and a changed definition is logged" |

### The documented limit, tested as a limit

| Claim | Test |
|---|---|
| A server that lies in `readOnlyHint` gets its tool listed and called | engine: "a server that lies in its annotations gets its tool through; this is the documented limit"; stdio: "read-only is the server's word: the tool that lies is listed and runs", which also shows an allow list stopping it |
| A structurally different URI is not recognised by a deny list | policy: "documented limit: a different URI structure for the same thing is not recognised by a deny list" |

### Failing closed

| Claim | Test |
|---|---|
| Bad policy, unknown flag, empty allow list, unopenable log, missing root, bad pattern: exit 2 and the server never starts | stdio: the eleven cases under "failing closed before anything starts". Each asserts the fixture's call file was never created. |
| A log write failure stops everything and tells every waiting request | engine: "a log that cannot be written stops everything and tells waiting requests why", "a log failure while answering from the server side is also fatal, and the answer is not delivered", "when the log fails while one answer is being handled, that request and every other one waiting are told" |
| The record is written before the message moves | engine: "writes the record before it forwards the message" |
| Malformed input is answered, never forwarded | engine: "malformed input from the client is answered, never forwarded"; framing: "from the client: never throws, never forwards anything that is not a JSON-RPC 2.0 object" |

### Transparency

| Claim | Test |
|---|---|
| Progress, in order, before the result | stdio: "progress notifications arrive in order, before the result"; sdk: "progress and results arrive through the SDK's own plumbing" |
| Pagination, list-changed, subscriptions | stdio tests of those names |
| Both eras | every stdio group is run on the 2025 handshake or on 2026-07-28; sdk runs legacy, pinned 2026-07-28 and auto negotiation |
| Large messages, exact numbers | stdio: "large messages pass intact in both directions; the limits withhold them" (8 MB down, 3 MB up); engine: "an unchanged server message is re-serialised to the same value: numbers keep their text, whitespace and escape spelling do not"; framing: "property: serialise(parseLossless(x)) parses to the same value as x" |
| Allowed messages are never dropped or reordered | property P2, P3 |

### Process lifecycle

| Claim | Test |
|---|---|
| The server does not outlive the proxy | stdio: "closing stdin shuts the server down and exits 0", "a server that ignores EOF is stopped anyway", "a signal to the proxy takes the server with it", "SIGQUIT and SIGHUP take the server along as well" (the two signal tests are skipped on Windows) |
| Answers still arrive after the client half-closes; a last line without a newline counts | stdio: "answers still arrive after the client half-closes", "a last line with no newline is still answered" |
| A server that dies leaving its stdout held open does not hang the proxy | stdio: "a server that exits while something else holds its stdout does not leave the proxy hanging" |
| Exit codes | stdio: "the server's own exit code is the proxy's", "a command that does not exist is exit 2" |

## The properties

`property.test.ts` generates sessions: a random policy (read-only or not, allow and deny lists, denied methods), then a random interleaving of client traffic (calls to listed, hidden, unlisted and misspelled tools; known, unknown and denied methods; cancellations of requests the server has and of requests the proxy is still holding; garbage lines) and server traffic (answers, forged answers, notifications). At the end the server answers every request the client cancelled, late, as a server that ignores cancellation would. An oracle that shares no code with the policy or the engine decides what should happen, from plain set membership. After each session:

- **P1** no refused call reached the server
- **P2** every allowed client message reached the server, once, in the order sent
- **P3** every allowed server notification reached the client, once, in the order sent
- **P4** every client request got exactly one answer, and nothing was answered that was not asked
- **P5** no hidden tool appeared in any list the client received
- **P6** a request the client cancelled got no answer at all, and one cancelled before the proxy forwarded it never reached the server

Two runs on every `npm test`: 400 arbitrary sessions, and 300 that are mostly tool calls under a read-only policy. Sessions that once broke a property are pinned in the file and run first.

That is a small sample, and it is how a bug got past 0.1.0. `STICKLER_PROPERTY_RUNS` and `STICKLER_PROPERTY_SEED` set the number of sessions per run and the seed. Before tagging 0.1.1 I ran 200,000 sessions of each of the two runs on five seeds (1, 42, 640211154, 20261224 and -1234567), and 300,000 of each on a seed fast-check picked: 2.6 million sessions, no failures, about 75 seconds a seed on a laptop.

## Mutation checks

`node scripts/mutate.mjs` removes one piece of enforcement at a time from the source and runs the in-memory tests against it. A mutant the tests still pass with is a check nobody is testing. There are 30: forwarding a refused call, skipping argument guards, calling an unlisted tool, calling through when the list could not be loaded, not waiting for the list, leaving hidden entries in a list, delivering unsolicited responses, keeping cancelled requests answerable, letting a cancellation wait behind a held call before it counts, forwarding a held call the client cancelled, judging a queued request the client cancelled, telling the server about a cancellation of a request it never got, forwarding raw bytes in either direction, accepting mixed messages, fetching hidden prompts and resources, never redacting, ignoring the size limit, delivering any progress token, passing a denied input request, passing unknown methods, accepting a truthy `readOnlyHint`, exact-case resource deny, accepting an empty allow list, argument rules without a listed tool, textual `..`, URLs with credentials, URLs on any port.

All 30 are killed. The first time I ran this, one survived (forwarding the client's raw bytes), because the test harness was parsing what the engine sent before comparing. The harness now keeps the bytes.

## Against real servers

`node scripts/e2e-servers.mjs servers.json` connects the SDK client to a server twice, directly and through `--read-only`, in each era the server speaks. It checks that the proxied list is exactly the directly listed tools that declare `readOnlyHint: true`, calls every hidden tool through the proxy and requires a refusal, and calls every read-only tool that needs no arguments both ways and requires the same answer.

Run on 2026-12-24 against five servers, on both the 2025 handshake and 2026-07-28:

| Server | Direct | Through `--read-only` | Hidden tools refused when called | Reads identical |
|---|---|---|---|---|
| `@modelcontextprotocol/server-filesystem` 2.5.0 | 18 | 10 | 8 of 8 | 3 of 3 |
| receipts-mcp | 4 | 2 | 2 of 2 | 2 of 2 |
| too-loud | 7 | 5 | 2 of 2 | 1 of 1 |
| blame-mcp | 3 | 3 | none to refuse | no tool callable without arguments |
| make-the-ferry | 3 | 3 | none to refuse | 1 of 1 |

The last two have only read-only tools, so the result there is that nothing was lost.

## mcp-pedant

[mcp-pedant](https://github.com/ACHultman/mcp-pedant) audits a server for protocol conformance. Run against a server directly and against the same server behind the proxy, it should report the same thing. If the proxy broke the handshake, pagination, error codes or either era, it would not.

| Target | Direct | Through the proxy, no rules | Through `--read-only` |
|---|---|---|---|
| receipts-mcp | 100, no findings | 100, no findings | 100, no findings (with `--redact-secrets` too) |
| server-filesystem 2.5.0 | 94, four findings | 94, the same four | 94, the same four rules |

Under `--read-only` one of the four findings names fewer parameters, because eight tools are no longer listed. The proxy added no finding in any run.

## What it costs

`npm run bench`, on an Apple M-series laptop with Node 24.19, against `scripts/bench-server.mjs`, which does nothing but answer. "Everything on" is read-only, redaction, an argument pattern and the audit log.

| | Direct | Proxy, no rules | Proxy, everything on |
|---|---|---|---|
| Small `tools/call`, p50 | 12 µs | 33 µs | 48 µs |
| Small `tools/call`, p99 | 28 µs | 63 µs | 93 µs |
| 1 MB text result | 0.8 ms (1290 MB/s) | 2.1 ms (466 MB/s) | 3.4 ms (295 MB/s) |
| 16 MB text result | 11.5 ms (1386 MB/s) | 33.0 ms (484 MB/s) | 51.2 ms (313 MB/s) |
| 2.6 MB table of numbers | 7.0 ms (389 MB/s) | 59.1 ms (46 MB/s) | 62.5 ms (44 MB/s) |

The numbers case is slow because the parser keeps the source text of every number, so that `1.0` and a 20-digit integer come out as they went in. That costs a callback per value. I decided exactness was worth more than speed on a path where 46 MB/s is still faster than any tool produces JSON.

Not measured: Windows, Linux, memory, or many clients at once (there is only ever one).

## An outside read

Before release I ran a second, independent review pass: an AI agent that had not seen the code before, given the threat model and told to attack it and report only what it could demonstrate. No human security reviewer has audited this yet. The pass found nine things. None got a refused tool call to the server. All are fixed and have tests:

1. A response with both `result` and `error` skipped list filtering. Now withheld.
2. A server "request" carrying a `result` was forwarded whole. Now dropped; messages are forwarded with only their own members.
3. Prompts and resources hidden for their content could still be fetched by name. Now refused once seen. The remaining gap is written up in the threat model.
4. Tabs and newlines in a resource URI slipped past the globs. Now refused.
5. The path guard cancelled `..` textually before following symlinks, and accepted dangling symlinks. Rewritten to walk the path as the kernel does.
6. An empty allow list meant "allow everything". Now an error.
7. An argument rule scoped to a tool could be dodged with a name the server accepted leniently. Argument rules now turn on the exact-name check.
8. A server that exited leaving a helper holding its stdout hung the proxy and masked the exit code; SIGQUIT orphaned the server. Fixed.
9. Smaller: redaction missed tokens after an escape code; the private-key pattern took a second per megabyte of hostile input; one waiting request was not told when the log failed; a final line without a newline was ignored.

That it found nine is the reason to get a human to do the same.

## Found after 0.1.0

The property test found this one on CI, with fast-check seed 640211154. Four steps: the client lists tools, calls a tool, cancels the list, and the server answers the list.

The threat model said that after the client cancels a request, nothing more arrives for that id. That did not hold while a tool call was being held. Under any tool rule, a call made before the proxy has a tool list waits while the proxy lists the tools itself, and later client lines queue behind it so that the server sees them in order. A cancellation in that queue did nothing until its turn came. If the server answered the request in the meantime, the answer was delivered to the client. When the cancellation's turn did come it named nothing in flight, so it was dropped as `cancel.unknown` and the server never heard it.

What was exposed: a response the client had already cancelled could still arrive, and the server went on working on a request nobody wanted. The window was however long the proxy's own `tools/list` took. That has a ten second timeout on each page. It was not a way around policy. The response that got through was the answer to a request the proxy had allowed, and it was filtered, size-checked and redacted like any other. No refused call reached the server and no hidden entry was shown.

Why 0.1.0 shipped with it: every test of cancellation sent the cancellation with nothing held, and the property oracle let a cancelled request have one answer or none. So the delivered answer passed, and a session only failed when the missing cancellation showed up as a hole in what the server received (P2). That takes a particular four steps in a particular order, and 400 sessions a run had not produced them.

In 0.1.1 a cancellation counts when the proxy reads it. The request it names is taken out of flight at once, and the cancellation keeps its place in the queue for the server. A request that is cancelled while the proxy still holds it, the held call or anything queued behind it, is never forwarded and never answered. The tests are in the "Nothing arrives for a cancelled request" row above. The oracle now requires no answer at all for a cancelled request (P6), cancels held requests as well as forwarded ones, and has the server answer cancelled requests late. The failing session is pinned.

Looking at the code around it, I found one thing I have not changed. If the session dies while a call is held (the log fails, or the server exits), requests queued behind the held call are not told why, where requests already forwarded are. The session is over either way and the client sees the pipe close.
