# Contributing

The most useful thing you can send is a message that got through when the policy said it should not. The second is a server the proxy breaks. This says what each needs.

If the first one is exploitable, it is a vulnerability and goes through [SECURITY.md](SECURITY.md), not a public issue.

## Something got through, or something was wrongly refused

Open an issue with:

- the version (`mcp-stickler --version`),
- the policy, as flags or as the file,
- the smallest sequence of JSON-RPC lines that shows it, and which side sent each,
- what you expected, and the line of [docs/policy.md](docs/policy.md) or [docs/threat-model.md](docs/threat-model.md) you are reading it from.

The fixture server in `test/fixtures/server.mjs` is usually enough to reproduce against. `mcp-stickler report --read-only -- <command>` prints what a policy would show and hide without calling anything, which is often the whole report.

## A server it breaks

The proxy is meant to be invisible when policy allows the message. If a server works directly and not through `mcp-stickler` with no rules on, that is a bug. Say which server and version, which client, and which protocol revision they negotiated if you know. An [audit log](docs/audit-log.md) of the session helps; check it for anything private before you paste it.

## Proposing a rule or a guard

Open an issue before writing code. A new kind of rule needs three things.

1. **A decision made from the message alone.** The same message under the same policy gets the same answer every time. No model calls, no network, no timing.
2. **A limit you can write down.** Every rule here has a sentence in [docs/threat-model.md](docs/threat-model.md) saying what it does not stop. If you cannot write that sentence, the rule is promising more than it does.
3. **Failing closed.** If the rule cannot be evaluated (the tool list did not load, the argument is not the type the guard expects), the message is refused, and the test says so.

## What the pull request contains

- The change, in `src/`. Enforcement lives in `engine.ts`, `policy.ts` and `guards.ts`.
- A test for it. In-memory tests are `test/engine.test.ts`, `policy.test.ts`, `framing.test.ts` and `property.test.ts`. `test/stdio.test.ts` drives the built CLI against the fixture server as a real process, and `test/sdk.test.ts` does the same with the official SDK client.
- For new enforcement, a mutant in `scripts/mutate.mjs` that takes the check out. `node scripts/mutate.mjs` runs the in-memory tests against each mutant and reports any that survive. A surviving mutant is a check nothing is testing.
- If the property tests should know about it, the oracle in `test/property.test.ts` updated. The oracle shares no code with the engine on purpose. Do not import from `src/` to save typing.
- The claim added to [docs/verification.md](docs/verification.md) with the test that holds it, and [docs/policy.md](docs/policy.md) if there is a new option.
- A line in `CHANGELOG.md`. A change that refuses something it used to forward goes under Changed and says so plainly, because it can break a working setup.

## Running it

Node 22 or newer.

```sh
npm ci
npm run check     # lint, typecheck, build, test
npm run bench     # what the proxy costs: direct, proxied, proxied with everything on
node scripts/mutate.mjs
```

`npm test` builds first, because the process tests run `dist/cli.js`. CI runs the same steps on Linux, macOS and Windows, on Node 22 and 24, then packs the tarball, installs it somewhere else and runs it.

`node scripts/e2e-servers.mjs servers.json` wraps real servers in read-only mode and compares them with the SDK client, directly and through the proxy. It needs the servers installed and is not part of CI. The header of the script has the file format.

## The README picture

The terminal picture at the top of the README is drawn from real output by `scripts/render-hero.mjs`. If you change what `report` prints, run `npm run build && npm run hero`, look at the four files in `.github/readme/`, and commit them. It runs the report against the filesystem reference server, so it needs the network and is not checked in CI. The header of the script says what is cut and what colour is added.

## Dependencies

There is one runtime dependency, `cross-spawn`, for starting commands correctly on Windows. The official SDK is a dev dependency used only as a test client. A pull request that adds a runtime dependency needs a reason the standard library cannot meet.

## Not wanted

Rules that need a model to judge. Inspecting descriptions or results for prompt injection: the threat model says the proxy does not do this, and a version that half does it is worse. HTTP transport, for now: 0.1.0 is stdio only, and that is a design discussion before it is a pull request.
