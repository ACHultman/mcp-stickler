# Security

This is a security tool, so a bug here is more likely than most to be a vulnerability.

## Reporting

Use GitHub's private reporting: the **Report a vulnerability** button under the repository's Security tab ([direct link](https://github.com/ACHultman/mcp-stickler/security/advisories/new)). Please do not open a public issue for something exploitable.

Include the version (`mcp-stickler --version`), the policy, and the smallest sequence of JSON-RPC lines that shows the problem. The fixture server in `test/fixtures/server.mjs` is usually enough to reproduce against.

I am one person. I will acknowledge a report when I read it and say what I intend to do. There is no bounty.

## What counts

Anything that makes a line in [docs/threat-model.md](docs/threat-model.md) under "What the proxy does about each" untrue. For example:

- a refused call, read, prompt or method reaching the server
- a hidden tool, resource or prompt reaching the client
- a response delivered to a request that was refused, cancelled or never made
- a way to make the proxy forward traffic after its policy failed to load or its log failed to write
- a secret in one of the [listed formats](docs/policy.md#secret-formats) passing unredacted with redaction on, when the server is not trying to hide it
- an argument that passes a path or URL guard and that Node's own `fs` or `URL` resolves outside the root or to another host
- a server process that outlives the proxy

## What does not

The same document has a section called "What it does not do". Those are limits, not bugs. In particular: the server process is not sandboxed, `readOnlyHint` is the server's own claim, descriptions and results are not inspected for prompt injection, and redaction does not stop a server that encodes what it sends. Reports that sharpen the wording of that section are still welcome as ordinary issues.

## Supported versions

The latest tagged release.
