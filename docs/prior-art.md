# Prior art

I looked before building. This is a crowded area, and neither of the two headline features here is new. What follows is what I found in December 2026, from READMEs and documentation. I did not audit anyone's source, so read "does" as "says it does".

## Tools in the same position (a wrapper around one stdio server)

| Project | What it has | What I did not find in it |
|---|---|---|
| [acus9345/mcp-readonly](https://github.com/acus9345/mcp-readonly) | Read-only mode from annotations, allow and deny lists, an audit subcommand | Resources and prompts, argument guards, redaction, a JSONL log |
| [oguzhanozfe/mcp-firewall](https://github.com/oguzhanozfe/mcp-firewall) (Python) | Globs, argument rules, redaction in both directions, JSONL, says it supports 2026-07-28 | Annotation-driven read-only, an `npx` install |
| [princejain756/mcp-bouncer](https://github.com/princejain756/mcp-bouncer) | Allow list, path and URL rules, a size cap, JSONL with hashes | Redaction, `readOnlyHint` |
| [behrensd/mcpwall](https://github.com/behrensd/mcpwall) | YAML rules on `tools/call`, redaction, JSONL | List filtering, read-only mode |
| [ilia-ershov/mcp-firewall](https://github.com/ilia-ershov/mcp-firewall) (Rust), mcp-watchdog, [baranovxyz/mcp-filter](https://github.com/baranovxyz/mcp-filter), [@respawn-app/tool-filter-mcp](https://www.npmjs.com/package/@respawn-app/tool-filter-mcp), mcp-airlock, januscope | Tool filtering by name, in various forms | The combination below |
| [trailofbits/mcp-context-protector](https://github.com/trailofbits/mcp-context-protector) (archived) | Trust-on-first-use pinning of tool definitions, guardrail scanning of results | Policy lists; it is no longer maintained |

## Tools in a different position

- **Gateways and daemons**: agentgateway, MCPProxy, ToolHive, IBM ContextForge, Microsoft's mcp-gateway, Lasso's gateway, Invariant Gateway, Docker MCP Gateway (archived), joshrotenberg/mcp-proxy. These run as a service, front many servers, and bring identity, OAuth and often containers. If you are an organisation, you probably want one of these and not this.
- **Scanners**: snyk/agent-scan, Cisco's mcp-scanner, mcp-shield, ramparts. They read tool definitions and look for poisoning. They run before a session, not in it. They do what I declined to do (classify text), and they complement this.
- **Sandboxes**: Anthropic's [sandbox-runtime](https://github.com/anthropics/sandbox-runtime), containers, VMs. They restrict what the server process can do. This restricts what it is asked. Use both.
- **Your client's own permissions.** Claude Code can allow, deny or ask per `mcp__server__tool`, and a deny removes the tool from the model's context. If you use one client and want to block tools by name, that is already there and you do not need this. It does not key on `readOnlyHint`, check arguments beyond a simple match, redact, log, or apply to any other client.

Not checked: commercial products from Pomerium, Cloudflare, Kong and others.

## So why this

No single tool I found had all of: read-only from annotations, lists over tools *and* resources *and* prompts, path and URL guards, redaction, a hashed JSONL log, environment scrubbing, and both protocol eras, in one `npx` command with one dependency. That union, tested, is the scope.

The parts I think are less common, and which I would look for in any tool of this kind:

- **The callable set is the shown set.** A call is checked against what the server listed, not against the name the client sent.
- **Nothing is forwarded as the bytes that arrived.** Both directions are re-serialised from the value that was judged, so duplicate-key and escape tricks cannot split the proxy from the next reader.
- **Unknown methods are refused**, so an extension cannot become a way around the tool rules.
- **Responses are correlated.** A server cannot answer a request that was refused, cancelled or never made.
- **It fails closed**, and the tests say so for each way it can fail.
- **The limits are written down** at the same length as the claims: [threat-model.md](threat-model.md).

If one of the projects above already does what you need, use it. I would rather you had a working control than this particular one.
