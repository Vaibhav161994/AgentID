# Launch materials

Drafts for the AgentID v0.2 alpha announcement. **Nothing here has been posted.**
Review, edit, and fact-check before publishing.

## Ground rules

- AgentID is a **draft** protocol. Say so.
- AgentID does **not** prevent prompt injection. It limits what a compromised or
  confused agent can do by enforcing capability limits on tool requests.
- Do not claim production readiness, an independent audit, or benchmarked
  latency. None of those exist yet.
- Link to [THREAT_MODEL.md](../../THREAT_MODEL.md) whenever security is discussed.

## Terminal recording

Record the end-to-end MCP example for the README and launch posts. The script is
short and deterministic, so the recording stays honest.

```sh
# Requires: asciinema (or vhs) and a clean checkout.
cd /path/to/AgentID
asciinema rec agentid-mcp-demo.cast \
  --command "python3.12 -m venv examples/mcp-secured-server/.venv && \
             examples/mcp-secured-server/.venv/bin/python -m pip install \
               -e ./sdks/python -e ./middleware/mcp-python \
               -e './examples/mcp-secured-server[test]' && \
             examples/mcp-secured-server/.venv/bin/python \
               examples/mcp-secured-server/client.py"
```

Expected output:

```text
ALLOWED sql_read: rows for 'select 1'
DENIED sql_write: AGENTID_CAPABILITY_DENIED
DENIED sql_read: AGENTID_MALFORMED
ALLOWED delegated sql_read: rows for 'select 2'
DENIED sql_write: AGENTID_CAVEAT_UNSATISFIED
```

## Show HN draft

> **Show HN: AgentID – local cryptographic identity and delegation for MCP agents**
>
> AgentID is a draft protocol and reference SDK for giving AI agents a verifiable
> identity and a way to delegate authority that narrows at every hop.
>
> The problem: MCP servers and A2A agents usually authenticate with static API
> keys. Those keys are ambient authority — any agent that holds one can use all
> of its scope, and a multi-hop workflow has no cryptographic boundary between
> the orchestrator and the sub-agent it spawns.
>
> AgentID adds two headers:
>
> - `X-Agent-Passport` — an Ed25519-signed JWT issued locally at agent startup.
> - `X-Delegation-Chain` — signed hops that can only narrow capabilities, never
>   widen them.
>
> A verifier checks both locally, before the tool handler runs, and fails closed
> with a stable error code such as `AGENTID_CAPABILITY_DENIED`.
>
> What it is not: it does not stop prompt injection, and it has not been
> independently audited. Revocation is local-first (short TTLs plus cached
> signed revocation lists), replay protection and proof-of-possession are
> opt-in per capability, and there is no control plane or key discovery. The
> threat model documents the gaps.
>
> Repo: https://github.com/Vaibhav161994/AgentID · Docs: https://vaibhav161994.github.io/AgentID/ · Spec: https://github.com/Vaibhav161994/AgentID/blob/main/SPEC.md · Example: https://github.com/Vaibhav161994/AgentID/tree/main/examples/mcp-secured-server
>
> I would especially like feedback from people running MCP servers in
> production: does local capability attenuation solve a real problem for you, or
> is centralized policy the only thing that works in practice?

## Social thread draft

1. Multi-agent systems inherit a bad habit from microservices: static API keys.
   A key is ambient authority. Any agent holding it can use its full scope.
2. When an orchestrator spawns a sub-agent, there is no cryptographic boundary
   between them. The sub-agent usually gets the same key, or a broader one.
3. AgentID is a draft protocol for local agent identity and delegation.
   Passports are Ed25519-signed JWTs. Delegation chains can only narrow
   authority, never widen it.
4. Verification happens locally, before the tool runs. No cloud IAM round-trip.
   Failures are fail-closed with stable error codes.
5. It does not prevent prompt injection. It limits the blast radius: a
   compromised agent still cannot call a tool its chain never granted.
6. Reference SDKs in Python and TypeScript, plus drop-in MCP middleware.
   Draft spec, no audit yet. Docs: https://vaibhav161994.github.io/AgentID/ ·
   Feedback welcome: https://github.com/Vaibhav161994/AgentID/issues

## Pre-launch checklist

- [x] Confirm package ownership and publish `v0.2.0-alpha.1` to PyPI and npm.
- [x] Replace link placeholders with real URLs.
- [ ] Record and commit the terminal cast.
- [x] Re-read [THREAT_MODEL.md](../../THREAT_MODEL.md) and confirm every claim in
      the drafts is still accurate.
- [ ] Share the spec privately with 10–15 MCP maintainers and AI security
      researchers before posting publicly.
