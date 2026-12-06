# Launch materials

Drafts for the AgentID v0.1 alpha announcement. **Nothing here has been posted.**
Review, edit, and fact-check before publishing.

## Ground rules

- AgentID is a **draft** protocol. Say so.
- AgentID does **not** prevent prompt injection. It limits what a compromised or
  confused agent can do by enforcing capability limits on tool requests.
- Do not claim production readiness, an independent audit, or benchmarked
  latency. None of those exist yet.
- Link to [THREAT_MODEL.md](../../THREAT_MODEL.md) whenever security is discussed.

## Terminal recording

Record the quickstart for the README and launch posts. The script is short and
deterministic, so the recording stays honest.

```sh
# Requires: asciinema (or vhs) and a clean checkout.
cd /path/to/AgentID
asciinema rec agentid-quickstart.cast \
  --command "python3 -m venv .venv && . .venv/bin/activate && \
             python -m pip install --upgrade pip && \
             python -m pip install -e ./sdks/python && \
             python examples/quickstart.py"
```

Expected output:

```text
allowed: did:agentid:agent:worker -> tool:sql_read
denied: AGENTID_CAPABILITY_DENIED
```

For a longer recording, run `python examples/multi-agent-a2a/demo.py`, which
shows a three-hop delegation chain and a rejected over-broad call.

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
> What it is not: it does not stop prompt injection, it has no revocation or
> proof-of-possession yet, and it has not been independently audited. The threat
> model documents the gaps.
>
> Repo: https://github.com/Vaibhav161994/AgentID · Spec: https://github.com/Vaibhav161994/AgentID/blob/main/SPEC.md · Quickstart: https://github.com/Vaibhav161994/AgentID/blob/main/examples/quickstart.py
>
> I would especially like feedback from people running MCP servers in
> production: does local capability attenuation solve a real problem for you, or
> is centralized policy the only thing that works in practice?

## X / LinkedIn thread draft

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
   Draft spec, no audit yet. Feedback welcome: https://github.com/Vaibhav161994/AgentID/issues

## Pre-launch checklist

- [x] Confirm package ownership and publish `v0.1.0` to PyPI and npm.
- [x] Replace link placeholders with real URLs.
- [ ] Record and commit the terminal cast.
- [x] Re-read [THREAT_MODEL.md](../../THREAT_MODEL.md) and confirm every claim in
      the drafts is still accurate.
- [ ] Share the spec privately with 10–15 MCP maintainers and AI security
      researchers before posting publicly.
