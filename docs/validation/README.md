# External validation kit

Use this kit to get AgentID in front of MCP maintainers and AI security
researchers **before** a public launch. The goal is to collect specific,
actionable feedback and to find protocol-level mistakes early.

## Who to approach

- Maintainers of popular open-source MCP servers.
- AI security researchers working on agent authorization and tool abuse.
- Framework maintainers (LangGraph, CrewAI, AutoGen, Vercel AI SDK) who own the
  agent-to-tool boundary.
- Platform engineers running MCP servers in staging or production.

Aim for 10–15 reviewers. Prioritize people who will actually run the code over
people who will only read the spec.

## What to send

Send a short message with:

1. A one-paragraph description of the problem AgentID targets.
2. A direct link to the repository and [SPEC.md](../../SPEC.md).
3. The quickstart commands (below).
4. Three specific questions (below).
5. An explicit statement that this is a draft with no audit and no revocation.

Do not ask for stars. Ask for a verdict on the design.

## Quickstart for reviewers

```sh
git clone https://github.com/Vaibhav161994/AgentID.git
cd AgentID
python3 -m venv .venv && . .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e ./sdks/python
python examples/quickstart.py
```

Expected output:

```text
allowed: did:agentid:agent:worker -> tool:sql_read
denied: AGENTID_CAPABILITY_DENIED
```

For the full picture, also run:

```sh
python examples/multi-agent-a2a/demo.py
```

## Questions to ask

1. **Threat model.** Read [THREAT_MODEL.md](../../THREAT_MODEL.md). Which gap is
   most likely to block adoption in your environment — no revocation, no
   proof-of-possession, or bearer-token replay?
2. **Wire format.** Is the `X-Agent-Passport` / `X-Delegation-Chain` header
   design workable with your transport? What breaks in your MCP or A2A setup?
3. **Attenuation semantics.** Are the caveat types (`tool_allowlist`,
   `max_calls`, `time_window`, `region`) the right primitives, or is something
   missing that you would need on day one?

## Feedback log

Record every response here so the same issue is not re-litigated.

| Reviewer | Role | Date | Verdict | Issues raised | Action |
| --- | --- | --- | --- | --- | --- |
| _pending_ | | | | | |

No external reviewer feedback has been collected yet. Do not mark this gate
complete based on local tests alone; record reviewer identities and technical
verdicts only after they have actually run or inspected the draft.

## Triage rules

- **Protocol-breaking feedback** (wire format, verification order, attenuation
  semantics) goes into `v0.1.1` before launch.
- **Documentation gaps** are fixed immediately; they are cheap and they block
  adoption.
- **Feature requests** (revocation, PoP, conformance vectors) are recorded for
  `v0.2.0` and acknowledged publicly rather than rushed.
- **Disagreement with the premise** is the most valuable signal. Record it
  verbatim and do not argue in the first reply.
