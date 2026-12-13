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
5. An explicit statement that this is a draft with no independent audit.

Do not ask for stars. Ask for a verdict on the design.

## Quickstart for reviewers

```sh
git clone https://github.com/Vaibhav161994/AgentID.git
cd AgentID
python3.12 -m venv examples/mcp-secured-server/.venv
examples/mcp-secured-server/.venv/bin/python -m pip install \
  -e ./sdks/python -e ./middleware/mcp-python \
  -e './examples/mcp-secured-server[test]'
examples/mcp-secured-server/.venv/bin/python examples/mcp-secured-server/client.py
```

Expected output:

```text
ALLOWED sql_read: rows for 'select 1'
DENIED sql_write: AGENTID_CAPABILITY_DENIED
DENIED sql_read: AGENTID_MALFORMED
ALLOWED delegated sql_read: rows for 'select 2'
DENIED sql_write: AGENTID_CAVEAT_UNSATISFIED
```

## Questions to ask

1. **Threat model.** Read [THREAT_MODEL.md](../../THREAT_MODEL.md). Which
   residual gap is most likely to block adoption in your environment —
   revocation propagation delay, shared-memory provenance, or something else?
2. **Wire format.** Is the `X-Agent-Passport` / `X-Delegation-Chain` header
   design workable with your transport? What breaks in your MCP or A2A setup?
3. **Attenuation semantics.** Are the caveat types (`tool_allowlist`,
   `max_calls`, `time_window`, `region`, plus the v0.2 `allowed_tables`,
   `max_rows`, `record_scope`, `data_class`, `egress_allow`, `nonce`) the right
   primitives, or is something missing that you would need on day one?

## Feedback log

Record every response here so the same issue is not re-litigated.

The first round of feedback produced eight substantive points; two were
endorsements and are kept as validation signal only. Each is mapped to a v0.2
action point. Reviewer identities are intentionally not recorded here.

| Date | Verdict | Issues raised | Action |
| --- | --- | --- | --- |
| 2026-12-06 | Constructive | Attenuation must bind arguments, not just tool name; short TTL + per-chain nonce kill switch; confused deputy when a sub-agent re-delegates with the tool server's own credentials; is the child caveat set a strict subset of the parent's? | Accepted. Argument caveats (`allowed_tables`, `max_rows`, `record_scope`), revocation + nonce kill switch, confused-deputy rules (SPEC §11), and the strict-subset caveat check (SPEC §5.2) all shipped in v0.2. |
| 2026-12-06 | Constructive | Abuse inside the granted scope: a `sql_read` agent with an outbound channel can exfiltrate what it may read; can a caveat bind a capability to a destination or data class? Also: shared-memory provenance — does the passport cover who wrote a memory entry? | Partially accepted. Egress and data-class caveats (`egress_allow`, `data_class`) shipped in v0.2. Shared-memory provenance is deferred to v0.3 as a separate design. |
| 2026-12-06 | Endorsement + gap | Endorses identity-first, shrink-only capabilities. Names revocation as the gap that matters most: how fast can a passport be pulled and every verifier honor it? | Accepted as the lead v0.2 priority. Local-first revocation (short TTLs, signed revocation lists, per-chain nonce kill switch) shipped in v0.2 (SPEC §9). |
| 2026-12-06 | Endorsement | Endorses per-hop least privilege; sees the same gap in audits. | Accepted as validation signal. The delegation audit trail shipped in v0.2. |
| 2026-12-06 | Constructive | Can the MCP server verify requested records are still within the original scope after re-delegation? Wants an audit trail: who delegated access and which restriction was enforced at tool-run time. | Accepted. `record_scope` binds a call to the original scope; the middleware audit trail records the enforced decision per call. |
| 2026-12-06 | Constructive | A sub-agent can delegate onward to a tool holding its own broader credential; the chain only helps if every downstream call is forced through the verifier. | Accepted. Normative verifier-bypass rules (SPEC §11): every tool requires an explicit policy and failures deny with no unauthenticated fallback. |
| 2026-12-06 | Constructive | Replay inside the expiry window: a prompt-injected sub-agent can reuse a valid passport elsewhere unless there is audience binding or a nonce in the caveats. | Accepted. Per-request nonces and optional proof-of-possession shipped in v0.2 (SPEC §10). |
| 2026-12-06 | Endorsement | The `sql_read` vs `sql_write` example is what sold it — attenuation makes injection fail at the check, not at the database. | Kept as validation signal; no work item. |

No independent security review has been completed yet. Do not mark this gate
complete based on local tests alone; record technical verdicts only after a
reviewer has actually run or inspected the draft.

## Triage rules

- **Protocol-breaking feedback** (wire format, verification order, attenuation
  semantics) goes into `v0.2.1` before launch.
- **Documentation gaps** are fixed immediately; they are cheap and they block
  adoption.
- **Feature requests** (shared-memory provenance, conformance vectors) are
  recorded for `v0.3.0` and acknowledged publicly rather than rushed.
- **Disagreement with the premise** is the most valuable signal. Record it
  verbatim and do not argue in the first reply.
