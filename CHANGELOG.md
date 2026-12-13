# Changelog

All notable changes to AgentID are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and
this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

While the protocol is pre-1.0, the wire format may change between minor versions.
Breaking changes are called out explicitly.

## Compatibility between drafts

This table summarizes what changed between published drafts and whether an
existing v0.1 integration keeps working. "Additive" means v0.1 credentials and
calls still verify; "Breaking" means a v0.1 integration must change.

| Change | v0.1 → v0.2 | Impact |
| --- | --- | --- |
| Revocation (`RevocationList`, `RevocationStore`, SPEC §9) | Additive | Opt-in. Without a store configured, behavior is unchanged. |
| Replay protection (`NonceStore`, SPEC §10) | Additive | Opt-in. Only enforced when a nonce store is configured. |
| Proof-of-possession (SPEC §10) | Additive | Opt-in per capability. |
| Argument caveats (`allowed_tables`, `max_rows`, `record_scope`, SPEC §5.3) | Additive | New caveat types; unknown caveats still fail closed by default. |
| Egress / data-class caveats (`egress_allow`, `data_class`, SPEC §5.3) | Additive | New caveat types. |
| Strict-subset caveat rule (SPEC §5.2) | **Breaking** | A hop that previously dropped or weakened an inherited caveat now raises `ATTENUATION_VIOLATION`. |
| New error codes (`REVOKED`, `REPLAY_DETECTED`, `PROOF_OF_POSSESSION_*`) | Additive | New codes only; existing codes unchanged. |
| Verification order (revocation → nonce → PoP → caveats) | Additive | New steps run only when the corresponding feature is enabled. |

**Summary:** v0.2 is additive over v0.1 except for the strict-subset caveat rule
(SPEC §5.2), which is now enforced. A v0.1 integration that never weakened an
inherited caveat continues to work unchanged.

## [Unreleased]

### Added

- Conceptual ecosystem diagram (`docs/diagrams/agentid-ecosystem.svg`).
- End-to-end MCP secured-server example (`examples/mcp-secured-server/`) showing
  allowed reads, denied writes, and caveat enforcement over real MCP stdio.
- AgentID enforcement point example in front of the unmodified official `mcp-server-git`
  reference server (`examples/mcp-git-agentid/`), with a side-by-side TUI that runs
  the same client with and without AgentID in the path, plus a linear walkthrough
  showing a real delegated `git_diff`, a blocked out-of-allowlist tool, a blocked
  nonce replay, and a blocked revoked hop.
- Tag-triggered release workflow for PyPI and npm (`.github/workflows/release.yml`).
- `CHANGELOG.md`, `RELEASING.md`, launch drafts, and an external validation kit.
- Measured clean-environment time-to-first-verification (~5s on macOS with a
  warm package cache).

## [0.2.0-alpha.1] - 2026-12-13

Second alpha, driven by the first round of external feedback on the v0.1 draft.
Focus: revocation, replay protection, argument-level attenuation, and closing the
confused-deputy and verifier-bypass gaps.

### Added

- **Revocation (SPEC §9).** `RevocationList` (signed, verifiable, staleness-checked),
  `RevocationStore` (local cache), and `recommended_ttl` / `DEFAULT_TTL_SECONDS`
  in both SDKs. `verify_request` now rejects a revoked passport or hop.
- **Replay protection and proof-of-possession (SPEC §10).** `NonceStore` records
  per-request nonces and rejects repeats; `verify_request` accepts
  `require_proof_of_possession` and a `proof_of_possession` callback.
- **Argument-level caveats (SPEC §5.3).** `allowed_tables`, `max_rows`, and
  `record_scope` bind a call to its arguments, not just the tool name.
- **Egress and data-class caveats (SPEC §5.3).** `data_class` and `egress_allow`
  constrain where a capability's results may flow.
- **Strict-subset caveat check (SPEC §5.2).** A hop may add caveats but may not
  drop or weaken an inherited one; violations raise `ATTENUATION_VIOLATION`.
- **Delegation audit trail.** The MCP middleware accepts an `audit_sink` and
  emits one `AuditRecord` per authorization decision, including denials.
- New error codes: `REVOKED`, `REPLAY_DETECTED`, `PROOF_OF_POSSESSION_REQUIRED`,
  `PROOF_OF_POSSESSION_INVALID`.
- `SPEC.md` v0.2 draft: revocation, replay/PoP, argument caveats, and normative
  confused-deputy / verifier-bypass rules (§11).

### Changed

- `SPEC.md` bumped to v0.2 draft; verification order now includes revocation,
  proof-of-possession, and nonce checks.
- `THREAT_MODEL.md`: revocation, replay, and argument-scope threats moved from
  residual to addressed.
- SDK and middleware versions bumped to `0.2.0-alpha.1`.

### Tests

- Python SDK: 21 new v2 tests (revocation, replay, PoP, argument caveats,
  egress/data-class, subset check).
- TypeScript SDK: 21 new v2 tests mirroring the Python suite.
- MCP middleware (Python and TypeScript): 7 new v2 tests each (revocation,
  replay, PoP, argument caveats, audit trail).

## [0.1.0-alpha.1] - 2026-12-06

First public alpha of the v0.1 draft protocol.

### Added

- `agentid-core` Python and TypeScript reference libraries: Agent Passport
  issuance and verification, delegation chains with capability attenuation, and
  caveat evaluation.
- `agentid-mcp` Python and TypeScript middleware: local passport verification and
  tool-level authorization before a handler runs.
- `SPEC.md` v0.1 wire protocol and cryptographic specification.
- `ARCHITECTURE.md`, `RUNTIME_CONSTRUCTS.md`, and `THREAT_MODEL.md`.
- A2A delegation attenuation demo and a real MCP stdio secured-server demo.
- CI covering Python 3.9/3.12, Node.js 18/22, and the MCP integration demo.

[Unreleased]: https://github.com/Vaibhav161994/AgentID/compare/v0.1.0-alpha.1...HEAD
[0.1.0-alpha.1]: https://github.com/Vaibhav161994/AgentID/releases/tag/v0.1.0-alpha.1
