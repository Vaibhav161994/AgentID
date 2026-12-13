<div align="center">

<img src="../../docs/assets/logo-mark.png" alt="AgentID" width="96">

# agentid-core (Python)

</div>

Reference Python library for issuing and verifying **Agent Passports** and
**Delegation Chains** as defined in [SPEC.md](../../SPEC.md).

📖 Docs: <https://vaibhav161994.github.io/AgentID/>

## Install

The package is not yet published to PyPI. From the repository root:

```bash
python3 -m venv .venv && source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e ./sdks/python
```

For local development from this repo:

```bash
cd sdks/python
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
pytest
```

## Quickstart

Issue a passport, delegate a narrower grant, and verify a request — the full
local flow in one script:

```python
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from agentid import DelegationChain, Passport, verify_request

key = Ed25519PrivateKey.generate()

passport = Passport.issue(
    issuer="did:agentid:org:acme",
    subject="did:agentid:agent:orchestrator-01",
    audience="mcp://tools.acme.internal",
    capabilities=["tool:sql_read", "tool:sql_write"],
    private_key=key,
)

chain = DelegationChain.start(
    parent=passport,
    delegatee="did:agentid:agent:subagent-01",
    capabilities=["tool:sql_read"],          # subset of the parent
    private_key=key,
)

result = verify_request(
    passport_token=passport.token,
    resolve_key=lambda iss: key.public_key(),
    chain_header=chain.to_header(),
    audience="mcp://tools.acme.internal",
    required_capability="tool:sql_read",
    request_context={"tool": "sql_read"},
)
print(result.subject)  # did:agentid:agent:subagent-01
```

## Issue a passport

```python
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from agentid import Passport

key = Ed25519PrivateKey.generate()

passport = Passport.issue(
    issuer="did:agentid:org:acme",
    subject="did:agentid:agent:orchestrator-01",
    audience="mcp://tools.acme.internal",
    capabilities=["tool:sql_read", "tool:http_get"],
    private_key=key,
    ttl_seconds=3600,
)

print(passport.token)  # compact JWS for the X-Agent-Passport header
```

## Delegate with attenuation

```python
from agentid import Caveat, DelegationChain

chain = DelegationChain.start(
    parent=passport,
    delegatee="did:agentid:agent:subagent-01",
    capabilities=["tool:sql_read"],          # subset of the parent
    private_key=key,
    caveats=[Caveat("tool_allowlist", ["sql_read"])],
)

print(chain.to_header())  # value for the X-Delegation-Chain header
```

Attempting to grant a capability the parent does not hold raises
`AgentIDError(ErrorCode.ATTENUATION_VIOLATION)`.

## Verify a request

```python
from agentid import verify_request

result = verify_request(
    passport_token=passport.token,
    resolve_key=lambda iss: key.public_key(),   # your key resolver
    chain_header=chain.to_header(),
    audience="mcp://tools.acme.internal",
    required_capability="tool:sql_read",
    request_context={"tool": "sql_read"},
)

print(result.subject, result.capabilities)
```

Verification is **fail-closed**: any failure raises `AgentIDError` with a stable
`ErrorCode` (see [SPEC.md §7](../../SPEC.md)).

## API surface

| Symbol | Purpose |
| --- | --- |
| `Passport` | Issue, verify, and inspect agent passports. |
| `DelegationChain` | Build and verify attenuated delegation chains. |
| `Caveat` | Restrict capabilities at request time. |
| `verify_request` | One-call verification for middleware. |
| `AgentIDError` / `ErrorCode` | Deterministic failure handling. |

## v0.2 features

- **Revocation** — `RevocationList` (signed, pulled out of band) and
  `RevocationStore` (cached, local-first). Revoked `jti` or nonce yields
  `ErrorCode.REVOKED`.
- **Replay protection** — a per-request `nonce` caveat plus a `NonceStore`;
  reuse yields `ErrorCode.REPLAY_DETECTED`.
- **Proof-of-possession** — high-risk capabilities can require a signature from
  the key bound in `cnf.jkt`; missing or mismatched proofs yield
  `PROOF_OF_POSSESSION_REQUIRED` / `PROOF_OF_POSSESSION_INVALID`.
- **Argument-scope caveats** — `allowed_tables`, `max_rows`, `record_scope`,
  `data_class`, `egress_allow`, evaluated against request context.

See [SPEC.md §9–§11](../../SPEC.md) for the normative rules.
