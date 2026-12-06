# AgentID v0.1 Specification

Status: **Draft** · Version: **0.1.0** · License: MIT

This document is the normative wire protocol and cryptographic specification for
AgentID. It defines how agents prove identity (Passports) and how authority is
narrowed across hops (Delegation Chains), so that any verifier can enforce
authorization **locally**, with no cloud control plane.

The key words MUST, MUST NOT, SHOULD, SHOULD NOT, and MAY are to be interpreted
as described in RFC 2119.

---

## 1. Scope

AgentID v0.1 defines:

- the **Agent Passport**: a signed, self-contained identity document;
- the **Delegation Chain**: an ordered, attenuated sequence of authority grants;
- **local verification** rules a verifier applies before executing a tool call;
- the **transport headers** used to carry these artifacts over MCP and A2A.

Out of scope for v0.1: key distribution/rotation infrastructure, revocation
propagation, and cross-enterprise federation. These require separate designs
beyond this draft specification.

---

## 2. Terminology

| Term | Meaning |
| --- | --- |
| **Agent** | A workload (LLM agent, MCP server, tool runner) acting on behalf of a principal. |
| **Principal** | The human or system ultimately responsible for a request. |
| **Passport** | A signed identity document for an agent. |
| **Caveat** | A predicate that restricts a capability (Macaroon-style). |
| **Capability** | A named permission, e.g. `tool:sql_read`. |
| **Delegation Chain** | An ordered list of hops, each narrowing authority. |
| **Verifier** | A server or middleware component that validates a Passport + Chain. |
| **Attenuation** | The property that a child grant MUST NOT exceed its parent. |

---

## 3. Cryptographic primitives

| Purpose | Algorithm | Notes |
| --- | --- | --- |
| Signatures | **Ed25519** (RFC 8032) | Deterministic, 64-byte signatures, 32-byte public keys. |
| Digest | **SHA-256** | Used for chain linking and caveat hashing. |
| Encoding | **base64url** (RFC 4648 §5, no padding) | For all binary fields on the wire. |
| Serialization | **JCS** (RFC 8785) canonical JSON | Signing input MUST be canonicalized. |

Implementations MUST reject any token whose `alg` is not `EdDSA`.

---

## 4. Agent Passport

A Passport is a JWS in **compact serialization** (`header.payload.signature`)
using `alg: EdDSA`. The payload is a JSON object with the following claims.

### 4.1 Required claims

| Claim | Type | Description |
| --- | --- | --- |
| `iss` | string | Issuer identifier (URI or `did:`). |
| `sub` | string | Subject: the agent's stable identifier. |
| `aud` | string \| string[] | Intended audience(s) / verifier class. |
| `iat` | integer | Issued-at, seconds since Unix epoch. |
| `exp` | integer | Expiry, seconds since Unix epoch. MUST be > `iat`. |
| `jti` | string | Unique token id (UUIDv4 recommended). |
| `cap` | string[] | Capabilities granted. Sorted, unique. |
| `cnf` | object | Confirmation: `{ "jkt": "<base64url SHA-256 of public key>" }`. |

### 4.2 Optional claims

| Claim | Type | Description |
| --- | --- | --- |
| `ctx` | object | Execution context binding (e.g. `{"tenant": "acme"}`). |
| `nbf` | integer | Not-before, seconds since Unix epoch. |
| `parent_jti` | string | `jti` of the passport this one was delegated from. |

### 4.3 Example payload

```json
{
  "iss": "did:agentid:org:acme",
  "sub": "did:agentid:agent:orchestrator-01",
  "aud": "mcp://tools.acme.internal",
  "iat": 1765000000,
  "exp": 1765003600,
  "jti": "9f1c2b7e-3a4d-4f6b-8c1e-2d5a7b9c0e11",
  "cap": ["tool:sql_read", "tool:http_get"],
  "cnf": { "jkt": "3q2-7wB1sT9kQ0mZ8xY6vU4rN2pL0jH5gF3dS1aQ9wE" }
}
```

---

## 5. Delegation Chain

A Delegation Chain is a JSON array of **hops**, ordered from the root grant to
the most recent delegation. Each hop is itself a JWS signed by the delegating
agent's key.

### 5.1 Hop claims

| Claim | Type | Description |
| --- | --- | --- |
| `iss` | string | Delegating agent (`sub` of the parent passport). |
| `sub` | string | Delegatee agent identifier. |
| `aud` | string \| string[] | Audience for this hop. |
| `iat` | integer | Issued-at. |
| `exp` | integer | Expiry. MUST be <= parent `exp`. |
| `jti` | string | Unique hop id. |
| `parent_jti` | string | `jti` of the parent passport or hop. |
| `cap` | string[] | Capabilities for this hop. MUST be a subset of parent `cap`. |
| `cav` | object[] | Caveats (see §5.3). MAY be empty. |
| `hop` | integer | Zero-based index. Root hop is `0`. |

### 5.2 Attenuation rules (normative)

A verifier MUST reject a chain unless **all** hold:

1. **Subset**: for every hop `h > 0`, `cap(h) ⊆ cap(h-1)`.
2. **Monotonic expiry**: `exp(h) <= exp(h-1)`.
3. **Continuity**: `parent_jti(h) == jti(h-1)`.
4. **Index**: `hop(h) == h`.
5. **Signature**: each hop verifies against the public key of `iss(h)`.
6. **Root binding**: `parent_jti(0)` equals the presented Passport's `jti`.

Any violation MUST cause a deterministic denial (see §7).

### 5.3 Caveats

A caveat is a predicate evaluated by the verifier at request time:

```json
{ "type": "tool_allowlist", "value": ["sql_read"] }
{ "type": "max_calls", "value": 5 }
{ "type": "time_window", "value": { "start": 1765000000, "end": 1765003600 } }
{ "type": "region", "value": "us-east-1" }
```

Caveats are **additive**: a hop MAY add caveats but MUST NOT remove or weaken
those inherited from its parent. Unknown caveat `type` values MUST be treated as
unsatisfiable (fail closed) unless the verifier is explicitly configured to
ignore them.

---

## 6. Transport

### 6.1 Headers

| Header | Value |
| --- | --- |
| `X-Agent-Passport` | Compact JWS of the Passport. |
| `X-Delegation-Chain` | JSON array of compact JWS hops, base64url-encoded. |

For MCP, these are carried in the request `_meta` object under the keys
`agentid.passport` and `agentid.chain` when headers are unavailable.

### 6.2 Verification order

A verifier MUST, in order:

1. Parse and validate the Passport signature and claims.
2. Validate `aud` against its own identity.
3. Validate `exp`/`nbf` against current time (with a small clock skew allowance).
4. Validate the Delegation Chain per §5.2.
5. Evaluate all caveats across all hops.
6. Check the requested capability against the effective `cap` set.
7. Only then execute the tool call.

---

## 7. Failure behavior

Verification failures MUST be **fail-closed** and return a deterministic error
code. Recommended codes:

| Code | Meaning |
| --- | --- |
| `AGENTID_MALFORMED` | Token could not be parsed. |
| `AGENTID_BAD_SIGNATURE` | Signature verification failed. |
| `AGENTID_EXPIRED` | Token or hop expired. |
| `AGENTID_NOT_YET_VALID` | `nbf` in the future. |
| `AGENTID_AUDIENCE_MISMATCH` | `aud` does not include the verifier. |
| `AGENTID_CHAIN_BROKEN` | Continuity or index violation. |
| `AGENTID_ATTENUATION_VIOLATION` | Capability or expiry expansion. |
| `AGENTID_CAVEAT_UNSATISFIED` | A caveat predicate failed. |
| `AGENTID_CAPABILITY_DENIED` | Requested capability not granted. |

Errors MUST NOT leak key material or full token contents.

---

## 8. Security considerations

- **Clock skew**: verifiers SHOULD allow ≤ 60s skew and MUST NOT allow more than 300s.
- **Replay**: `jti` values SHOULD be tracked within the `exp` window where feasible.
- **Key binding**: `cnf.jkt` binds the token to a holder key; verifiers SHOULD
  require proof-of-possession for high-risk capabilities.
- **Canonicalization**: signing MUST use JCS to avoid signature malleability.
- **Fail closed**: any ambiguity in parsing or policy MUST result in denial.

---

## 9. Compatibility

This is a draft. Future minor versions MAY add claims and caveat types. Verifiers
MUST ignore unknown **optional** claims but MUST fail closed on unknown caveat
types. Breaking changes require a major version bump.
