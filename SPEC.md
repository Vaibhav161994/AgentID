# AgentID v0.2 Specification

Status: **Draft** · Version: **0.2.0-alpha.1** · License: MIT

This document is the normative wire protocol and cryptographic specification for
AgentID. It defines how agents prove identity (Passports) and how authority is
narrowed across hops (Delegation Chains), so that any verifier can enforce
authorization **locally**, with no cloud control plane.

The key words MUST, MUST NOT, SHOULD, SHOULD NOT, and MAY are to be interpreted
as described in RFC 2119.

---

## 1. Scope

AgentID v0.2 defines:

- the **Agent Passport**: a signed, self-contained identity document;
- the **Delegation Chain**: an ordered, attenuated sequence of authority grants;
- **local verification** rules a verifier applies before executing a tool call;
- the **transport headers** used to carry these artifacts over MCP and A2A;
- **revocation** without a per-request cloud round-trip (§9);
- **replay protection** and **proof-of-possession** (§10);
- **argument-level** and **egress/data-class** caveats (§5.3).

Out of scope for v0.2: key distribution/rotation infrastructure and
cross-enterprise federation. These require separate designs beyond this draft
specification.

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
7. **Caveat subset**: for every hop `h > 0`, `cav(h)` MUST contain every caveat
   present in `cav(h-1)`, compared by canonical (JCS) form. A hop MAY add
   caveats but MUST NOT drop or weaken an inherited one. When the root Passport
   carries caveats, `cav(0)` MUST contain them as well.

Any violation MUST cause a deterministic denial (see §7).

### 5.3 Caveats

A caveat is a predicate evaluated by the verifier at request time:

```json
{ "type": "tool_allowlist", "value": ["sql_read"] }
{ "type": "max_calls", "value": 5 }
{ "type": "time_window", "value": { "start": 1765000000, "end": 1765003600 } }
{ "type": "region", "value": "us-east-1" }
```

v0.2 adds **argument-level** caveats, which bind the call rather than only the
tool name, and **egress/data-class** caveats, which constrain where results may
flow:

```json
{ "type": "allowed_tables", "value": ["invoices"] }
{ "type": "max_rows", "value": 100 }
{ "type": "record_scope", "value": { "customer": "c-1" } }
{ "type": "data_class", "value": ["public"] }
{ "type": "egress_allow", "value": ["mcp://tools.acme.internal"] }
{ "type": "nonce", "value": "b7f1c2..." }
```

| Type | Value | Satisfied when |
| --- | --- | --- |
| `allowed_tables` | non-empty string[] | Every table the request declares is in the list. |
| `max_rows` | positive integer | The request's declared row count is `<=` the limit. |
| `record_scope` | object of string \| string[] | Each declared scope key matches an allowed value. |
| `data_class` | non-empty string[] | Every data class the request emits is permitted. |
| `egress_allow` | non-empty string[] | The declared egress destination is in the list. |
| `nonce` | non-empty string | The request's nonce equals the caveat value. |

Argument-level caveats MUST fail closed when the request does not declare the
relevant context (tables, row count, scope, data classes, destination, nonce).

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
4. Check the Passport `jti` against the local revocation cache (§9).
5. If the capability is high-risk, require proof-of-possession (§10.2).
6. Validate the Delegation Chain per §5.2, including the caveat subset rule.
7. Check every hop `jti` against the local revocation cache (§9).
8. Evaluate all caveats across all hops.
9. If a nonce store is configured, record the request nonce and reject replays (§10.1).
10. Check the requested capability against the effective `cap` set.
11. Only then execute the tool call.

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
| `AGENTID_ATTENUATION_VIOLATION` | Capability, expiry, or caveat expansion. |
| `AGENTID_CAVEAT_UNSATISFIED` | A caveat predicate failed. |
| `AGENTID_CAPABILITY_DENIED` | Requested capability not granted. |
| `AGENTID_REVOKED` | Passport, hop, or revocation list is revoked or stale. |
| `AGENTID_REPLAY_DETECTED` | A request nonce was already used. |
| `AGENTID_PROOF_OF_POSSESSION_REQUIRED` | The capability requires proof-of-possession. |
| `AGENTID_PROOF_OF_POSSESSION_INVALID` | Proof-of-possession was missing or invalid. |

Errors MUST NOT leak key material or full token contents.

---

## 8. Security considerations

- **Clock skew**: verifiers SHOULD allow ≤ 60s skew and MUST NOT allow more than 300s.
- **Replay**: `jti` values SHOULD be tracked within the `exp` window where feasible;
  per-request nonces (§10.1) provide stronger, request-level replay protection.
- **Key binding**: `cnf.jkt` binds the token to a holder key; verifiers SHOULD
  require proof-of-possession for high-risk capabilities (§10.2).
- **Canonicalization**: signing MUST use JCS to avoid signature malleability.
- **Fail closed**: any ambiguity in parsing or policy MUST result in denial.
- **Confused deputy**: a verifier MUST NOT trust caller-supplied context as
  evidence of approval, region, or identity. Server-owned policy and callbacks
  are the only trusted inputs (§11).
- **Verifier bypass**: a verifier MUST NOT execute a tool when credential
  extraction or verification fails, and MUST NOT fall back to an unauthenticated
  path. Every tool MUST have an explicit policy; unknown tools MUST be denied.

---

## 9. Revocation

v0.1 had no revocation: a stolen or misbehaving credential stayed valid until it
expired. v0.2 defines a **local-first** revocation model that avoids a
per-request cloud round-trip.

### 9.1 Short TTLs

Credentials SHOULD use short lifetimes (minutes, not hours). Implementations
SHOULD default to a recommended TTL of **300 seconds** and MUST NOT treat a long
TTL as a substitute for revocation.

### 9.2 Signed revocation lists

An issuer MAY publish a **revocation list**: a JWS whose payload is

```json
{ "iss": "did:agentid:org:acme", "iat": 1765000000, "revoked": ["jti-1", "jti-2"] }
```

A verifier pulls revocation lists **out of band** (not per request), verifies the
signature against the issuer key, and caches the result locally. A verifier MUST
reject a list whose `iat` is older than its configured `maxAge`. A verifier MUST
reject a request whose Passport `jti` or any hop `jti` appears in the cache.

### 9.3 Per-chain nonce kill switch

A verifier MAY revoke a single compromised hop by recording its nonce, causing
any future presentation to be rejected without waiting for a new list.

---

## 10. Replay protection and proof-of-possession

### 10.1 Request nonces

When a verifier is configured with a nonce store, every request MUST carry a
fresh, unique nonce in its context. The verifier records the nonce and MUST
reject any repeat within the credential's validity window. A request that omits
the nonce MUST be denied.

### 10.2 Proof-of-possession

A signed Passport is a **bearer** credential: anyone who observes it can present
it. For high-risk capabilities, a verifier SHOULD require the caller to prove
possession of the holder key bound by `cnf.jkt`. If proof-of-possession is
required and not provided or invalid, the verifier MUST deny the request.

---

## 11. Confused deputy and verifier bypass (normative)

1. A verifier MUST derive the tool name, region, and approval state from
   server-owned configuration, never from caller-supplied context.
2. A verifier MUST NOT treat a caller-supplied field (e.g. `human_approved`) as
   evidence of approval; approval MUST come from a server-owned callback.
3. A verifier MUST deny any tool that has no explicit policy.
4. A verifier MUST NOT execute a tool when credential extraction or verification
   fails, and MUST NOT provide an unauthenticated fallback path.
5. A verifier SHOULD record one audit record per authorization decision,
   including denials, for the delegation audit trail.

---

## 12. Compatibility

This is a draft. Future minor versions MAY add claims and caveat types. Verifiers
MUST ignore unknown **optional** claims but MUST fail closed on unknown caveat
types. Breaking changes require a major version bump.

---

## Appendix A. Shared-memory provenance (non-normative, proposed)

This appendix records a design direction for a future version; it is **not** part
of the v0.2 wire protocol and MUST NOT be relied on for enforcement yet.

**Problem.** A low-privilege chain can write content into shared memory (a
scratchpad, vector store, or message bus) that a higher-privilege chain later
reads and acts on. The passport proves *who is calling*, not *who wrote a given
memory entry*, so the reader cannot distinguish trusted content from planted
content.

**Proposed envelope.** A memory write MAY carry a signed **provenance envelope**
alongside the value:

```json
{
  "value_digest": "sha256:...",
  "writer": "did:agentid:agent:worker-01",
  "chain_root": "jti-of-root-passport",
  "capabilities": ["tool:memory_write"],
  "written_at": 1765000000,
  "signature": "compact-jws"
}
```

A reader that requires provenance MUST verify the envelope signature, confirm the
`value_digest` matches the stored value, and apply a trust policy over `writer`,
`chain_root`, and `capabilities` before acting on the content. Content without a
valid envelope MUST be treated as untrusted.

**Open questions.** Envelope binding to the storage layer, digest canonicalization
for structured values, and how trust policies compose across chains are unresolved
and require a dedicated design before this becomes normative.
