<div align="center">

<img src="../../docs/assets/logo-mark.png" alt="AgentID" width="96">

# agentid-core (TypeScript)

</div>

Reference TypeScript / Node library for issuing and verifying **Agent Passports**
and **Delegation Chains** as defined in [SPEC.md](../../SPEC.md).

📖 Docs: <https://vaibhav161994.github.io/AgentID/>

Requires Node.js 18+ (uses the built-in `node:crypto` Ed25519 support).

## Install

Not yet published. From the repository root:

```bash
cd sdks/typescript && npm ci && npm run build
```

For local development from this repo:

```bash
cd sdks/typescript
npm install
npm test
```

## Quickstart

Issue a passport, delegate a narrower grant, and verify a request — the full
local flow in one script:

```ts
import { DelegationChain, Passport, generateKeyPair, verifyRequest } from "agentid-core";

const issuer = generateKeyPair();
const orchestrator = generateKeyPair();

const passport = Passport.issue({
  issuer: "did:agentid:org:acme",
  subject: "did:agentid:agent:orchestrator-01",
  audience: "mcp://tools.acme.internal",
  capabilities: ["tool:sql_read", "tool:sql_write"],
  privateKey: issuer.privateKey,
});

const chain = DelegationChain.start(passport, {
  delegatee: "did:agentid:agent:subagent-01",
  capabilities: ["tool:sql_read"], // subset of the parent
  privateKey: orchestrator.privateKey,
});

const keyring = {
  "did:agentid:org:acme": issuer.publicKey,
  "did:agentid:agent:orchestrator-01": orchestrator.publicKey,
};

const result = verifyRequest({
  passportToken: passport.token!,
  resolveKey: (iss) => keyring[iss],
  chainHeader: chain.toHeader(),
  audience: "mcp://tools.acme.internal",
  requiredCapability: "tool:sql_read",
  requestContext: { tool: "sql_read" },
});
console.log(result.subject); // did:agentid:agent:subagent-01
```

## Issue a passport

```ts
import { Passport, generateKeyPair } from "agentid-core";

const { privateKey } = generateKeyPair();

const passport = Passport.issue({
  issuer: "did:agentid:org:acme",
  subject: "did:agentid:agent:orchestrator-01",
  audience: "mcp://tools.acme.internal",
  capabilities: ["tool:sql_read", "tool:http_get"],
  privateKey,
  ttlSeconds: 3600,
});

console.log(passport.token); // compact JWS for the X-Agent-Passport header
```

## Delegate with attenuation

```ts
import { DelegationChain } from "agentid-core";

const chain = DelegationChain.start(passport, {
  delegatee: "did:agentid:agent:subagent-01",
  capabilities: ["tool:sql_read"], // subset of the parent
  privateKey,
  caveats: [{ type: "tool_allowlist", value: ["sql_read"] }],
});

console.log(chain.toHeader()); // value for the X-Delegation-Chain header
```

Attempting to grant a capability the parent does not hold throws
`AgentIDError` with `ErrorCode.ATTENUATION_VIOLATION`.

## Verify a request

```ts
import { verifyRequest } from "agentid-core";

const result = verifyRequest({
  passportToken: passport.token!,
  resolveKey: (iss) => publicKeys[iss], // your key resolver
  chainHeader: chain.toHeader(),
  audience: "mcp://tools.acme.internal",
  requiredCapability: "tool:sql_read",
  requestContext: { tool: "sql_read" },
});

console.log(result.subject, result.capabilities);
```

Verification is **fail-closed**: any failure throws `AgentIDError` with a stable
`ErrorCode` (see [SPEC.md §7](../../SPEC.md)).

## API surface

| Symbol | Purpose |
| --- | --- |
| `Passport` | Issue, verify, and inspect agent passports. |
| `DelegationChain` | Build and verify attenuated delegation chains. |
| `Caveat` | Restrict capabilities at request time. |
| `verifyRequest` | One-call verification for middleware. |
| `AgentIDError` / `ErrorCode` | Deterministic failure handling. |
| `generateKeyPair` | Create an Ed25519 key pair. |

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
