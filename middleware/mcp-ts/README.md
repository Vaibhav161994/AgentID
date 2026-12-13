<div align="center">

<img src="../../docs/assets/logo-mark.png" alt="AgentID" width="96">

# agentid-mcp (TypeScript)

</div>

Drop-in middleware for TypeScript MCP servers that verifies **AgentID** passports
and enforces tool-level authorization **locally**, before a tool handler runs.

📖 Docs: <https://vaibhav161994.github.io/AgentID/>

## Install

Not yet published. From the repository root:

```bash
cd sdks/typescript && npm ci && npm run build && cd ../..
cd middleware/mcp-ts && npm ci && npm run build
```

For local development from this repo, build the core first so the middleware
resolves it from the workspace:

```bash
cd sdks/typescript && npm ci && npm run build && cd ../..
cd middleware/mcp-ts
npm install
npm test
```

## Quickstart

```ts
import { AgentIDMiddleware } from "agentid-mcp";

const middleware = new AgentIDMiddleware({
  resolveKey: (iss) => publicKeys[iss],          // issuer id -> Ed25519 public key
  audience: "mcp://tools.acme.internal",
  policies: { sql_read: { capability: "tool:sql_read" } },
});

const decision = middleware.authorize({
  tool: "sql_read",
  headers: { "X-Agent-Passport": passportToken },
});
console.log(decision.allowed, decision.code);
```

## Usage

```ts
import { AgentIDMiddleware } from "agentid-mcp";

const middleware = new AgentIDMiddleware({
  resolveKey: (iss) => publicKeys[iss],          // issuer id -> Ed25519 public key
  audience: "mcp://tools.acme.internal",
  policies: {
    sql_read: { capability: "tool:sql_read" },
    sql_write: { capability: "tool:sql_write", requireHumanApproval: true },
  },
});

const decision = middleware.authorize({
  tool: "sql_read",
  headers: { "X-Agent-Passport": passportToken },
});
if (!decision.allowed) {
  throw new Error(`${decision.code}: ${decision.error}`);
}
```

Credentials are read from HTTP-style headers (`X-Agent-Passport`,
`X-Delegation-Chain`) or, when headers are unavailable, from the MCP request
`_meta` object under `agentid.passport` and `agentid.chain`.

## Guarding a handler

```ts
const sqlRead = middleware.guard("sql_read", (args) => {
  return runQuery(args.q);
});

sqlRead({ q: "select 1", headers: { "X-Agent-Passport": passportToken } });
```

The wrapper authorizes before the handler runs and throws on denial.

## Behavior

- **Fail-closed**: any verification failure denies the call with a stable
  `ErrorCode` (see [SPEC.md §7](../../SPEC.md)).
- **Unknown tools** are denied unless a `defaultPolicy` is configured.
- **Caveats** from the delegation chain are evaluated against the request
  context (`tool`, `region`, `calls`). The middleware sets the authoritative
  tool name; callers cannot override it through `context`.
- **Human approval** requires a server-owned `approveRequest(subject, tool)`
  callback. An incoming `human_approved` field is not evidence of approval.
- **Region policies** deny calls unless a permitted region is supplied by
  trusted server context; do not derive it from untrusted request fields.

## v0.2 features

`AgentIDMiddleware` accepts optional `revocationStore`, `nonceStore`,
`proofOfPossession`, and `auditSink` options, and `ToolPolicy` gains
`requireProofOfPossession`. When configured, the middleware enforces local-first
revocation (`AGENTID_REVOKED`), nonce replay protection
(`AGENTID_REPLAY_DETECTED`), proof-of-possession
(`AGENTID_PROOF_OF_POSSESSION_REQUIRED` / `_INVALID`), and emits an
`AuditRecord` per decision. See [SPEC.md §9–§11](../../SPEC.md).
