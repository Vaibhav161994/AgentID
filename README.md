# AgentID

**Vendor-neutral cryptographic identity, attestation, and delegation for AI agents (MCP & A2A).**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Spec: v0.2](https://img.shields.io/badge/spec-v0.2-informational.svg)](SPEC.md)

**📖 Documentation site: <https://vaibhav161994.github.io/AgentID/>** — start here
for the protocol overview, quickstart, and the interactive Mission Control demo.
The site has a version switcher (v0.2 latest, v0.1 archived). Come back to this
repository when you want to read or run the code.

AgentID gives agents a local, verifiable identity and a way to delegate authority
that **narrows at every hop** — so a verifier can enforce least privilege
locally, with no cloud IAM round-trip. Performance is not yet benchmarked.

![AgentID identity and authorization ecosystem](docs/diagrams/agentid-ecosystem.svg)

The diagram is a conceptual overview of how signed credentials move through MCP
and A2A requests. See [ARCHITECTURE.md](ARCHITECTURE.md) for trust boundaries
and [SPEC.md](SPEC.md) for the normative protocol.

## The problem

As multi-agent systems and MCP tools scale, traditional cloud IAM breaks down:

- Static API keys leak and are over-scoped.
- Multi-hop delegation has no cryptographic boundary.
- A sub-agent may receive more tool authority than its task requires.
- Cross-cloud enforcement is inconsistent at runtime.

## The solution

AgentID provides lightweight, decentralized workload identity inspired by SPIFFE
and Macaroon-style capability attenuation:

- **Agent Passports** (`X-Agent-Passport`): Ed25519-signed JWTs issued locally at
  startup. No cloud dependency.
- **Delegation Chains** (`X-Delegation-Chain`): signed multi-hop grants that
  restrict capabilities as tasks pass from an issuer to an orchestrator and
  sub-agent.
- **Local MCP Middleware**: verify identity and enforce tool-level guardrails
  locally, before the handler runs.

## How AgentID fits

AgentID is a draft application-layer protocol for agent identity and delegated
capabilities; it complements existing authentication and workload identity rather
than replacing them.

| Approach | What it provides | Where AgentID fits |
| --- | --- | --- |
| **OAuth / OIDC (including MCP authorization)** | Authorization-server-issued tokens and established client authorization flows. Resource servers can validate suitable signed tokens locally; not every request requires a network round-trip. | Adds signed, task-scoped delegation hops and tool caveats. It does not replace OAuth for user consent, token issuance, or discovery. |
| **SPIFFE / SPIRE** | Attested workload identities (X.509- or JWT-SVIDs) for services and agents. | Adds task-level capabilities and multi-hop delegation on top of workload identity. SPIFFE can be a source of trusted issuer keys. |
| **Macaroons / Biscuits** | Existing cryptographic capability-token systems with attenuation and caveats. | Draws on these ideas but defines a specific Passport and signed-hop format for agent requests. It is not a replacement for those mature systems. |
| **Cloud IAM (AWS IAM, Microsoft Entra, etc.)** | Centralized identities, policy, and key management; some services support local token validation or offline operation. | Enables local verification of a particular delegated tool request using pre-provisioned trusted keys, without a cloud call during verification. Key distribution and revocation are still needed for production use. |

See [SPEC.md](SPEC.md) for the exact wire format and [THREAT_MODEL.md](THREAT_MODEL.md)
for limitations. MCP and A2A are transports and ecosystems that can carry these
credentials; neither currently requires AgentID as a standard.

## 30-second proof

Install the published SDK, then issue a passport, attenuate it for a sub-agent,
and verify an allowed call locally. The unauthorized `sql_write` call is blocked
without a cloud round-trip:

```bash
pip install agentid-core
# or, for the TypeScript SDK:
npm install agentid-core
```

```python
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from agentid import AgentIDError, DelegationChain, Passport, verify_request

key = Ed25519PrivateKey.generate()
passport = Passport.issue(
    issuer="did:agentid:org:acme",
    subject="did:agentid:agent:orchestrator",
    audience="mcp://tools.acme",
    capabilities=["tool:sql_read", "tool:sql_write"],
    private_key=key,
)
chain = DelegationChain.start(
    parent=passport,
    delegatee="did:agentid:agent:worker",
    capabilities=["tool:sql_read"],
    private_key=key,
)
resolve_key = lambda issuer: key.public_key()

verify_request(
    passport_token=passport.token,
    resolve_key=resolve_key,
    chain_header=chain.to_header(),
    audience="mcp://tools.acme",
    required_capability="tool:sql_read",
    request_context={"tool": "sql_read"},
)
try:
    verify_request(
        passport_token=passport.token,
        resolve_key=resolve_key,
        chain_header=chain.to_header(),
        audience="mcp://tools.acme",
        required_capability="tool:sql_write",
        request_context={"tool": "sql_write"},
    )
except AgentIDError as error:
    print(error.code.value)  # AGENTID_CAPABILITY_DENIED
```

For the complete runnable demonstration, use the [MCP secured server example](examples/mcp-secured-server/README.md).

## Quickstart (Python)

The published package can be installed in a clean environment with:

```bash
python -m pip install agentid-core
```

The [MCP secured server example](examples/mcp-secured-server/README.md) is the
end-to-end walkthrough: it issues a Passport, delegates a narrower grant, and
runs a real MCP stdio server and client that allow an in-scope call and deny an
out-of-scope one.

A cold cache or slower network will take longer. This is a usability observation,
not a benchmark of verification latency.

The MCP middleware is installed separately when securing an MCP server:

```bash
python -m pip install -e ./middleware/mcp-python
```

```python
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from agentid import Passport, DelegationChain, Caveat, verify_request

key = Ed25519PrivateKey.generate()

# 1. Issue a passport.
passport = Passport.issue(
    issuer="did:agentid:org:acme",
    subject="did:agentid:agent:orchestrator-01",
    audience="mcp://tools.acme.internal",
    capabilities=["tool:sql_read", "tool:sql_write"],
    private_key=key,
)

# 2. Delegate a narrower grant.
chain = DelegationChain.start(
    parent=passport,
    delegatee="did:agentid:agent:subagent-01",
    capabilities=["tool:sql_read"],          # subset of the parent
    private_key=key,  # demo only; use a distinct key per agent in real deployments
    caveats=[Caveat("tool_allowlist", ["sql_read"])],
)

# 3. Verify locally.
result = verify_request(
    passport_token=passport.token,
    resolve_key=lambda iss: key.public_key() if iss in {
        "did:agentid:org:acme", "did:agentid:agent:orchestrator-01"
    } else None,  # demo only; use a trusted issuer-to-key registry
    chain_header=chain.to_header(),
    audience="mcp://tools.acme.internal",
    required_capability="tool:sql_read",
    request_context={"tool": "sql_read"},
)
print(result.subject, result.capabilities)
```

## Quickstart (TypeScript)

Build the local packages before installing the middleware:

```bash
cd sdks/typescript && npm ci && npm run build && cd ../..
cd middleware/mcp-ts && npm ci && npm run build && cd ../..
```

```ts
import { Passport, DelegationChain, verifyRequest, generateKeyPair } from "agentid-core";

const { privateKey } = generateKeyPair();

const passport = Passport.issue({
  issuer: "did:agentid:org:acme",
  subject: "did:agentid:agent:orchestrator-01",
  audience: "mcp://tools.acme.internal",
  capabilities: ["tool:sql_read", "tool:sql_write"],
  privateKey,
});

const chain = DelegationChain.start(passport, {
  delegatee: "did:agentid:agent:subagent-01",
  capabilities: ["tool:sql_read"],
  privateKey, // demo only; use a distinct key per agent in real deployments
  caveats: [{ type: "tool_allowlist", value: ["sql_read"] }],
});

const result = verifyRequest({
  passportToken: passport.token!,
  resolveKey: (iss) => [
    "did:agentid:org:acme", "did:agentid:agent:orchestrator-01",
  ].includes(iss) ? privateKey : undefined, // demo only; use trusted public keys
  chainHeader: chain.toHeader(),
  audience: "mcp://tools.acme.internal",
  requiredCapability: "tool:sql_read",
  requestContext: { tool: "sql_read" },
});
```

## Repository layout

```text
AgentID/
├── README.md
├── LICENSE
├── CONTRIBUTING.md
├── ARCHITECTURE.md             # high-level design and trust boundaries
├── RUNTIME_CONSTRUCTS.md       # runtime and deployment checklist
├── THREAT_MODEL.md             # security goals and limitations
├── SPEC.md                     # v0.2 wire protocol & crypto spec
├── CHANGELOG.md                # release history
├── RELEASING.md                # how packages are versioned and published
├── docs/
│   ├── index.html              # published documentation site + Mission Control demo
│   ├── diagrams/               # conceptual ecosystem diagram
│   ├── launch/                 # announcement drafts (not yet posted)
│   └── validation/             # external reviewer kit and feedback log
├── sdks/
│   ├── python/                 # agentid-core (Python)
│   └── typescript/             # agentid-core (TypeScript)
├── middleware/
│   ├── mcp-python/             # agentid-mcp (Python)
│   └── mcp-ts/                 # agentid-mcp (TypeScript)
└── examples/
    └── mcp-secured-server/     # end-to-end MCP tool authorization demo
```

## Run the demo

The hosted documentation site — <https://vaibhav161994.github.io/AgentID/> —
includes the playable **Mission Control** demo of passport issuance, delegation
attenuation, and local verification at the MCP boundary. It illustrates
predefined outcomes; the example below performs real cryptographic verification.

```bash
# Real MCP stdio server and client (Python 3.10+)
python3.12 -m venv examples/mcp-secured-server/.venv
examples/mcp-secured-server/.venv/bin/python -m pip install -e ./sdks/python -e ./middleware/mcp-python -e './examples/mcp-secured-server[test]'
examples/mcp-secured-server/.venv/bin/python examples/mcp-secured-server/client.py
```

## Development

```bash
# Python SDK
cd sdks/python && python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]" && pytest

# TypeScript SDK
cd sdks/typescript && npm install && npm test

# Python MCP middleware
cd middleware/mcp-python && pip install -e ../../sdks/python -e ".[dev]" && pytest

# TypeScript MCP middleware
cd sdks/typescript && npm install && npm run build && cd ../..
cd middleware/mcp-ts && npm install && npm test
```

## Status

**Pre-release, not production-ready.** The v0.2 draft protocol, reference SDKs,
and MCP authorization helpers are under active development. Keys in the examples
are generated in memory; key distribution is not provided. v0.2 adds local-first
revocation, per-request nonce replay protection, optional proof-of-possession,
argument-level and egress/data-class caveats, and a delegation audit trail, but
revocation lists must still be distributed out of band and no independent
security audit or latency benchmark has been completed. A signed passport alone
is a bearer credential: keep it confidential, use TLS for transport, and do not
use these examples to guard production data. See [SPEC.md](SPEC.md) for protocol
details and [CONTRIBUTING.md](CONTRIBUTING.md) to get involved. See [ARCHITECTURE.md](ARCHITECTURE.md) for the HLD, [RUNTIME_CONSTRUCTS.md](RUNTIME_CONSTRUCTS.md) for deployment requirements, and [THREAT_MODEL.md](THREAT_MODEL.md) for security boundaries. Release history is in [CHANGELOG.md](CHANGELOG.md); the publishing process is in [RELEASING.md](RELEASING.md).
