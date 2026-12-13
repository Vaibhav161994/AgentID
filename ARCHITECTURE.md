# AgentID Architecture

Status: **Draft for v0.2 alpha**

This document describes the reference architecture for AgentID. It explains the
trust boundaries and request flow; it does not define additional wire behavior.
The normative protocol is in [SPEC.md](SPEC.md).

## Goals

AgentID provides a portable way for an agent to present a signed identity and
for a downstream verifier to enforce least-privilege delegation locally. The
reference implementation supports Python and TypeScript SDKs and MCP middleware.
The same passport and delegation concepts can be carried by other agent-to-agent
transports.

## Components

![AgentID identity and authorization ecosystem](docs/diagrams/agentid-ecosystem.svg)

The illustration above is a conceptual overview. The transport carries
credentials, but only the local verifier makes the authorization decision.

```mermaid
flowchart LR
    I[Issuer / Principal] -->|Ed25519 signs| P[Agent Passport]
    P --> O[Orchestrator]
    O -->|Signs narrower grant| D[Delegation Chain]
    D --> W[Worker Agent]
    W -->|Passport + chain| M[MCP Middleware]
    M --> R[Trusted key resolver]
    M --> V[Local verifier]
    V --> Q{Capability and caveat checks}
    Q -->|Allowed| T[MCP tool handler]
    Q -->|Denied| X[Stable denial code]
```

### Issuer

The issuer creates a passport for an agent and signs it with an Ed25519 private
key. The issuer is responsible for protecting that key and determining the
initial capabilities and audience.

### Agent

An agent receives a passport and may delegate a subset of its authority. Each
delegation hop is signed by the delegating agent. Agents should use separate
keys and stable identifiers in real deployments.

### Transport

For HTTP-like transports, credentials use `X-Agent-Passport` and
`X-Delegation-Chain`. For MCP, they are carried in request `_meta` as
`agentid.passport` and `agentid.chain`.

### Verifier and middleware

The verifier parses and validates credentials, resolves trusted public keys,
checks the audience and time bounds, validates the chain, evaluates caveats, and
checks the requested capability. MCP middleware performs these checks before the
tool handler executes. It fails closed on malformed or unauthorized requests.

### Application policy

The application maps an actual tool name to a required capability. Trusted
server context may add constraints such as region or human approval. Caller-
provided fields must not be treated as proof of server approval or identity.

## Request flow

1. An issuer generates an agent key pair and signs a passport.
2. The issuer or orchestrator sends the passport to the receiving agent.
3. An orchestrator signs a narrower delegation hop when it assigns work.
4. The caller carries the passport and optional chain with the request.
5. The receiving service resolves issuer and delegator identifiers to trusted
   public keys.
6. The verifier checks signatures, claims, chain continuity, attenuation, and
   caveats.
7. Middleware compares the actual requested tool with its policy.
8. The handler runs only after authorization succeeds; otherwise a stable denial
   code is returned.

## Trust boundaries

- Private signing keys are trusted only by their owning issuer or agent.
- Public-key resolution is a trust decision made by the receiving application.
- Transport metadata is untrusted input until cryptographically verified.
- Tool handlers are protected only when every invocation passes through the
  middleware.
- A valid bearer passport does not prove that the current process possesses a
  private key unless proof-of-possession is enabled (SPEC §10.2).

## Non-goals in v0.2

The alpha does not provide a control plane, key discovery, key rotation,
revocation-list distribution, TLS, or an independent security audit. v0.2 adds
local-first revocation, replay storage, and proof-of-possession, but revocation
lists must still be distributed out of band and these remain deployment
responsibilities or future protocol work, not properties implied by a valid
signature.
