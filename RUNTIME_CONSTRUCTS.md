# AgentID Runtime Constructs

Status: **Draft for v0.1 alpha**

This checklist describes the objects and services needed to run AgentID. A
passport and delegation chain are cryptographic data structures; the surrounding
key and policy infrastructure must be supplied by the application.

## Required constructs

| Construct | Purpose | Alpha status |
| --- | --- | --- |
| Ed25519 private key | Signs a passport or delegation hop | SDK support; protect operationally |
| Ed25519 public key | Verifies signatures | SDK support |
| Agent identifier | Stable `iss`/`sub` value for an issuer or agent | Application-defined |
| Agent Passport | Identity, audience, lifetime, and capabilities | Implemented |
| Delegation Chain | Ordered, attenuated delegation hops | Implemented |
| Caveat | Additional restriction such as tool allowlist | Implemented |
| Trusted key resolver | Maps identifiers to public keys | Application-provided |
| Verifier | Validates signatures and claims | Implemented |
| Tool policy | Maps actual tools to required capabilities | Middleware support |
| Credential transport | Headers or MCP `_meta` fields | SDK/middleware support |

## Optional operational constructs

These are recommended for a serious deployment but are not complete features of
the alpha:

- **Key store:** protects private keys, preferably using an OS or cloud HSM-backed
  facility rather than source files or environment variables.
- **Trust registry:** distributes issuer and agent public keys to verifiers over a
  separately authenticated channel.
- **Rotation procedure:** replaces keys while preserving an auditable identifier
  and handling credentials signed by an older key.
- **Revocation service:** publishes and enforces revoked key, passport, or
  delegation identifiers.
- **Replay store:** tracks `jti` values and request usage within credential
  lifetimes where replay matters.
- **Audit sink:** records authorization decisions without logging private keys or
  full bearer tokens.
- **Proof-of-possession layer:** challenges the caller to demonstrate control of a
  private key when bearer credentials are insufficient.
- **Secure transport:** TLS or an equivalent protected channel between agents and
  services.

## Minimal local setup

A local demo needs only:

1. An Ed25519 key pair for the issuer.
2. An Ed25519 key pair for each delegating agent.
3. Stable issuer, agent, and audience identifiers.
4. A passport signed by the issuer.
5. An optional chain of narrower signed hops.
6. A key resolver containing the expected public keys.
7. A verifier or MCP middleware policy mapping tool names to capabilities.
8. A request carrying the passport and optional chain.

The [MCP secured-server example](examples/mcp-secured-server/README.md) creates
these keys in memory and passes public keys to a local child process. This is
intentionally convenient for demonstration and is not a production trust
registry.

## Configuration questions

Before deploying, decide:

- Who is allowed to issue passports?
- Which audience identifier does each verifier accept?
- How are public keys authenticated and distributed?
- Which capability corresponds to each tool or operation?
- Which caveats are mandatory for sensitive tools?
- How are expiry, clock skew, replay, revocation, and rotation handled?
- Which authorization decisions are audited, and how are tokens redacted?
- What happens when the key resolver, policy store, or audit sink is unavailable?

Implementations should fail closed when required trust or policy inputs are absent.
