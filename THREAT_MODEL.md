# AgentID Threat Model

Status: **Draft for v0.1 alpha**

This document states what the reference implementation protects and what it does
not. It is not a security audit or a guarantee of production suitability.

## Assets

- Agent private signing keys.
- Passport and delegation integrity.
- Tool authorization decisions.
- Application data accessed by tools.
- Trust-registry and policy configuration.
- Authorization audit records.

## Security goals

AgentID v0.1 is designed to provide:

- **Authenticity:** a valid signature shows that a configured key signed the
  credential.
- **Integrity:** modifications to signed credentials are detected.
- **Audience binding:** credentials intended for another verifier are rejected.
- **Time bounds:** expired and not-yet-valid credentials are rejected.
- **Attenuation:** a delegation cannot add capabilities or extend the parent
  lifetime.
- **Caveat enforcement:** configured restrictions are evaluated before execution.
- **Fail-closed authorization:** missing, malformed, or unauthorized credentials
  are denied.

## Threats addressed

| Threat | Reference response |
| --- | --- |
| Passport contents are modified | Ed25519 signature verification fails |
| A delegate requests a capability it was not granted | Capability and caveat checks deny the request |
| A delegation hop widens authority | Attenuation validation rejects the chain |
| A delegation hop drops or weakens an inherited caveat | Caveat subset check rejects the chain (SPEC §5.2) |
| Credential is sent to the wrong audience | Audience validation denies it |
| Expired credential is used | Lifetime validation denies it |
| Caller supplies a fake approval field | Approval must come from a server-owned callback |
| Caller hides the actual MCP tool name | Middleware authorizes the actual tool name |
| Unknown tool is invoked | Missing policy is denied by default |
| A revoked credential is presented | Local revocation cache denies it (SPEC §9) |
| A request is replayed | Nonce store rejects the repeat (SPEC §10.1) |
| A stolen bearer credential is presented | Proof-of-possession is required for high-risk capabilities (SPEC §10.2) |
| A tool is called with out-of-scope arguments | Argument-level caveats deny the call (SPEC §5.3) |
| Results are exfiltrated through another tool | Egress and data-class caveats deny the flow (SPEC §5.3) |
| A verifier is bypassed or falls back to an unauthenticated path | Every tool requires an explicit policy; failures deny (SPEC §11) |

## Important residual threats

- **Stolen bearer credentials:** A copied valid passport may be replayed until it
  expires. v0.2 mitigates this with short TTLs, per-request nonces, and optional
  proof-of-possession, but a deployment that enables none of these remains
  exposed.
- **Revocation propagation delay:** Revocation lists are pulled out of band, so a
  credential can stay valid until the next pull. Short TTLs bound the window.
- **Compromised private keys:** An attacker holding a trusted signing key can
  issue credentials within that key's authority. Key protection and revocation
  are deployment responsibilities.
- **Untrusted key resolution:** A verifier that accepts attacker-controlled public
  keys has no meaningful trust boundary. Key registries need independent
  authentication.
- **Middleware bypass:** A tool exposed outside the authorization path is not
  protected by AgentID.
- **Confused deputy:** Application policy must bind the verified subject,
  capability, audience, and actual operation to the intended resource. v0.2 makes
  the trusted inputs normative (SPEC §11) but cannot fix application logic.
- **Transport compromise:** Signatures protect credential integrity, not secrecy
  or all request data. Use secure transport and redact bearer tokens in logs.
- **Implementation defects:** The alpha has no independent security audit.

## Out of scope

The alpha does not claim to prevent prompt injection, malicious model behavior,
compromised hosts, data exfiltration by an already-authorized tool, denial of
service, phishing, or unsafe application logic. It does not replace TLS, a secret
manager, an enterprise identity provider, or a complete policy platform.

## Deployment requirements

At minimum, a deployment should protect private keys, authenticate public-key
provisioning, use secure transport, keep credentials short-lived, define explicit
tool policies, enable revocation and replay protection, test every denial path,
and establish procedures for rotation, revocation, incident response, and audit
retention.
