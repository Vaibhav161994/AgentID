"""Minimal AgentID verification demo.

Run from the repository root after installing the local packages:
    python examples/quickstart.py
"""

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from agentid import AgentIDError, DelegationChain, Passport, verify_request

key = Ed25519PrivateKey.generate()
passport = Passport.issue(
    issuer="did:agentid:org:example",
    subject="did:agentid:agent:orchestrator",
    audience="mcp://example.tools",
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

allowed = verify_request(
    passport_token=passport.token,
    resolve_key=resolve_key,
    chain_header=chain.to_header(),
    audience="mcp://example.tools",
    required_capability="tool:sql_read",
    request_context={"tool": "sql_read"},
)
print(f"allowed: {allowed.subject} -> tool:sql_read")

try:
    verify_request(
        passport_token=passport.token,
        resolve_key=resolve_key,
        chain_header=chain.to_header(),
        audience="mcp://example.tools",
        required_capability="tool:sql_write",
        request_context={"tool": "sql_write"},
    )
except AgentIDError as error:
    print(f"denied: {error.code.value}")
