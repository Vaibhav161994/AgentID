#!/usr/bin/env python3
"""Multi-agent A2A delegation demo: capability attenuation across hops.

This script shows how authority narrows as a task flows from a user through an
orchestrator to a sub-agent, and how a verifier rejects a call that exceeds the
delegated authority.

Run it with the local SDK installed:

    cd sdks/python && pip install -e .
    python examples/multi-agent-a2a/demo.py
"""

from __future__ import annotations

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from agentid import (
    AgentIDError,
    Caveat,
    DelegationChain,
    Passport,
    verify_request,
)

AUDIENCE = "mcp://tools.acme.internal"


def banner(title: str) -> None:
    print(f"\n{'=' * 68}\n{title}\n{'=' * 68}")


def main() -> None:
    # --- Identities -----------------------------------------------------
    # In production these keys live in each agent's local keystore.
    user_key = Ed25519PrivateKey.generate()
    orchestrator_key = Ed25519PrivateKey.generate()
    subagent_key = Ed25519PrivateKey.generate()

    keyring = {
        "did:agentid:org:acme": user_key.public_key(),
        "did:agentid:agent:orchestrator-01": orchestrator_key.public_key(),
        "did:agentid:agent:subagent-01": subagent_key.public_key(),
    }
    resolve_key = keyring.__getitem__

    banner("1. User issues a root passport to the orchestrator")
    passport = Passport.issue(
        issuer="did:agentid:org:acme",
        subject="did:agentid:agent:orchestrator-01",
        audience=AUDIENCE,
        capabilities=["tool:sql_read", "tool:sql_write", "tool:http_get"],
        private_key=user_key,
        ttl_seconds=3600,
    )
    print(f"  subject      : {passport.sub}")
    print(f"  capabilities : {passport.cap}")

    banner("2. Orchestrator delegates a NARROWER grant to the sub-agent")
    chain = DelegationChain.start(
        parent=passport,
        delegatee="did:agentid:agent:subagent-01",
        capabilities=["tool:sql_read"],  # drops sql_write and http_get
        private_key=orchestrator_key,
        caveats=[Caveat("tool_allowlist", ["sql_read"])],
    )
    print(f"  hop 0 -> {chain.hops[0].sub}")
    print(f"  capabilities : {chain.hops[0].cap}")
    print(f"  caveats      : {[c.to_dict() for c in chain.hops[0].cav]}")

    banner("3. Verifier accepts an in-scope call (sql_read)")
    result = verify_request(
        passport_token=passport.token,
        resolve_key=resolve_key,
        chain_header=chain.to_header(),
        audience=AUDIENCE,
        required_capability="tool:sql_read",
        request_context={"tool": "sql_read"},
    )
    print(f"  ALLOWED  subject={result.subject} caps={result.capabilities}")

    banner("4. Verifier rejects an out-of-scope call (sql_write)")
    try:
        verify_request(
            passport_token=passport.token,
            resolve_key=resolve_key,
            chain_header=chain.to_header(),
            audience=AUDIENCE,
            required_capability="tool:sql_write",
            request_context={"tool": "sql_write"},
        )
    except AgentIDError as exc:
        print(f"  DENIED   {exc.code.value}: {exc.detail}")

    banner("5. Attenuation is enforced: a hop cannot widen authority")
    try:
        # The orchestrator narrows to sql_read, then the sub-agent tries to
        # re-grant sql_write, which it never held.
        DelegationChain.start(
            parent=passport,
            delegatee="did:agentid:agent:subagent-01",
            capabilities=["tool:sql_read"],
            private_key=orchestrator_key,
        ).delegate(
            delegatee="did:agentid:agent:worker-01",
            capabilities=["tool:sql_write"],  # not held by the parent hop
            private_key=subagent_key,
        )
    except AgentIDError as exc:
        print(f"  DENIED   {exc.code.value}: {exc.detail}")

    banner("Done")
    print("  Authority narrowed at every hop; the verifier enforced it locally.")


if __name__ == "__main__":
    main()
