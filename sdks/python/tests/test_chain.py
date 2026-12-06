"""Tests for delegation chain attenuation (SPEC.md §5)."""

from __future__ import annotations

import pytest

from agentid import AgentIDError, Caveat, DelegationChain, ErrorCode, sign_jws
from tests.conftest import AUDIENCE


def _resolve(keyring):
    return lambda iss: keyring[iss]


def test_single_hop_attenuation(passport, orchestrator_key, keyring):
    chain = DelegationChain.start(
        parent=passport,
        delegatee="did:agentid:agent:subagent-01",
        capabilities=["tool:sql_read"],
        private_key=orchestrator_key,
    )
    final = chain.verify(passport=passport, resolve_key=_resolve(keyring), audience=AUDIENCE)
    assert final.cap == ["tool:sql_read"]
    assert final.hop == 0


def test_multi_hop_narrowing(passport, orchestrator_key, subagent_key, keyring):
    # Hop 0 is issued by the passport subject (orchestrator) to the subagent.
    # Hop 1 is issued by the subagent to a further delegatee.
    chain = DelegationChain.start(
        parent=passport,
        delegatee="did:agentid:agent:subagent-01",
        capabilities=["tool:sql_read", "tool:http_get"],
        private_key=orchestrator_key,
    ).delegate(
        delegatee="did:agentid:agent:worker-01",
        capabilities=["tool:sql_read"],
        private_key=subagent_key,
    )
    assert len(chain) == 2
    final = chain.verify(passport=passport, resolve_key=_resolve(keyring), audience=AUDIENCE)
    assert final.cap == ["tool:sql_read"]
    assert final.hop == 1


def test_capability_expansion_rejected_at_construction(passport, orchestrator_key):
    with pytest.raises(AgentIDError) as exc:
        DelegationChain.start(
            parent=passport,
            delegatee="did:agentid:agent:subagent-01",
            capabilities=["tool:sql_write"],
            private_key=orchestrator_key,
        )
    assert exc.value.code == ErrorCode.ATTENUATION_VIOLATION


def test_capability_expansion_rejected_at_verification(passport, orchestrator_key, keyring):
    chain = DelegationChain.start(
        parent=passport,
        delegatee="did:agentid:agent:orchestrator-01",
        capabilities=["tool:sql_read"],
        private_key=orchestrator_key,
    )
    # Forge a hop that widens capabilities, then re-sign with the same key.
    from agentid import sign_jws

    forged = chain.hops[0]
    claims = forged.to_claims()
    claims["cap"] = ["tool:sql_read", "tool:sql_write"]
    forged.token = sign_jws(claims, orchestrator_key)

    with pytest.raises(AgentIDError) as exc:
        chain.verify(passport=passport, resolve_key=_resolve(keyring))
    assert exc.value.code == ErrorCode.ATTENUATION_VIOLATION


def test_broken_continuity_rejected(passport, orchestrator_key, subagent_key, keyring):
    chain = DelegationChain.start(
        parent=passport,
        delegatee="did:agentid:agent:subagent-01",
        capabilities=["tool:sql_read"],
        private_key=orchestrator_key,
    ).delegate(
        delegatee="did:agentid:agent:worker-01",
        capabilities=["tool:sql_read"],
        private_key=subagent_key,
    )
    from agentid import sign_jws

    hop = chain.hops[1]
    claims = hop.to_claims()
    claims["parent_jti"] = "00000000-0000-0000-0000-000000000000"
    hop.token = sign_jws(claims, subagent_key)

    with pytest.raises(AgentIDError) as exc:
        chain.verify(passport=passport, resolve_key=_resolve(keyring))
    assert exc.value.code == ErrorCode.CHAIN_BROKEN


def test_expiry_expansion_rejected(passport, orchestrator_key, keyring):
    chain = DelegationChain.start(
        parent=passport,
        delegatee="did:agentid:agent:orchestrator-01",
        capabilities=["tool:sql_read"],
        private_key=orchestrator_key,
    )
    from agentid import sign_jws

    hop = chain.hops[0]
    claims = hop.to_claims()
    claims["exp"] = passport.exp + 10_000
    hop.token = sign_jws(claims, orchestrator_key)

    with pytest.raises(AgentIDError) as exc:
        chain.verify(passport=passport, resolve_key=_resolve(keyring))
    assert exc.value.code == ErrorCode.ATTENUATION_VIOLATION


def test_header_roundtrip(passport, orchestrator_key, keyring):
    chain = DelegationChain.start(
        parent=passport,
        delegatee="did:agentid:agent:subagent-01",
        capabilities=["tool:sql_read"],
        private_key=orchestrator_key,
    )
    decoded = DelegationChain.from_header(chain.to_header())
    assert len(decoded) == 1
    final = decoded.verify(passport=passport, resolve_key=_resolve(keyring))
    assert final.cap == ["tool:sql_read"]


def test_rogue_trusted_issuer_cannot_sign_root_hop(passport, subagent_key, keyring):
    chain = DelegationChain.start(
        parent=passport, delegatee="did:agentid:agent:subagent-01",
        capabilities=["tool:sql_read"], private_key=subagent_key,
    )
    hop = chain.hops[0]
    hop.token = sign_jws({**hop.to_claims(), "iss": "did:agentid:agent:subagent-01"}, subagent_key)
    with pytest.raises(AgentIDError) as exc:
        chain.verify(passport=passport, resolve_key=_resolve(keyring))
    assert exc.value.code == ErrorCode.CHAIN_BROKEN


def test_rogue_trusted_issuer_cannot_sign_later_hop(passport, orchestrator_key, keyring):
    chain = DelegationChain.start(
        parent=passport, delegatee="did:agentid:agent:subagent-01",
        capabilities=["tool:sql_read"], private_key=orchestrator_key,
    ).delegate(
        delegatee="did:agentid:agent:worker-01",
        capabilities=["tool:sql_read"], private_key=orchestrator_key,
    )
    hop = chain.hops[1]
    hop.token = sign_jws({**hop.to_claims(), "iss": passport.sub}, orchestrator_key)
    with pytest.raises(AgentIDError) as exc:
        chain.verify(passport=passport, resolve_key=_resolve(keyring))
    assert exc.value.code == ErrorCode.CHAIN_BROKEN


@pytest.mark.parametrize("change", [
    {"cap": "tool:sql_read"}, {"iat": "0"}, {"exp": True},
    {"cav": [None]}, {"hop": "0"}, {"aud": {}},
])
def test_signed_malformed_hop_denied(passport, orchestrator_key, keyring, change):
    chain = DelegationChain.start(
        parent=passport, delegatee="did:agentid:agent:subagent-01",
        capabilities=["tool:sql_read"], private_key=orchestrator_key,
    )
    chain.hops[0].token = sign_jws({**chain.hops[0].to_claims(), **change}, orchestrator_key)
    with pytest.raises(AgentIDError) as exc:
        chain.verify(passport=passport, resolve_key=_resolve(keyring))
    assert exc.value.code == ErrorCode.MALFORMED


def test_future_hop_denied(passport, orchestrator_key, keyring):
    chain = DelegationChain.start(
        parent=passport, delegatee="did:agentid:agent:subagent-01",
        capabilities=["tool:sql_read"], private_key=orchestrator_key,
    )
    hop = chain.hops[0]
    hop.token = sign_jws({**hop.to_claims(), "iat": passport.iat + 500}, orchestrator_key)
    with pytest.raises(AgentIDError) as exc:
        chain.verify(passport=passport, resolve_key=_resolve(keyring), now=passport.iat)
    assert exc.value.code == ErrorCode.NOT_YET_VALID


def test_effective_caveats_accumulate(passport, orchestrator_key, subagent_key, keyring):
    chain = DelegationChain.start(
        parent=passport,
        delegatee="did:agentid:agent:subagent-01",
        capabilities=["tool:sql_read"],
        private_key=orchestrator_key,
        caveats=[Caveat("region", "us-east-1")],
    ).delegate(
        delegatee="did:agentid:agent:worker-01",
        capabilities=["tool:sql_read"],
        private_key=subagent_key,
        caveats=[Caveat("max_calls", 3)],
    )
    types = {c.type for c in chain.effective_caveats()}
    assert types == {"region", "max_calls"}
