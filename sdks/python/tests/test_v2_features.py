"""Tests for v2 features: revocation, replay/PoP, argument caveats, subset check."""

from __future__ import annotations

import pytest

from agentid import (
    AgentIDError,
    Caveat,
    DelegationChain,
    ErrorCode,
    NonceStore,
    RevocationList,
    RevocationStore,
    evaluate_caveats,
    verify_request,
)
from conftest import AUDIENCE


# -- revocation (A1) ------------------------------------------------------


def test_revocation_list_roundtrip(issuer_key):
    rl = RevocationList.issue(
        issuer="did:agentid:org:acme", revoked=["jti-1", "jti-2"], private_key=issuer_key
    )
    verified = RevocationList.verify(rl.token, issuer_key.public_key())
    assert verified.is_revoked("jti-1")
    assert not verified.is_revoked("jti-3")


def test_revocation_list_rejects_tampering(issuer_key, orchestrator_key):
    rl = RevocationList.issue(
        issuer="did:agentid:org:acme", revoked=["jti-1"], private_key=issuer_key
    )
    with pytest.raises(AgentIDError) as exc:
        RevocationList.verify(rl.token, orchestrator_key.public_key())
    assert exc.value.code == ErrorCode.BAD_SIGNATURE


def test_revocation_list_staleness(issuer_key):
    rl = RevocationList.issue(
        issuer="did:agentid:org:acme", revoked=["jti-1"], private_key=issuer_key, now=1000
    )
    with pytest.raises(AgentIDError) as exc:
        RevocationList.verify(rl.token, issuer_key.public_key(), now=2000, max_age=100)
    assert exc.value.code == ErrorCode.REVOKED


def test_revoked_passport_denied(passport, keyring):
    store = RevocationStore()
    store.add(passport.jti)
    with pytest.raises(AgentIDError) as exc:
        verify_request(
            passport_token=passport.token,
            resolve_key=lambda iss: keyring[iss],
            audience=AUDIENCE,
            required_capability="tool:sql_read",
            revocation_store=store,
        )
    assert exc.value.code == ErrorCode.REVOKED


def test_revoked_hop_denied(passport, orchestrator_key, keyring):
    chain = DelegationChain.start(
        parent=passport,
        delegatee="did:agentid:agent:worker-01",
        capabilities=["tool:sql_read"],
        private_key=orchestrator_key,
    )
    store = RevocationStore()
    store.add(chain.hops[0].jti)
    with pytest.raises(AgentIDError) as exc:
        verify_request(
            passport_token=passport.token,
            resolve_key=lambda iss: keyring[iss],
            chain_header=chain.to_header(),
            audience=AUDIENCE,
            required_capability="tool:sql_read",
            revocation_store=store,
        )
    assert exc.value.code == ErrorCode.REVOKED


def test_revocation_store_update(issuer_key):
    store = RevocationStore()
    rl = RevocationList.issue(
        issuer="did:agentid:org:acme", revoked=["a", "b"], private_key=issuer_key
    )
    store.update(rl)
    assert store.is_revoked("a") and store.is_revoked("b")
    assert len(store) == 2


# -- replay / nonce (A3) --------------------------------------------------


def test_nonce_store_blocks_replay():
    store = NonceStore()
    store.check_and_record("nonce-1")
    with pytest.raises(AgentIDError) as exc:
        store.check_and_record("nonce-1")
    assert exc.value.code == ErrorCode.REPLAY_DETECTED


def test_nonce_store_revoke():
    store = NonceStore()
    store.revoke("nonce-1")
    with pytest.raises(AgentIDError):
        store.check_and_record("nonce-1")


def test_verify_request_rejects_replayed_nonce(passport, keyring):
    store = NonceStore()
    kwargs = dict(
        passport_token=passport.token,
        resolve_key=lambda iss: keyring[iss],
        audience=AUDIENCE,
        required_capability="tool:sql_read",
        request_context={"tool": "sql_read", "nonce": "n-1"},
        nonce_store=store,
    )
    verify_request(**kwargs)
    with pytest.raises(AgentIDError) as exc:
        verify_request(**kwargs)
    assert exc.value.code == ErrorCode.REPLAY_DETECTED


def test_verify_request_requires_nonce_when_store_present(passport, keyring):
    with pytest.raises(AgentIDError) as exc:
        verify_request(
            passport_token=passport.token,
            resolve_key=lambda iss: keyring[iss],
            audience=AUDIENCE,
            required_capability="tool:sql_read",
            request_context={"tool": "sql_read"},
            nonce_store=NonceStore(),
        )
    assert exc.value.code == ErrorCode.MALFORMED


# -- proof of possession (A3) ---------------------------------------------


def test_proof_of_possession_required(passport, keyring):
    with pytest.raises(AgentIDError) as exc:
        verify_request(
            passport_token=passport.token,
            resolve_key=lambda iss: keyring[iss],
            audience=AUDIENCE,
            required_capability="tool:sql_read",
            require_proof_of_possession=True,
            proof_of_possession=lambda token: False,
        )
    assert exc.value.code == ErrorCode.PROOF_OF_POSSESSION_INVALID


def test_proof_of_possession_accepted(passport, keyring):
    result = verify_request(
        passport_token=passport.token,
        resolve_key=lambda iss: keyring[iss],
        audience=AUDIENCE,
        required_capability="tool:sql_read",
        require_proof_of_possession=True,
        proof_of_possession=lambda token: True,
    )
    assert result.subject == "did:agentid:agent:orchestrator-01"


# -- argument-level caveats (A2) ------------------------------------------


def test_allowed_tables_blocks_undeclared_table():
    with pytest.raises(AgentIDError) as exc:
        evaluate_caveats(
            [Caveat("allowed_tables", ["invoices"])],
            request={"tool": "sql_read", "tables": ["invoices", "secrets"]},
        )
    assert exc.value.code == ErrorCode.CAVEAT_UNSATISFIED


def test_allowed_tables_permits_declared_table():
    evaluate_caveats(
        [Caveat("allowed_tables", ["invoices"])],
        request={"tool": "sql_read", "tables": ["invoices"]},
    )


def test_allowed_tables_requires_declaration():
    with pytest.raises(AgentIDError):
        evaluate_caveats([Caveat("allowed_tables", ["invoices"])], request={"tool": "sql_read"})


def test_max_rows_caps_result():
    with pytest.raises(AgentIDError):
        evaluate_caveats([Caveat("max_rows", 10)], request={"rows": 11})
    evaluate_caveats([Caveat("max_rows", 10)], request={"rows": 10})


def test_record_scope_binds_customer():
    with pytest.raises(AgentIDError):
        evaluate_caveats(
            [Caveat("record_scope", {"customer": "c-1"})],
            request={"scope": {"customer": "c-2"}},
        )
    evaluate_caveats(
        [Caveat("record_scope", {"customer": "c-1"})],
        request={"scope": {"customer": "c-1"}},
    )


# -- egress / data-class caveats (A5) -------------------------------------


def test_data_class_blocks_disallowed_class():
    with pytest.raises(AgentIDError):
        evaluate_caveats(
            [Caveat("data_class", ["public"])],
            request={"data_classes": ["public", "pii"]},
        )
    evaluate_caveats([Caveat("data_class", ["public"])], request={"data_classes": ["public"]})


def test_egress_allow_blocks_unauthorized_sink():
    with pytest.raises(AgentIDError):
        evaluate_caveats(
            [Caveat("egress_allow", ["mcp://tools.acme.internal"])],
            request={"destination": "http://evil.example"},
        )
    evaluate_caveats(
        [Caveat("egress_allow", ["mcp://tools.acme.internal"])],
        request={"destination": "mcp://tools.acme.internal"},
    )


# -- strict-subset caveat check (A8) --------------------------------------


def test_hop_cannot_drop_parent_caveat(passport, orchestrator_key, keyring):
    chain = DelegationChain.start(
        parent=passport,
        delegatee="did:agentid:agent:orchestrator-01",
        capabilities=["tool:sql_read"],
        private_key=orchestrator_key,
        caveats=[Caveat("tool_allowlist", ["sql_read"])],
    )
    # A second hop that drops the inherited caveat must be rejected. The hop is
    # signed by the delegating agent (the orchestrator), matching its `iss`.
    child = chain.delegate(
        delegatee="did:agentid:agent:subagent-01",
        capabilities=["tool:sql_read"],
        private_key=orchestrator_key,
        caveats=[],
    )
    with pytest.raises(AgentIDError) as exc:
        verify_request(
            passport_token=passport.token,
            resolve_key=lambda iss: keyring[iss],
            chain_header=child.to_header(),
            audience=AUDIENCE,
            required_capability="tool:sql_read",
            request_context={"tool": "sql_read"},
        )
    assert exc.value.code == ErrorCode.ATTENUATION_VIOLATION


def test_hop_may_add_caveat(passport, orchestrator_key, keyring):
    chain = DelegationChain.start(
        parent=passport,
        delegatee="did:agentid:agent:orchestrator-01",
        capabilities=["tool:sql_read"],
        private_key=orchestrator_key,
        caveats=[Caveat("tool_allowlist", ["sql_read"])],
    )
    child = chain.delegate(
        delegatee="did:agentid:agent:subagent-01",
        capabilities=["tool:sql_read"],
        private_key=orchestrator_key,
        caveats=[
            Caveat("tool_allowlist", ["sql_read"]),
            Caveat("max_rows", 5),
        ],
    )
    result = verify_request(
        passport_token=passport.token,
        resolve_key=lambda iss: keyring[iss],
        chain_header=child.to_header(),
        audience=AUDIENCE,
        required_capability="tool:sql_read",
        request_context={"tool": "sql_read", "rows": 3},
    )
    assert result.subject == "did:agentid:agent:subagent-01"
