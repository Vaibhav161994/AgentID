"""Tests for the MCP Python middleware."""

from __future__ import annotations

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from agentid import Caveat, DelegationChain, ErrorCode, Passport
from agentid_mcp import AgentIDMiddleware, ToolPolicy, extract_credentials

AUDIENCE = "mcp://tools.acme.internal"


@pytest.fixture
def keys():
    issuer = Ed25519PrivateKey.generate()
    orchestrator = Ed25519PrivateKey.generate()
    return issuer, orchestrator


@pytest.fixture
def keyring(keys):
    issuer, orchestrator = keys
    return {
        "did:agentid:org:acme": issuer.public_key(),
        "did:agentid:agent:orchestrator-01": orchestrator.public_key(),
    }


@pytest.fixture
def passport(keys):
    issuer, _ = keys
    return Passport.issue(
        issuer="did:agentid:org:acme",
        subject="did:agentid:agent:orchestrator-01",
        audience=AUDIENCE,
        capabilities=["tool:sql_read", "tool:sql_write"],
        private_key=issuer,
        ttl_seconds=3600,
    )


def make_middleware(keyring, **kwargs):
    policies = {
        "sql_read": ToolPolicy(capability="tool:sql_read"),
        "sql_write": ToolPolicy(capability="tool:sql_write", require_human_approval=True),
    }
    return AgentIDMiddleware(
        resolve_key=keyring.get,
        audience=AUDIENCE,
        policies=policies,
        **kwargs,
    )


def test_extract_from_headers():
    creds = extract_credentials(headers={"X-Agent-Passport": "p", "X-Delegation-Chain": "c"})
    assert creds.passport == "p"
    assert creds.chain == "c"


def test_extract_from_meta():
    creds = extract_credentials(meta={"agentid.passport": "p", "agentid.chain": "c"})
    assert creds.passport == "p"
    assert creds.chain == "c"


def test_headers_take_precedence():
    creds = extract_credentials(
        headers={"X-Agent-Passport": "h"},
        meta={"agentid.passport": "m"},
    )
    assert creds.passport == "h"


def test_authorize_allows_valid_call(passport, keyring):
    mw = make_middleware(keyring)
    decision = mw.authorize(tool="sql_read", headers={"X-Agent-Passport": passport.token})
    assert decision.allowed
    assert decision.subject == "did:agentid:agent:orchestrator-01"


def test_authorize_denies_missing_passport(keyring):
    mw = make_middleware(keyring)
    decision = mw.authorize(tool="sql_read")
    assert not decision.allowed
    assert decision.code == ErrorCode.MALFORMED.value


def test_authorize_denies_unknown_tool(passport, keyring):
    mw = make_middleware(keyring)
    decision = mw.authorize(tool="rm_rf", headers={"X-Agent-Passport": passport.token})
    assert not decision.allowed
    assert decision.code == ErrorCode.CAPABILITY_DENIED.value


def test_authorize_denies_missing_capability(keys, keyring):
    issuer, _ = keys
    limited = Passport.issue(
        issuer="did:agentid:org:acme",
        subject="did:agentid:agent:orchestrator-01",
        audience=AUDIENCE,
        capabilities=["tool:sql_read"],
        private_key=issuer,
    )
    mw = make_middleware(keyring)
    decision = mw.authorize(tool="sql_write", headers={"X-Agent-Passport": limited.token})
    assert not decision.allowed
    assert decision.code == ErrorCode.CAPABILITY_DENIED.value


def test_human_approval_required(passport, keyring):
    mw = make_middleware(keyring)
    denied = mw.authorize(tool="sql_write", headers={"X-Agent-Passport": passport.token})
    assert not denied.allowed
    assert denied.code == ErrorCode.CAVEAT_UNSATISFIED.value

    approved_mw = make_middleware(
        keyring,
        approve_request=lambda subject, tool: subject == passport.sub and tool == "sql_write",
    )
    allowed = approved_mw.authorize(
        tool="sql_write",
        headers={"X-Agent-Passport": passport.token},
        context={"human_approved": False},
    )
    assert allowed.allowed


def test_chain_caveat_enforced(passport, keys, keyring):
    _, orchestrator = keys
    chain = DelegationChain.start(
        parent=passport,
        delegatee="did:agentid:agent:orchestrator-01",
        capabilities=["tool:sql_read"],
        private_key=orchestrator,
        caveats=[Caveat("tool_allowlist", ["sql_read"])],
    )
    mw = make_middleware(keyring)
    decision = mw.authorize(
        tool="sql_read",
        headers={"X-Agent-Passport": passport.token, "X-Delegation-Chain": chain.to_header()},
    )
    assert decision.allowed


def test_guard_decorator(passport, keyring):
    mw = make_middleware(keyring)

    @mw.guard("sql_read")
    def handler(payload, *, decision=None):
        return payload, decision.subject

    payload, subject = handler(
        {"q": "select 1"}, headers={"X-Agent-Passport": passport.token}
    )
    assert payload == {"q": "select 1"}
    assert subject == "did:agentid:agent:orchestrator-01"

    with pytest.raises(PermissionError):
        handler({"q": "select 1"})
