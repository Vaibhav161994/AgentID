"""Tests for passport issuance and verification (SPEC.md §4)."""

from __future__ import annotations

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from agentid import AgentIDError, ErrorCode, Passport, sign_jws
from tests.conftest import AUDIENCE


def test_issue_and_verify_roundtrip(passport, issuer_key):
    verified = Passport.verify(passport.token, issuer_key.public_key(), audience=AUDIENCE)
    assert verified.sub == "did:agentid:agent:orchestrator-01"
    assert verified.cap == ["tool:http_get", "tool:sql_read"]
    assert verified.has_capability("tool:sql_read")


def test_capabilities_are_sorted_and_deduped(issuer_key):
    p = Passport.issue(
        issuer="did:agentid:org:acme",
        subject="did:agentid:agent:a",
        audience=AUDIENCE,
        capabilities=["tool:b", "tool:a", "tool:b"],
        private_key=issuer_key,
    )
    assert p.cap == ["tool:a", "tool:b"]


def test_cnf_binds_public_key(passport, issuer_key):
    from agentid import thumbprint

    assert passport.cnf["jkt"] == thumbprint(issuer_key.public_key())


def test_tampered_payload_fails_signature(passport, issuer_key):
    header, payload, sig = passport.token.split(".")
    tampered = f"{header}.{payload[:-2]}AA.{sig}"
    with pytest.raises(AgentIDError) as exc:
        Passport.verify(tampered, issuer_key.public_key())
    assert exc.value.code in (ErrorCode.BAD_SIGNATURE, ErrorCode.MALFORMED)


def test_wrong_key_fails_signature(passport):
    other = Ed25519PrivateKey.generate()
    with pytest.raises(AgentIDError) as exc:
        Passport.verify(passport.token, other.public_key())
    assert exc.value.code == ErrorCode.BAD_SIGNATURE


def test_expired_passport_rejected(issuer_key):
    p = Passport.issue(
        issuer="did:agentid:org:acme",
        subject="did:agentid:agent:a",
        audience=AUDIENCE,
        capabilities=["tool:x"],
        private_key=issuer_key,
        ttl_seconds=10,
        now=1_000_000,
    )
    with pytest.raises(AgentIDError) as exc:
        Passport.verify(p.token, issuer_key.public_key(), now=1_000_000 + 3600)
    assert exc.value.code == ErrorCode.EXPIRED


def test_not_yet_valid_rejected(issuer_key):
    p = Passport.issue(
        issuer="did:agentid:org:acme",
        subject="did:agentid:agent:a",
        audience=AUDIENCE,
        capabilities=["tool:x"],
        private_key=issuer_key,
        ttl_seconds=3600,
        not_before=2_000_000,
        now=1_000_000,
    )
    with pytest.raises(AgentIDError) as exc:
        Passport.verify(p.token, issuer_key.public_key(), now=1_000_000)
    assert exc.value.code == ErrorCode.NOT_YET_VALID


def test_audience_mismatch_rejected(passport, issuer_key):
    with pytest.raises(AgentIDError) as exc:
        Passport.verify(passport.token, issuer_key.public_key(), audience="mcp://other")
    assert exc.value.code == ErrorCode.AUDIENCE_MISMATCH


def test_malformed_token_rejected(issuer_key):
    with pytest.raises(AgentIDError) as exc:
        Passport.verify("not-a-jws", issuer_key.public_key())
    assert exc.value.code == ErrorCode.MALFORMED


@pytest.mark.parametrize("change", [
    {"cap": "tool:sql_read"}, {"aud": []}, {"iat": "0"}, {"exp": True},
    {"cnf": {"jkt": "wrong"}}, {"sub": None}, {"ctx": []},
])
def test_signed_malformed_passport_denied(passport, issuer_key, change):
    claims = {**passport.to_claims(), **change}
    with pytest.raises(AgentIDError) as exc:
        Passport.verify(sign_jws(claims, issuer_key), issuer_key.public_key())
    assert exc.value.code == ErrorCode.MALFORMED


def test_signed_time_order_and_future_issuance_denied(passport, issuer_key):
    claims = {**passport.to_claims(), "exp": passport.iat}
    with pytest.raises(AgentIDError) as exc:
        Passport.verify(sign_jws(claims, issuer_key), issuer_key.public_key())
    assert exc.value.code == ErrorCode.MALFORMED

    claims = {**passport.to_claims(), "iat": passport.iat + 600, "exp": passport.exp + 600}
    with pytest.raises(AgentIDError) as exc:
        Passport.verify(sign_jws(claims, issuer_key), issuer_key.public_key(), now=passport.iat)
    assert exc.value.code == ErrorCode.NOT_YET_VALID


def test_inspect_does_not_verify(passport):
    inspected = Passport.inspect(passport.token)
    assert inspected.jti == passport.jti
