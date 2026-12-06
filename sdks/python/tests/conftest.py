"""Shared pytest fixtures for the AgentID test suite."""

from __future__ import annotations

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from agentid import Passport

AUDIENCE = "mcp://tools.acme.internal"


@pytest.fixture
def issuer_key() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.generate()


@pytest.fixture
def orchestrator_key() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.generate()


@pytest.fixture
def subagent_key() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.generate()


@pytest.fixture
def keyring(issuer_key, orchestrator_key, subagent_key):
    """Maps issuer ids to public keys for verification."""
    return {
        "did:agentid:org:acme": issuer_key.public_key(),
        "did:agentid:agent:orchestrator-01": orchestrator_key.public_key(),
        "did:agentid:agent:subagent-01": subagent_key.public_key(),
    }


@pytest.fixture
def passport(issuer_key) -> Passport:
    return Passport.issue(
        issuer="did:agentid:org:acme",
        subject="did:agentid:agent:orchestrator-01",
        audience=AUDIENCE,
        capabilities=["tool:sql_read", "tool:http_get"],
        private_key=issuer_key,
        ttl_seconds=3600,
    )
