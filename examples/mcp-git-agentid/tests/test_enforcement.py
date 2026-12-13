"""Enforcement tests: real keys, real SDK verification, no subprocess required."""

from __future__ import annotations

import shutil
import sys
import uuid
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from enforcement import AgentIDEnforcementPoint

ISSUER = "did:agentid:org:acme"
ORCHESTRATOR = "did:agentid:agent:orchestrator-01"
DELEGATEE = "did:agentid:agent:reviewer-subagent"
AUDIENCE = "mcp://git.acme.internal"
CAPABILITY = "tool:git_diff"
ROOT_CAPABILITIES = [
    "tool:git_diff",
    "tool:git_status",
    "tool:git_log",
    "tool:git_commit",
]


def _decode(token: str) -> dict:
    """Decode a compact JWS payload, or the last hop of a chain header."""
    import base64
    import json

    def b64(value: str) -> bytes:
        return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))

    if not token.startswith("eyJ"):
        token = json.loads(b64(token))[-1]
    return json.loads(b64(token.split(".")[1]))


@pytest.fixture
def enforcement() -> AgentIDEnforcementPoint:
    return AgentIDEnforcementPoint(
        issuer=ISSUER,
        orchestrator=ORCHESTRATOR,
        delegatee=DELEGATEE,
        audience=AUDIENCE,
        issuer_key=Ed25519PrivateKey.generate(),
        delegate_key=Ed25519PrivateKey.generate(),
    )


def mint(enforcement: AgentIDEnforcementPoint):
    return enforcement.mint_hop(
        capabilities=[CAPABILITY],
        allowed_tools=["git_diff"],
        nonce=str(uuid.uuid4()),
        ttl_seconds=60,
    )


def test_allowed_tool_passes(enforcement):
    hop = mint(enforcement)
    decision = enforcement.evaluate(
        hop, "git_diff", {"repo_path": "/tmp/x", "target": "HEAD~1"}, required_capability=CAPABILITY
    )
    assert decision.allowed
    assert decision.code == "AGENTID_VERIFIED"


def test_tool_outside_allowlist_is_denied(enforcement):
    hop = mint(enforcement)
    decision = enforcement.evaluate(
        hop, "git_commit", {"repo_path": "/tmp/x", "message": "nope"}, required_capability=CAPABILITY
    )
    assert not decision.allowed
    assert decision.code == "AGENTID_CAVEAT_UNSATISFIED"


def test_replayed_nonce_is_denied(enforcement):
    hop = mint(enforcement)
    args = {"repo_path": "/tmp/x", "target": "HEAD~1"}
    assert enforcement.evaluate(hop, "git_diff", args, required_capability=CAPABILITY).allowed
    replay = enforcement.evaluate(hop, "git_diff", args, required_capability=CAPABILITY)
    assert not replay.allowed
    assert replay.code == "AGENTID_REPLAY_DETECTED"


def test_revoked_hop_is_denied(enforcement):
    hop = mint(enforcement)
    enforcement.revoke(hop.hop_jti)
    decision = enforcement.evaluate(
        hop, "git_diff", {"repo_path": "/tmp/x", "target": "HEAD~1"}, required_capability=CAPABILITY
    )
    assert not decision.allowed
    assert decision.code == "AGENTID_REVOKED"


def test_missing_capability_is_denied(enforcement):
    hop = mint(enforcement)
    decision = enforcement.evaluate(
        hop,
        "git_diff",
        {"repo_path": "/tmp/x", "target": "HEAD~1"},
        required_capability="tool:git_commit",
    )
    assert not decision.allowed
    assert decision.code == "AGENTID_CAPABILITY_DENIED"


def test_root_passport_is_broader_than_hop(enforcement):
    """The root passport must carry more authority than the hop it delegates."""
    hop = enforcement.mint_hop(
        capabilities=[CAPABILITY],
        allowed_tools=["git_diff"],
        nonce=str(uuid.uuid4()),
        ttl_seconds=60,
        root_capabilities=ROOT_CAPABILITIES,
    )
    root = _decode(hop.passport_token)
    delegated = _decode(hop.chain_header)

    assert set(root["cap"]) == set(ROOT_CAPABILITIES)
    assert delegated["cap"] == [CAPABILITY]
    assert set(delegated["cap"]) < set(root["cap"])


def test_undelegated_root_capability_is_denied(enforcement):
    """A capability the root holds but did not delegate is unreachable for the hop."""
    hop = enforcement.mint_hop(
        capabilities=[CAPABILITY],
        allowed_tools=["git_diff"],
        nonce=str(uuid.uuid4()),
        ttl_seconds=60,
        root_capabilities=ROOT_CAPABILITIES,
    )
    decision = enforcement.evaluate(
        hop,
        "git_commit",
        {"repo_path": "/tmp/x", "message": "nope"},
        required_capability="tool:git_commit",
    )
    assert not decision.allowed
    assert decision.code in {"AGENTID_CAPABILITY_DENIED", "AGENTID_CAVEAT_UNSATISFIED"}


def _server_available() -> bool:
    """Whether the reference git MCP server can actually be launched here.

    A static ``find_spec`` check is not enough: ``server_parameters()`` may
    launch a different interpreter than the one running the tests, so probe
    the real command instead.
    """
    import subprocess

    from demo import server_parameters

    params = server_parameters()
    command = shutil.which(params.command) or params.command
    try:
        probe = subprocess.run(
            [command, *params.args, "--help"],
            capture_output=True,
            timeout=60,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return probe.returncode == 0


@pytest.mark.skipif(not _server_available(), reason="mcp-server-git is not installed")
def test_real_server_allows_scoped_diff():
    """End-to-end: the enforcement point forwards an allowed call to the real server."""
    import asyncio

    from demo import REPO_PATH, run_demo

    if not Path(REPO_PATH).is_dir():
        pytest.skip("demo repo not set up; run setup_demo_repo.sh")
    asyncio.run(run_demo())
