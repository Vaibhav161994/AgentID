"""Run AgentID-enforced calls against the unmodified ``mcp-server-git``.

The reference server is spawned as a real subprocess over MCP stdio. Every call
is checked by :class:`enforcement.AgentIDEnforcementPoint` first; a denied call
is printed and never forwarded to the server.
"""

from __future__ import annotations

import asyncio
import base64
import json
import os
import shutil
import sys
import uuid
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from enforcement import AgentIDEnforcementPoint

REPO_PATH = "/tmp/agentid-demo/demo-repo"

ISSUER = "did:agentid:org:acme"
ORCHESTRATOR = "did:agentid:agent:orchestrator-01"
DELEGATEE = "did:agentid:agent:reviewer-subagent"
AUDIENCE = "mcp://git.acme.internal"

CAPABILITY = "tool:git_diff"

# What the orchestrator itself holds. Deliberately broader than CAPABILITY so
# the delegated hop is visibly narrower than the passport it descends from.
ROOT_CAPABILITIES = [
    "tool:git_diff",
    "tool:git_status",
    "tool:git_log",
    "tool:git_commit",
]

# Seconds to pause between steps so a recording is readable. Set
# AGENTID_DEMO_PAUSE=0 (or leave unset) for a fast, non-interactive run.
PAUSE = float(os.environ.get("AGENTID_DEMO_PAUSE", "0"))


async def _pause() -> None:
    if PAUSE > 0:
        await asyncio.sleep(PAUSE)


def server_parameters() -> StdioServerParameters:
    """Launch the reference server, confined to the demo repo.

    Prefers ``uvx mcp-server-git``; falls back to the installed module so the
    demo runs without ``uv``.
    """
    args = ["mcp-server-git", "--repository", REPO_PATH]
    if shutil.which("uvx"):
        return StdioServerParameters(command="uvx", args=args)
    return StdioServerParameters(command=sys.executable, args=["-m", "mcp_server_git", *args[1:]])


def _claims(token: str) -> dict:
    """Decode a compact JWS payload without verifying it (display only)."""
    payload = token.split(".")[1]
    padded = payload + "=" * (-len(payload) % 4)
    return json.loads(base64.urlsafe_b64decode(padded))


def print_credential_summary(hop) -> None:
    """Print the signed claims so viewers can see what was narrowed.

    The root passport carries the broad scope; the delegated hop carries only
    the narrowed capability plus its caveats. This is the attenuation the demo
    is about, shown in ~10 lines instead of raw JSON.
    """
    passport = _claims(hop.passport_token)
    header = hop.chain_header + "=" * (-len(hop.chain_header) % 4)
    tokens = json.loads(base64.urlsafe_b64decode(header))
    leaf = _claims(tokens[-1])

    print("\nSigned credentials (decoded claims):")
    print(f"  passport  iss={passport['iss']}  sub={passport['sub']}")
    print(f"            aud={passport['aud']}  cap={passport['cap']}")
    print(f"  hop 1     iss={leaf['iss']}  sub={leaf['sub']}")
    print(f"            cap={leaf['cap']}  cav={[c['type'] for c in leaf['cav']]}")
    print(f"            nonce={hop.nonce[:8]}...  exp={leaf['exp']}")
    print("  -> authority narrows from the passport to the hop; the enforcement point checks the hop.")


async def run_demo() -> None:
    print("AgentID enforcement point in front of the unmodified mcp-server-git reference server")
    print(f"Delegated capability: {CAPABILITY}  |  allowed tools: ['git_diff']")
    await _pause()

    enforcement = AgentIDEnforcementPoint(
        issuer=ISSUER,
        orchestrator=ORCHESTRATOR,
        delegatee=DELEGATEE,
        audience=AUDIENCE,
        issuer_key=Ed25519PrivateKey.generate(),
        delegate_key=Ed25519PrivateKey.generate(),
    )

    hop = enforcement.mint_hop(
        capabilities=[CAPABILITY],
        allowed_tools=["git_diff"],
        nonce=str(uuid.uuid4()),
        ttl_seconds=60,
        root_capabilities=list(ROOT_CAPABILITIES),
    )

    print_credential_summary(hop)
    await _pause()

    async with stdio_client(server_parameters()) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()

            async def attempt(label: str, context: str, tool: str, args: dict) -> None:
                await _pause()
                print(f"\n--- {label} ---")
                print(f"    {context}")
                decision = enforcement.evaluate(hop, tool, args, required_capability=CAPABILITY)
                if not decision.allowed:
                    print(f"BLOCKED [{decision.code}]: {decision.detail}")
                    return
                result = await session.call_tool(tool, args)
                text = "".join(
                    part.text for part in result.content if getattr(part, "type", "") == "text"
                )
                print(f"ALLOWED [{decision.code}]: {text.strip() or result.content}")

            await attempt(
                "1. Out-of-scope tool",
                "Sub-agent attempts git_commit, but its hop only delegates ['git_diff'].",
                "git_commit",
                {"repo_path": REPO_PATH, "message": "should never happen"},
            )
            await attempt(
                "2. Legitimate scoped diff",
                "Sub-agent calls git_diff within its delegated scope; forwarded to the server.",
                "git_diff",
                {"repo_path": REPO_PATH, "target": "HEAD~1"},
            )
            await attempt(
                "3. Replay of the same hop nonce",
                "The same hop is presented twice; the nonce was already used.",
                "git_diff",
                {"repo_path": REPO_PATH, "target": "HEAD~1"},
            )

            enforcement.revoke(hop.hop_jti)
            await attempt(
                "4. Revoked hop",
                "The hop's jti is revoked; the credential stops working immediately.",
                "git_diff",
                {"repo_path": REPO_PATH, "target": "HEAD~1"},
            )


if __name__ == "__main__":
    if not Path(REPO_PATH).is_dir():
        raise SystemExit(f"Demo repo missing at {REPO_PATH}. Run ./setup_demo_repo.sh first.")
    asyncio.run(run_demo())
