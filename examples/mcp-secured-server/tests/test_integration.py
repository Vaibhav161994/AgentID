"""Exercise actual MCP tool requests over the SDK's in-process transport."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from mcp import Client
from mcp.shared.exceptions import MCPError

from agentid import Caveat, DelegationChain, ErrorCode, Passport

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from server import AUDIENCE, DELEGATE, ISSUER, SUBJECT, create_server


@pytest.fixture
def identity():
    issuer = Ed25519PrivateKey.generate()
    delegator = Ed25519PrivateKey.generate()
    server = create_server(issuer.public_key(), delegator.public_key())

    def passport(capabilities):
        return Passport.issue(
            issuer=ISSUER,
            subject=SUBJECT,
            audience=AUDIENCE,
            capabilities=capabilities,
            private_key=issuer,
        )

    return server, passport, delegator


async def denied(client, tool, meta, code):
    with pytest.raises(MCPError, match=code.value):
        await client.call_tool(tool, {"q": "demo"}, meta=meta)


@pytest.mark.asyncio
async def test_allow_and_deny_real_tool_calls(identity):
    server, passport, _ = identity
    read_only = passport(["tool:sql_read"])
    async with Client(server) as client:
        listed = await client.list_tools()
        assert {tool.name for tool in listed.tools} == {"sql_read", "sql_write"}
        result = await client.call_tool(
            "sql_read", {"q": "select 1"}, meta={"agentid.passport": read_only.token}
        )
        assert not result.is_error
        assert "rows for 'select 1'" in str(result.content)
        await denied(client, "sql_write", {"agentid.passport": read_only.token}, ErrorCode.CAPABILITY_DENIED)
        await denied(client, "sql_read", {}, ErrorCode.MALFORMED)
        await denied(client, "sql_read", {"agentid.passport": "invalid"}, ErrorCode.MALFORMED)


@pytest.mark.asyncio
async def test_delegation_caveat_uses_actual_tool_name(identity):
    server, passport, delegator = identity
    full = passport(["tool:sql_read", "tool:sql_write"])
    chain = DelegationChain.start(
        parent=full,
        delegatee=DELEGATE,
        capabilities=["tool:sql_read"],
        private_key=delegator,
        caveats=[Caveat("tool_allowlist", ["sql_read"])],
    )
    meta = {"agentid.passport": full.token, "agentid.chain": chain.to_header()}
    async with Client(server) as client:
        result = await client.call_tool("sql_read", {"q": "select 2"}, meta=meta)
        assert not result.is_error
        assert "rows for 'select 2'" in str(result.content)
        await denied(client, "sql_write", meta, ErrorCode.CAVEAT_UNSATISFIED)
        await denied(client, "sql_write", {**meta, "tool": "sql_read"}, ErrorCode.CAVEAT_UNSATISFIED)
