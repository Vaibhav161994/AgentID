"""Run genuine MCP tool requests against the secured server over stdio."""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from mcp import Client, StdioServerParameters
from mcp.shared.exceptions import MCPError

from agentid import Caveat, DelegationChain, ErrorCode, Passport
from server import AUDIENCE, DELEGATE, ISSUER, SUBJECT


async def exercise(client: Client, issuer_key: Ed25519PrivateKey, delegate_key: Ed25519PrivateKey) -> None:
    full = Passport.issue(
        issuer=ISSUER,
        subject=SUBJECT,
        audience=AUDIENCE,
        capabilities=["tool:sql_read", "tool:sql_write"],
        private_key=issuer_key,
    )
    read_only = Passport.issue(
        issuer=ISSUER,
        subject=SUBJECT,
        audience=AUDIENCE,
        capabilities=["tool:sql_read"],
        private_key=issuer_key,
    )

    result = await client.call_tool(
        "sql_read", {"q": "select 1"}, meta={"agentid.passport": full.token}
    )
    assert not result.is_error and "rows for 'select 1'" in str(result.content), result
    print("ALLOWED sql_read: rows for 'select 1'")

    async def expect_denied(name: str, meta: dict[str, str], code: ErrorCode) -> None:
        try:
            result = await client.call_tool(name, {"q": "demo"}, meta=meta)
        except MCPError as exc:
            assert code.value in str(exc), exc
        else:
            assert result.is_error and code.value in str(result.content), result
        print(f"DENIED {name}: {code.value}")

    await expect_denied("sql_write", {"agentid.passport": read_only.token}, ErrorCode.CAPABILITY_DENIED)
    await expect_denied("sql_read", {}, ErrorCode.MALFORMED)
    await expect_denied("sql_read", {"agentid.passport": "invalid"}, ErrorCode.MALFORMED)

    chain = DelegationChain.start(
        parent=full,
        delegatee=DELEGATE,
        capabilities=["tool:sql_read"],
        private_key=delegate_key,
        caveats=[Caveat("tool_allowlist", ["sql_read"])],
    )
    meta = {"agentid.passport": full.token, "agentid.chain": chain.to_header()}
    result = await client.call_tool("sql_read", {"q": "select 2"}, meta=meta)
    assert not result.is_error and "rows for 'select 2'" in str(result.content), result
    print("ALLOWED delegated sql_read: rows for 'select 2'")
    await expect_denied("sql_write", meta, ErrorCode.CAVEAT_UNSATISFIED)


async def main() -> None:
    issuer_key = Ed25519PrivateKey.generate()
    delegate_key = Ed25519PrivateKey.generate()
    # The client supplies only the public issuer key; the server never receives
    # the private signing key or constructs the client's credentials.
    server_path = Path(__file__).resolve().with_name("server.py")
    public_key = issuer_key.public_key().public_bytes_raw().hex()
    parameters = StdioServerParameters(
        command=sys.executable,
        args=[str(server_path), public_key, delegate_key.public_key().public_bytes_raw().hex()],
    )
    async with Client(parameters) as client:
        await exercise(client, issuer_key, delegate_key)


if __name__ == "__main__":
    asyncio.run(main())
