"""Real MCP stdio server with per-tool AgentID authorization.

The official MCP SDK handles protocol framing and dispatch. Its request
middleware checks the *actual* tools/call name and request _meta before a
handler can execute. Credentials and keys are demo-only and process-local.
"""

from __future__ import annotations

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from mcp.server import MCPServer
from mcp.shared.exceptions import MCPError

from agentid_mcp import AgentIDMiddleware, ToolPolicy

AUDIENCE = "mcp://tools.acme.internal"
ISSUER = "did:agentid:org:acme"
SUBJECT = "did:agentid:agent:orchestrator-01"
DELEGATE = "did:agentid:agent:worker-01"


def create_server(issuer_key: Ed25519PublicKey, delegate_key: Ed25519PublicKey) -> MCPServer:
    middleware = AgentIDMiddleware(
        resolve_key={ISSUER: issuer_key, SUBJECT: delegate_key}.get,
        audience=AUDIENCE,
        policies={
            "sql_read": ToolPolicy(capability="tool:sql_read"),
            "sql_write": ToolPolicy(capability="tool:sql_write"),
        },
    )

    async def authorize_tool(ctx, call_next):
        if ctx.method == "tools/call":
            params = ctx.params or {}
            name = params.get("name")
            if not isinstance(name, str):
                raise MCPError(-32602, "Invalid tool name")
            decision = middleware.authorize(tool=name, meta=ctx.meta)
            if not decision.allowed:
                raise MCPError(-32000, f"{decision.code}: {decision.error}")
        return await call_next(ctx)

    server = MCPServer("AgentID secured tools", middleware=[authorize_tool])

    @server.tool()
    def sql_read(q: str) -> str:
        """Return demo rows for a read-only query."""
        return f"rows for {q!r}"

    @server.tool()
    def sql_write(q: str) -> str:
        """Pretend to write a row (no real database is used)."""
        return f"wrote {q!r}"

    return server


if __name__ == "__main__":
    import sys

    if len(sys.argv) != 3:
        raise SystemExit("Usage: server.py <issuer-public-key-hex> <delegator-public-key-hex>")
    create_server(
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(sys.argv[1])),
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(sys.argv[2])),
    ).run(transport="stdio")
