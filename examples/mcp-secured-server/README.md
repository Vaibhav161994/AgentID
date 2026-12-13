<div align="center">

<img src="../../docs/assets/logo-mark.png" alt="AgentID" width="96">

# MCP Secured Server Demo

</div>

A real [official MCP Python SDK](https://github.com/modelcontextprotocol/python-sdk)
stdio server and client. The server's MCP request middleware calls
`AgentIDMiddleware.authorize` on each `tools/call`, using the actual tool name
and credentials in MCP request `_meta` (`agentid.passport`, `agentid.chain`).
A denied call produces an MCP error **before** the tool handler executes.

## Run

Requires Python 3.10+ (the MCP SDK requirement). From the repository root:

```bash
python3.12 -m venv examples/mcp-secured-server/.venv
examples/mcp-secured-server/.venv/bin/python -m pip install -e ./sdks/python -e ./middleware/mcp-python -e './examples/mcp-secured-server[test]'
examples/mcp-secured-server/.venv/bin/python examples/mcp-secured-server/client.py
examples/mcp-secured-server/.venv/bin/python -m pytest -q examples/mcp-secured-server/tests
```

The client starts the server as a subprocess over MCP stdio. It generates
short-lived signing keys, passes **public** keys to the server, and sends
real `tools/call` requests. Both registered tools use demo strings; there is
no database or network service.

| Request | Result |
| --- | --- |
| `sql_read` with valid `tool:sql_read` passport | Allowed |
| `sql_write` with read-only passport | Denied (`AGENTID_CAPABILITY_DENIED`) |
| `sql_read` without passport | Denied (`AGENTID_MALFORMED`) |
| Delegated `sql_read` with `tool_allowlist` caveat | Allowed |
| Delegated `sql_write` outside caveat | Denied (`AGENTID_CAVEAT_UNSATISFIED`) |
| Request with a revoked `jti` (v0.2) | Denied (`AGENTID_REVOKED`) |
| Reused `nonce` (v0.2) | Denied (`AGENTID_REPLAY_DETECTED`) |
| High-risk capability without proof-of-possession (v0.2) | Denied (`AGENTID_PROOF_OF_POSSESSION_REQUIRED`) |

This is a local integration example, **not production-ready**: the client
supplies the public keys to its own server subprocess. A deployed server must
obtain trusted issuer keys independently, secure its transport, and handle
credential lifecycle and operational policy separately. The v0.2 middleware
provides local-first revocation, nonce replay protection, optional
proof-of-possession, and an audit sink, but revocation-list distribution and
key discovery remain out of scope.
