# agentid-mcp (Python)

Drop-in middleware for Python MCP servers that verifies **AgentID** passports
and enforces tool-level authorization **locally**, before a tool handler runs.

## Install

Not yet published. From the repository root:

```bash
python3 -m venv .venv && source .venv/bin/activate
python -m pip install -e ./sdks/python -e ./middleware/mcp-python
```

For local development from this repo:

```bash
cd middleware/mcp-python
python -m venv .venv && source .venv/bin/activate
pip install -e ../../sdks/python -e ".[dev]"
pytest
```

## Usage

```python
from agentid_mcp import AgentIDMiddleware, ToolPolicy

middleware = AgentIDMiddleware(
    resolve_key=keyring.get,                       # issuer id -> Ed25519 public key
    audience="mcp://tools.acme.internal",
    policies={
        "sql_read": ToolPolicy(capability="tool:sql_read"),
        "sql_write": ToolPolicy(
            capability="tool:sql_write",
            require_human_approval=True,
        ),
    },
)

decision = middleware.authorize(
    tool="sql_read",
    headers={"X-Agent-Passport": passport_token},
)
if not decision.allowed:
    raise PermissionError(f"{decision.code}: {decision.error}")
```

Credentials are read from HTTP-style headers (`X-Agent-Passport`,
`X-Delegation-Chain`) or, when headers are unavailable, from the MCP request
`_meta` object under `agentid.passport` and `agentid.chain`.

## Guarding a handler

```python
@middleware.guard("sql_read")
def sql_read(payload, *, decision=None):
    return run_query(payload["q"])
```

The decorator authorizes before the handler runs and raises `PermissionError`
on denial.

## Behavior

- **Fail-closed**: any verification failure denies the call with a stable
  `ErrorCode` (see [SPEC.md §7](../../SPEC.md)).
- **Unknown tools** are denied unless a `default_policy` is configured.
- **Caveats** from the delegation chain are evaluated against trusted request
  context (`tool`, `region`, `calls`). The actual tool name is set by middleware.
- **Human approval** requires a server-owned `approve_request(subject, tool)`
  callback; a request field such as `human_approved` does not grant approval.
- **Region policies** require a server-supplied region and deny missing regions.
