"""Drop-in MCP middleware for AgentID passport verification and tool authorization.

The middleware is transport-agnostic: it extracts the AgentID artifacts from
either HTTP-style headers or MCP request ``_meta``, verifies them locally, and
enforces a per-tool capability policy before the tool handler runs.

Example::

    from agentid_mcp import AgentIDMiddleware, ToolPolicy

    middleware = AgentIDMiddleware(
        resolve_key=keyring.get,
        audience="mcp://tools.acme.internal",
        policies={
            "sql_read": ToolPolicy(capability="tool:sql_read"),
            "sql_write": ToolPolicy(capability="tool:sql_write", require_human_approval=True),
        },
    )

    decision = middleware.authorize(tool="sql_read", meta=request_meta)
    if not decision.allowed:
        raise PermissionError(decision.error)
"""

from .middleware import AgentIDMiddleware, AuditRecord, Decision, ToolPolicy
from .transport import extract_credentials

__version__ = "0.2.0a1"

__all__ = [
    "AgentIDMiddleware",
    "AuditRecord",
    "Decision",
    "ToolPolicy",
    "extract_credentials",
    "__version__",
]
