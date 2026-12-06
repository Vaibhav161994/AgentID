"""Credential extraction from MCP transports (SPEC.md §6.1).

AgentID artifacts may arrive as HTTP-style headers or, when headers are not
available, inside the MCP request ``_meta`` object.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping, Optional

PASSPORT_HEADER = "x-agent-passport"
CHAIN_HEADER = "x-delegation-chain"
PASSPORT_META_KEY = "agentid.passport"
CHAIN_META_KEY = "agentid.chain"


@dataclass
class Credentials:
    """The AgentID artifacts presented with a request."""

    passport: Optional[str] = None
    chain: Optional[str] = None

    @property
    def present(self) -> bool:
        return self.passport is not None


def _get_header(headers: Mapping[str, Any], name: str) -> Optional[str]:
    """Case-insensitive header lookup that tolerates dict-like mappings."""
    if name in headers:
        return headers[name]
    lowered = name.lower()
    for key, value in headers.items():
        if isinstance(key, str) and key.lower() == lowered:
            return value
    return None


def extract_credentials(
    *,
    headers: Optional[Mapping[str, Any]] = None,
    meta: Optional[Mapping[str, Any]] = None,
) -> Credentials:
    """Extract AgentID credentials from headers and/or MCP ``_meta``.

    Headers take precedence over ``_meta`` when both are present.
    """
    passport: Optional[str] = None
    chain: Optional[str] = None

    if headers:
        passport = _get_header(headers, PASSPORT_HEADER)
        chain = _get_header(headers, CHAIN_HEADER)

    if meta:
        if passport is None:
            passport = meta.get(PASSPORT_META_KEY)
        if chain is None:
            chain = meta.get(CHAIN_META_KEY)

    return Credentials(passport=passport, chain=chain)
