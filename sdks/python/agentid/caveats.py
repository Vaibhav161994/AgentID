"""Caveat evaluation (SPEC.md §5.3).

Caveats are additive predicates. Unknown caveat types fail closed unless the
verifier is explicitly configured to ignore them.
"""

from __future__ import annotations

from typing import Any, Dict, Iterable, Optional

from .chain import Caveat
from .errors import AgentIDError, ErrorCode

#: Caveat types understood by this implementation.
KNOWN_CAVEAT_TYPES = frozenset({"tool_allowlist", "max_calls", "time_window", "region"})


def evaluate_caveats(
    caveats: Iterable[Caveat],
    *,
    request: Optional[Dict[str, Any]] = None,
    now: Optional[int] = None,
    ignore_unknown: bool = False,
) -> None:
    """Evaluate every caveat against the request context.

    Args:
        caveats: Caveats accumulated across the delegation chain.
        request: Request context, e.g. ``{"tool": "sql_read", "region": "us-east-1"}``.
        now: Optional current time override (for tests).
        ignore_unknown: If True, unknown caveat types are skipped instead of
            failing closed. Defaults to False per SPEC.md §5.3.

    Raises:
        AgentIDError: with ``CAVEAT_UNSATISFIED`` if any predicate fails.
    """
    import time

    ctx = {} if request is None else request
    current = int(time.time() if now is None else now)

    for caveat in caveats:
        if caveat.type not in KNOWN_CAVEAT_TYPES:
            if ignore_unknown:
                continue
            raise AgentIDError(
                ErrorCode.CAVEAT_UNSATISFIED, f"unknown caveat type: {caveat.type!r}"
            )

        if caveat.type == "tool_allowlist":
            allowed = caveat.value
            if not isinstance(allowed, list) or any(not _nonempty_string(v) for v in allowed):
                raise AgentIDError(ErrorCode.CAVEAT_UNSATISFIED, "invalid tool allowlist")
            tool = ctx.get("tool")
            if not _nonempty_string(tool) or tool not in allowed:
                raise AgentIDError(
                    ErrorCode.CAVEAT_UNSATISFIED, f"tool {tool!r} not in allowlist"
                )

        elif caveat.type == "max_calls":
            limit = caveat.value
            used = ctx.get("calls")
            if not _nonnegative_integer(limit) or limit == 0:
                raise AgentIDError(ErrorCode.CAVEAT_UNSATISFIED, "invalid call budget")
            if not _nonnegative_integer(used) or used >= limit:
                raise AgentIDError(
                    ErrorCode.CAVEAT_UNSATISFIED, f"call budget {limit} exhausted or unavailable"
                )

        elif caveat.type == "time_window":
            window = caveat.value
            if (
                not isinstance(window, dict)
                or set(window) != {"start", "end"}
                or not _nonnegative_integer(window["start"])
                or not _nonnegative_integer(window["end"])
                or window["start"] > window["end"]
            ):
                raise AgentIDError(ErrorCode.CAVEAT_UNSATISFIED, "invalid time window")
            if not (window["start"] <= current <= window["end"]):
                raise AgentIDError(ErrorCode.CAVEAT_UNSATISFIED, "outside permitted time window")

        elif caveat.type == "region":
            required = caveat.value
            actual = ctx.get("region")
            if not _nonempty_string(required) or not _nonempty_string(actual) or actual != required:
                raise AgentIDError(
                    ErrorCode.CAVEAT_UNSATISFIED, f"region {actual!r} != required {required!r}"
                )


def _nonempty_string(value: Any) -> bool:
    return isinstance(value, str) and bool(value)


def _nonnegative_integer(value: Any) -> bool:
    return type(value) is int and value >= 0
