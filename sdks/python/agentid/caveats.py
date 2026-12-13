"""Caveat evaluation (SPEC.md §5.3).

Caveats are additive predicates. Unknown caveat types fail closed unless the
verifier is explicitly configured to ignore them.
"""

from __future__ import annotations

from typing import Any, Dict, Iterable, Optional

from .chain import Caveat
from .errors import AgentIDError, ErrorCode

#: Caveat types understood by this implementation.
KNOWN_CAVEAT_TYPES = frozenset(
    {
        "tool_allowlist",
        "max_calls",
        "time_window",
        "region",
        # v2: argument-level attenuation (bind the call, not just the tool name).
        "allowed_tables",
        "max_rows",
        "record_scope",
        # v2: egress / data-class restriction (block exfiltration via another tool).
        "data_class",
        "egress_allow",
        # v2: replay protection (per-request nonce).
        "nonce",
    }
)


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

        elif caveat.type == "allowed_tables":
            _evaluate_allowed_tables(caveat.value, ctx)

        elif caveat.type == "max_rows":
            _evaluate_max_rows(caveat.value, ctx)

        elif caveat.type == "record_scope":
            _evaluate_record_scope(caveat.value, ctx)

        elif caveat.type == "data_class":
            _evaluate_data_class(caveat.value, ctx)

        elif caveat.type == "egress_allow":
            _evaluate_egress_allow(caveat.value, ctx)

        elif caveat.type == "nonce":
            _evaluate_nonce(caveat.value, ctx)


def _evaluate_allowed_tables(value: Any, ctx: Dict[str, Any]) -> None:
    """Bind a read to a set of tables (SPEC.md §5.3, argument-level).

    The request must declare the tables it touches in ``ctx["tables"]``; every
    requested table must be in the allowlist. A request that touches no declared
    tables fails closed, so a caller cannot omit the binding.
    """
    if not isinstance(value, list) or not value or any(not _nonempty_string(t) for t in value):
        raise AgentIDError(ErrorCode.CAVEAT_UNSATISFIED, "invalid allowed_tables")
    requested = ctx.get("tables")
    if not isinstance(requested, list) or not requested or any(
        not _nonempty_string(t) for t in requested
    ):
        raise AgentIDError(
            ErrorCode.CAVEAT_UNSATISFIED, "request does not declare tables it touches"
        )
    allowed = set(value)
    for table in requested:
        if table not in allowed:
            raise AgentIDError(
                ErrorCode.CAVEAT_UNSATISFIED, f"table {table!r} not in allowed_tables"
            )


def _evaluate_max_rows(value: Any, ctx: Dict[str, Any]) -> None:
    """Cap the number of rows a read may return (SPEC.md §5.3)."""
    if not _nonnegative_integer(value) or value == 0:
        raise AgentIDError(ErrorCode.CAVEAT_UNSATISFIED, "invalid max_rows")
    requested = ctx.get("rows")
    if not _nonnegative_integer(requested):
        raise AgentIDError(ErrorCode.CAVEAT_UNSATISFIED, "request does not declare a row count")
    if requested > value:
        raise AgentIDError(
            ErrorCode.CAVEAT_UNSATISFIED, f"requested {requested} rows exceeds max_rows {value}"
        )


def _evaluate_record_scope(value: Any, ctx: Dict[str, Any]) -> None:
    """Bind a read to a record scope, e.g. a single customer id (SPEC.md §5.3).

    ``value`` is a mapping of scope key to allowed value(s). The request must
    declare each scope key in ``ctx["scope"]`` with a matching value.
    """
    if not isinstance(value, dict) or not value:
        raise AgentIDError(ErrorCode.CAVEAT_UNSATISFIED, "invalid record_scope")
    scope = ctx.get("scope")
    if not isinstance(scope, dict):
        raise AgentIDError(ErrorCode.CAVEAT_UNSATISFIED, "request does not declare a record scope")
    for key, allowed in value.items():
        if not _nonempty_string(key):
            raise AgentIDError(ErrorCode.CAVEAT_UNSATISFIED, "invalid record_scope key")
        allowed_values = allowed if isinstance(allowed, list) else [allowed]
        if not allowed_values or any(not _nonempty_string(a) for a in allowed_values):
            raise AgentIDError(ErrorCode.CAVEAT_UNSATISFIED, "invalid record_scope value")
        actual = scope.get(key)
        if not _nonempty_string(actual) or actual not in allowed_values:
            raise AgentIDError(
                ErrorCode.CAVEAT_UNSATISFIED, f"record scope {key!r} out of bounds"
            )


def _evaluate_data_class(value: Any, ctx: Dict[str, Any]) -> None:
    """Restrict the data classes a capability may return (SPEC.md §5.3).

    The request declares the data classes it will emit in ``ctx["data_classes"]``;
    every emitted class must be permitted. This blocks an authorized read from
    being exfiltrated through a tool that emits a disallowed class.
    """
    if not isinstance(value, list) or not value or any(not _nonempty_string(d) for d in value):
        raise AgentIDError(ErrorCode.CAVEAT_UNSATISFIED, "invalid data_class")
    emitted = ctx.get("data_classes")
    if not isinstance(emitted, list) or not emitted or any(
        not _nonempty_string(d) for d in emitted
    ):
        raise AgentIDError(
            ErrorCode.CAVEAT_UNSATISFIED, "request does not declare emitted data classes"
        )
    permitted = set(value)
    for data_class in emitted:
        if data_class not in permitted:
            raise AgentIDError(
                ErrorCode.CAVEAT_UNSATISFIED, f"data class {data_class!r} not permitted"
            )


def _evaluate_egress_allow(value: Any, ctx: Dict[str, Any]) -> None:
    """Restrict where a capability's results may flow (SPEC.md §5.3).

    ``value`` is the set of permitted egress destinations. The request declares
    its destination in ``ctx["destination"]``; a destination outside the set is
    denied, so a read cannot be piped into an unauthorized sink.
    """
    if not isinstance(value, list) or not value or any(not _nonempty_string(d) for d in value):
        raise AgentIDError(ErrorCode.CAVEAT_UNSATISFIED, "invalid egress_allow")
    destination = ctx.get("destination")
    if not _nonempty_string(destination):
        raise AgentIDError(
            ErrorCode.CAVEAT_UNSATISFIED, "request does not declare an egress destination"
        )
    if destination not in set(value):
        raise AgentIDError(
            ErrorCode.CAVEAT_UNSATISFIED, f"egress destination {destination!r} not permitted"
        )


def _evaluate_nonce(value: Any, ctx: Dict[str, Any]) -> None:
    """Require a per-request nonce and reject a replay (SPEC.md §5.3).

    The caveat carries the expected nonce; the request must present the same
    nonce in ``ctx["nonce"]``. Replay detection across requests is enforced by
    :class:`agentid.revocation.NonceStore`, which the verifier consults.
    """
    if not _nonempty_string(value):
        raise AgentIDError(ErrorCode.CAVEAT_UNSATISFIED, "invalid nonce caveat")
    presented = ctx.get("nonce")
    if not _nonempty_string(presented) or presented != value:
        raise AgentIDError(ErrorCode.CAVEAT_UNSATISFIED, "nonce mismatch")


def _nonempty_string(value: Any) -> bool:
    return isinstance(value, str) and bool(value)


def _nonnegative_integer(value: Any) -> bool:
    return type(value) is int and value >= 0
