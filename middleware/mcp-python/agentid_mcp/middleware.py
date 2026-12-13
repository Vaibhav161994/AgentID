"""Core middleware: verify passports and enforce tool-level policy."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Mapping, Optional

from agentid import (
    AgentIDError,
    ErrorCode,
    NonceStore,
    RevocationStore,
    VerificationResult,
    verify_request,
)

from .transport import extract_credentials

#: Maps an issuer id to its Ed25519 public key.
KeyResolver = Callable[[str], Any]
#: Trusted server callback that confirms approval for the verified subject and tool.
ApprovalResolver = Callable[[str, str], bool]
#: Receives one audit record per authorization decision.
AuditSink = Callable[["AuditRecord"], None]


@dataclass
class AuditRecord:
    """A single authorization decision, for the delegation audit trail (A7).

    Attributes:
        tool: The MCP tool that was requested.
        allowed: Whether the call was authorized.
        subject: Verified subject, when verification succeeded.
        capabilities: Effective capabilities, when verification succeeded.
        code: Denial code, when the call was denied.
        error: Human-readable denial detail, when the call was denied.
        now: Verification timestamp in seconds since the epoch.
    """

    tool: str
    allowed: bool
    subject: Optional[str] = None
    capabilities: list = field(default_factory=list)
    code: Optional[str] = None
    error: Optional[str] = None
    now: Optional[int] = None


@dataclass
class ToolPolicy:
    """Authorization policy for a single MCP tool.

    Attributes:
        capability: Capability the caller must hold, e.g. ``tool:sql_read``.
        require_human_approval: If True, approval must be supplied by the
            server through ``approve_request``; request context is not evidence.
        allowed_regions: Optional region allowlist; a region is required when set.
        require_proof_of_possession: If True, the caller must prove possession
            of the passport holder key (SPEC.md §9.2).
    """

    capability: str
    require_human_approval: bool = False
    allowed_regions: Optional[list] = None
    require_proof_of_possession: bool = False


@dataclass
class Decision:
    """The outcome of an authorization check."""

    allowed: bool
    subject: Optional[str] = None
    capabilities: list = field(default_factory=list)
    error: Optional[str] = None
    code: Optional[str] = None

    @classmethod
    def deny(cls, code: ErrorCode, detail: str) -> "Decision":
        return cls(allowed=False, error=detail, code=code.value)


class AgentIDMiddleware:
    """Verifies AgentID credentials and enforces per-tool policy locally.

    Args:
        resolve_key: Maps an issuer id to its Ed25519 public key.
        audience: This server's identity, checked against passport/hop ``aud``.
        policies: Mapping of tool name to :class:`ToolPolicy`.
        default_policy: Policy applied to tools not present in ``policies``.
            If None, unknown tools are denied.
        approve_request: Server-owned callback for human approval of a verified
            subject and tool. Return exactly True only after trusted validation.
        clock_skew: Allowed clock skew in seconds.
        ignore_unknown_caveats: If True, unknown caveat types are skipped.
        revocation_store: Optional local cache of revoked ids (SPEC.md §9).
        nonce_store: Optional replay guard; when set, every request must carry a
            fresh nonce in its context.
        proof_of_possession: Optional callback that returns True when the caller
            proves possession of the passport holder key.
        audit_sink: Optional callback invoked once per authorization decision.
    """

    def __init__(
        self,
        *,
        resolve_key: KeyResolver,
        audience: Optional[str] = None,
        policies: Optional[Dict[str, ToolPolicy]] = None,
        default_policy: Optional[ToolPolicy] = None,
        approve_request: Optional[ApprovalResolver] = None,
        clock_skew: int = 60,
        ignore_unknown_caveats: bool = False,
        revocation_store: Optional[RevocationStore] = None,
        nonce_store: Optional[NonceStore] = None,
        proof_of_possession: Optional[Callable[[str], bool]] = None,
        audit_sink: Optional[AuditSink] = None,
    ) -> None:
        self._resolve_key = resolve_key
        self._audience = audience
        self._policies = dict(policies or {})
        self._default_policy = default_policy
        self._approve_request = approve_request
        self._clock_skew = clock_skew
        self._ignore_unknown_caveats = ignore_unknown_caveats
        self._revocation_store = revocation_store
        self._nonce_store = nonce_store
        self._proof_of_possession = proof_of_possession
        self._audit_sink = audit_sink

    def _record(self, record: AuditRecord) -> None:
        if self._audit_sink is None:
            return
        try:
            self._audit_sink(record)
        except Exception:
            pass

    def _deny(self, tool: str, code: ErrorCode, detail: str, now: Optional[int]) -> Decision:
        self._record(AuditRecord(tool=tool, allowed=False, code=code.value, error=detail, now=now))
        return Decision.deny(code, detail)

    def authorize(
        self,
        *,
        tool: str,
        headers: Optional[Mapping[str, Any]] = None,
        meta: Optional[Mapping[str, Any]] = None,
        context: Optional[Mapping[str, Any]] = None,
        now: Optional[int] = None,
    ) -> Decision:
        """Authorize a tool call. Never raises; returns a :class:`Decision`."""
        policy = self._policies.get(tool, self._default_policy)
        if policy is None or not isinstance(policy, ToolPolicy) or not isinstance(policy.capability, str) or not policy.capability:
            return self._deny(tool, ErrorCode.CAPABILITY_DENIED, f"no policy for tool {tool!r}", now)

        credentials = extract_credentials(headers=headers, meta=meta)
        if not credentials.present:
            return self._deny(tool, ErrorCode.MALFORMED, "missing X-Agent-Passport", now)

        request_context: Dict[str, Any] = dict(context or {})
        request_context["tool"] = tool

        try:
            result: VerificationResult = verify_request(
                passport_token=credentials.passport,
                resolve_key=self._resolve_key,
                chain_header=credentials.chain,
                audience=self._audience,
                required_capability=policy.capability,
                request_context=request_context,
                now=now,
                clock_skew=self._clock_skew,
                ignore_unknown_caveats=self._ignore_unknown_caveats,
                revocation_store=self._revocation_store,
                nonce_store=self._nonce_store,
                require_proof_of_possession=policy.require_proof_of_possession,
                proof_of_possession=self._proof_of_possession,
            )
        except AgentIDError as exc:
            return self._deny(tool, exc.code, exc.detail, now)

        if policy.allowed_regions is not None:
            region = request_context.get("region")
            if not isinstance(region, str) or region not in policy.allowed_regions:
                return self._deny(
                    tool, ErrorCode.CAVEAT_UNSATISFIED, f"region {region!r} not permitted", now
                )

        if policy.require_human_approval:
            approved = False
            if self._approve_request is not None:
                try:
                    approved = self._approve_request(result.subject, tool) is True
                except Exception:
                    pass
            if not approved:
                return self._deny(
                    tool, ErrorCode.CAVEAT_UNSATISFIED, "human approval required for this tool", now
                )

        self._record(
            AuditRecord(
                tool=tool,
                allowed=True,
                subject=result.subject,
                capabilities=list(result.capabilities),
                now=now,
            )
        )
        return Decision(
            allowed=True,
            subject=result.subject,
            capabilities=result.capabilities,
        )

    def guard(self, tool: str):
        """Return a decorator that authorizes a tool handler before it runs.

        The decorated function receives the original arguments plus a
        ``decision`` keyword argument on success.
        """

        def decorator(func):
            def wrapper(*args, **kwargs):
                decision = self.authorize(
                    tool=tool,
                    headers=kwargs.pop("headers", None),
                    meta=kwargs.pop("meta", None),
                    context=kwargs.pop("context", None),
                )
                if not decision.allowed:
                    raise PermissionError(f"{decision.code}: {decision.error}")
                return func(*args, decision=decision, **kwargs)

            wrapper.__name__ = getattr(func, "__name__", "wrapped")
            wrapper.__doc__ = func.__doc__
            return wrapper

        return decorator
