"""Deterministic error codes for AgentID verification failures.

All verification failures are fail-closed and surface one of these codes so that
callers (and middleware) can react predictably without parsing free-form text.
"""

from __future__ import annotations

from enum import Enum


class ErrorCode(str, Enum):
    """Stable, machine-readable verification error codes (SPEC.md §7)."""

    MALFORMED = "AGENTID_MALFORMED"
    BAD_SIGNATURE = "AGENTID_BAD_SIGNATURE"
    EXPIRED = "AGENTID_EXPIRED"
    NOT_YET_VALID = "AGENTID_NOT_YET_VALID"
    AUDIENCE_MISMATCH = "AGENTID_AUDIENCE_MISMATCH"
    CHAIN_BROKEN = "AGENTID_CHAIN_BROKEN"
    ATTENUATION_VIOLATION = "AGENTID_ATTENUATION_VIOLATION"
    CAVEAT_UNSATISFIED = "AGENTID_CAVEAT_UNSATISFIED"
    CAPABILITY_DENIED = "AGENTID_CAPABILITY_DENIED"
    REVOKED = "AGENTID_REVOKED"
    REPLAY_DETECTED = "AGENTID_REPLAY_DETECTED"
    PROOF_OF_POSSESSION_REQUIRED = "AGENTID_PROOF_OF_POSSESSION_REQUIRED"
    PROOF_OF_POSSESSION_INVALID = "AGENTID_PROOF_OF_POSSESSION_INVALID"


class AgentIDError(Exception):
    """Raised when a passport or delegation chain fails verification.

    Attributes:
        code: A stable :class:`ErrorCode` value.
        detail: A short, non-sensitive human-readable explanation.
    """

    def __init__(self, code: ErrorCode, detail: str = "") -> None:
        self.code = code
        self.detail = detail
        super().__init__(f"{code.value}: {detail}" if detail else code.value)

    def to_dict(self) -> dict:
        """Return a JSON-serializable representation safe to return to callers."""
        return {"error": self.code.value, "detail": self.detail}
