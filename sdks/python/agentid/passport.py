"""Agent Passport: signed identity documents for agents (SPEC.md §4)."""

from __future__ import annotations

import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Union

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from .crypto import decode_jws_unverified, sign_jws, thumbprint, verify_jws
from .errors import AgentIDError, ErrorCode

REQUIRED_CLAIMS = ("iss", "sub", "aud", "iat", "exp", "jti", "cap", "cnf")


def _as_audience_list(aud: Union[str, List[str]]) -> List[str]:
    return [aud] if isinstance(aud, str) else list(aud)


def _nonempty_string(value: Any) -> bool:
    return isinstance(value, str) and bool(value)


def _audience_valid(value: Any) -> bool:
    return _nonempty_string(value) or (
        isinstance(value, list) and bool(value) and all(_nonempty_string(a) for a in value)
    )


def _timestamp_valid(value: Any) -> bool:
    return type(value) is int


def _claims_object(claims: Any, required: tuple, kind: str) -> None:
    if not isinstance(claims, dict):
        raise AgentIDError(ErrorCode.MALFORMED, f"{kind} claims must be an object")
    missing = [c for c in required if c not in claims]
    if missing:
        raise AgentIDError(ErrorCode.MALFORMED, f"{kind} missing claims: {', '.join(missing)}")


def _common_claims_valid(claims: Dict[str, Any]) -> bool:
    return (
        all(_nonempty_string(claims[c]) for c in ("iss", "sub", "jti"))
        and _audience_valid(claims["aud"])
        and isinstance(claims["cap"], list)
        and all(_nonempty_string(cap) for cap in claims["cap"])
        and _timestamp_valid(claims["iat"])
        and _timestamp_valid(claims["exp"])
        and claims["exp"] > claims["iat"]
    )


@dataclass
class Passport:
    """An Agent Passport: a signed, self-contained identity document.

    Use :meth:`issue` to create and sign one, and :meth:`verify` to validate a
    token received from a peer.
    """

    iss: str
    sub: str
    aud: Union[str, List[str]]
    cap: List[str]
    iat: int
    exp: int
    jti: str
    cnf: Dict[str, str]
    ctx: Optional[Dict[str, Any]] = None
    nbf: Optional[int] = None
    parent_jti: Optional[str] = None
    token: Optional[str] = field(default=None, repr=False)

    # -- construction -----------------------------------------------------

    @classmethod
    def issue(
        cls,
        *,
        issuer: str,
        subject: str,
        audience: Union[str, List[str]],
        capabilities: List[str],
        private_key: Ed25519PrivateKey,
        ttl_seconds: int = 3600,
        context: Optional[Dict[str, Any]] = None,
        parent_jti: Optional[str] = None,
        not_before: Optional[int] = None,
        jti: Optional[str] = None,
        now: Optional[int] = None,
    ) -> "Passport":
        """Create and sign a new passport.

        Args:
            issuer: ``iss`` value, e.g. ``did:agentid:org:acme``.
            subject: ``sub`` value identifying the agent.
            audience: Intended verifier(s).
            capabilities: Granted capabilities; sorted and de-duplicated.
            private_key: The issuer's Ed25519 private key.
            ttl_seconds: Lifetime in seconds from ``now``.
            context: Optional execution context binding.
            parent_jti: ``jti`` of the passport this was delegated from.
            not_before: Optional ``nbf`` timestamp.
            jti: Optional explicit token id (defaults to a UUIDv4).
            now: Optional current time override (for tests).
        """
        issued_at = int(time.time() if now is None else now)
        passport = cls(
            iss=issuer,
            sub=subject,
            aud=audience,
            cap=sorted(set(capabilities)),
            iat=issued_at,
            exp=issued_at + int(ttl_seconds),
            jti=jti or str(uuid.uuid4()),
            cnf={"jkt": thumbprint(private_key.public_key())},
            ctx=context,
            nbf=not_before,
            parent_jti=parent_jti,
        )
        passport.token = sign_jws(passport.to_claims(), private_key)
        return passport

    # -- serialization ----------------------------------------------------

    def to_claims(self) -> Dict[str, Any]:
        """Return the JWT claim set, omitting unset optional claims."""
        claims: Dict[str, Any] = {
            "iss": self.iss,
            "sub": self.sub,
            "aud": self.aud,
            "iat": self.iat,
            "exp": self.exp,
            "jti": self.jti,
            "cap": self.cap,
            "cnf": self.cnf,
        }
        if self.ctx is not None:
            claims["ctx"] = self.ctx
        if self.nbf is not None:
            claims["nbf"] = self.nbf
        if self.parent_jti is not None:
            claims["parent_jti"] = self.parent_jti
        return claims

    @classmethod
    def from_claims(cls, claims: Dict[str, Any], token: Optional[str] = None) -> "Passport":
        """Build a passport from a decoded claim set, validating required fields."""
        _claims_object(claims, REQUIRED_CLAIMS, "passport")
        cnf = claims["cnf"]
        if (
            not _common_claims_valid(claims)
            or not isinstance(cnf, dict)
            or not isinstance(cnf.get("jkt"), str)
            or len(cnf["jkt"]) != 43
            or any(
                c not in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
                for c in cnf["jkt"]
            )
            or ("nbf" in claims and not _timestamp_valid(claims["nbf"]))
            or ("parent_jti" in claims and not _nonempty_string(claims["parent_jti"]))
            or ("ctx" in claims and not isinstance(claims["ctx"], dict))
        ):
            raise AgentIDError(ErrorCode.MALFORMED, "invalid passport claims")
        return cls(
            iss=claims["iss"],
            sub=claims["sub"],
            aud=claims["aud"],
            cap=list(claims["cap"]),
            iat=claims["iat"],
            exp=claims["exp"],
            jti=claims["jti"],
            cnf=dict(claims["cnf"]),
            ctx=claims.get("ctx"),
            nbf=claims.get("nbf"),
            parent_jti=claims.get("parent_jti"),
            token=token,
        )

    # -- verification -----------------------------------------------------

    @classmethod
    def verify(
        cls,
        token: str,
        public_key: Ed25519PublicKey,
        *,
        audience: Optional[str] = None,
        now: Optional[int] = None,
        clock_skew: int = 60,
    ) -> "Passport":
        """Verify a passport token and return the parsed passport.

        Args:
            token: Compact JWS.
            public_key: The issuer's Ed25519 public key.
            audience: If given, the passport ``aud`` MUST include it.
            now: Optional current time override (for tests).
            clock_skew: Allowed clock skew in seconds (SPEC.md §8).

        Raises:
            AgentIDError: on any verification failure.
        """
        if not isinstance(token, str):
            raise AgentIDError(ErrorCode.MALFORMED, "invalid passport token")
        claims = verify_jws(token, public_key)
        passport = cls.from_claims(claims, token=token)
        current = int(time.time() if now is None else now)
        if not _timestamp_valid(clock_skew) or not 0 <= clock_skew <= 300:
            raise AgentIDError(ErrorCode.MALFORMED, "invalid clock skew")

        if passport.iat > current + clock_skew:
            raise AgentIDError(ErrorCode.NOT_YET_VALID, "passport issued in the future")
        if passport.exp < current - clock_skew:
            raise AgentIDError(ErrorCode.EXPIRED, "passport has expired")
        if passport.nbf is not None and passport.nbf > current + clock_skew:
            raise AgentIDError(ErrorCode.NOT_YET_VALID, "passport is not yet valid")
        # The signed confirmation identifies a holder key; only an external proof
        # of possession can establish that the request came from that holder.
        if audience is not None and audience not in _as_audience_list(passport.aud):
            raise AgentIDError(ErrorCode.AUDIENCE_MISMATCH, f"audience {audience!r} not permitted")

        return passport

    @classmethod
    def inspect(cls, token: str) -> "Passport":
        """Decode a passport without verifying it. For debugging only."""
        if not isinstance(token, str):
            raise AgentIDError(ErrorCode.MALFORMED, "invalid passport token")
        return cls.from_claims(decode_jws_unverified(token), token=token)

    # -- helpers ----------------------------------------------------------

    def has_capability(self, capability: str) -> bool:
        """Return True if ``capability`` is granted by this passport."""
        return capability in self.cap

    def audiences(self) -> List[str]:
        """Return the audience list as a list, normalizing a scalar ``aud``."""
        return _as_audience_list(self.aud)
