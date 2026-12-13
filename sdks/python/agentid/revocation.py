"""Revocation of passports and delegation hops (SPEC.md §9).

v0.1 had no revocation: a stolen or misbehaving credential stayed valid until it
expired. v2 adds a *local-first* revocation model so a verifier can honor a
revocation without a per-request cloud round-trip:

- **Short TTLs** keep the exposure window small (see :func:`recommended_ttl`).
- **Signed revocation lists** are pulled periodically and cached locally. A
  verifier checks the cached list on every request; the list is refreshed out of
  band, so verification stays offline.
- **Per-chain nonces** act as a cheap kill switch for a single compromised hop
  (see :class:`NonceStore`).

A revocation list is a signed document listing revoked ``jti`` values (passport
or hop ids). It is signed by a trusted issuer key so a verifier can reject
tampered or forged lists.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, Optional, Set

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from .crypto import sign_jws, verify_jws
from .errors import AgentIDError, ErrorCode

#: Default recommended credential lifetime, in seconds (minutes, not hours).
DEFAULT_TTL_SECONDS = 300


def recommended_ttl(seconds: int = DEFAULT_TTL_SECONDS) -> int:
    """Return a short, revocation-friendly credential lifetime.

    Short TTLs bound the damage of a credential that is revoked but not yet
    reflected in a verifier's cached list.
    """
    if type(seconds) is not int or seconds <= 0:
        raise ValueError("ttl must be a positive integer")
    return seconds


@dataclass
class RevocationList:
    """A signed list of revoked credential ids (``jti`` values).

    Attributes:
        issuer: The trusted issuer that signed this list.
        issued_at: Unix time the list was issued.
        revoked: The set of revoked ``jti`` values.
        token: The compact JWS, when the list was received over the wire.
    """

    issuer: str
    issued_at: int
    revoked: Set[str] = field(default_factory=set)
    token: Optional[str] = field(default=None, repr=False)

    def to_claims(self) -> Dict[str, Any]:
        return {
            "iss": self.issuer,
            "iat": self.issued_at,
            "revoked": sorted(self.revoked),
        }

    @classmethod
    def from_claims(cls, claims: Dict[str, Any], token: Optional[str] = None) -> "RevocationList":
        if (
            not isinstance(claims, dict)
            or not isinstance(claims.get("iss"), str)
            or not claims["iss"]
            or type(claims.get("iat")) is not int
            or not isinstance(claims.get("revoked"), list)
            or not all(isinstance(j, str) and j for j in claims["revoked"])
        ):
            raise AgentIDError(ErrorCode.MALFORMED, "invalid revocation list")
        return cls(
            issuer=claims["iss"],
            issued_at=claims["iat"],
            revoked=set(claims["revoked"]),
            token=token,
        )

    @classmethod
    def issue(
        cls,
        *,
        issuer: str,
        revoked: Iterable[str],
        private_key: Ed25519PrivateKey,
        now: Optional[int] = None,
    ) -> "RevocationList":
        """Create and sign a revocation list."""
        issued_at = int(time.time() if now is None else now)
        rl = cls(issuer=issuer, issued_at=issued_at, revoked=set(revoked))
        rl.token = sign_jws(rl.to_claims(), private_key)
        return rl

    @classmethod
    def verify(
        cls,
        token: str,
        public_key: Ed25519PublicKey,
        *,
        now: Optional[int] = None,
        max_age: Optional[int] = None,
    ) -> "RevocationList":
        """Verify a signed revocation list and return it.

        Args:
            token: Compact JWS of the list.
            public_key: The trusted issuer's Ed25519 public key.
            now: Optional current time override (for tests).
            max_age: If set, reject a list older than this many seconds so a
                stale cache cannot silently miss a revocation.
        """
        if not isinstance(token, str):
            raise AgentIDError(ErrorCode.MALFORMED, "invalid revocation list token")
        claims = verify_jws(token, public_key)
        rl = cls.from_claims(claims, token=token)
        if max_age is not None:
            current = int(time.time() if now is None else now)
            if type(max_age) is not int or max_age < 0:
                raise AgentIDError(ErrorCode.MALFORMED, "invalid max_age")
            if rl.issued_at < current - max_age:
                raise AgentIDError(ErrorCode.REVOKED, "revocation list is stale")
        return rl

    def is_revoked(self, jti: str) -> bool:
        """Return True if ``jti`` appears in this list."""
        return jti in self.revoked


class RevocationStore:
    """A local cache of revocation lists, checked on every verification.

    The store is populated out of band (e.g. a periodic pull of a signed list)
    so that :meth:`is_revoked` never performs a network call.
    """

    def __init__(self) -> None:
        self._revoked: Set[str] = set()
        self._updated_at: Optional[int] = None

    def update(self, revocation_list: RevocationList, *, now: Optional[int] = None) -> None:
        """Replace the cached set with the contents of a verified list."""
        if not isinstance(revocation_list, RevocationList):
            raise AgentIDError(ErrorCode.MALFORMED, "invalid revocation list")
        self._revoked = set(revocation_list.revoked)
        self._updated_at = int(time.time() if now is None else now)

    def add(self, jti: str) -> None:
        """Add a single revoked id to the cache."""
        if not isinstance(jti, str) or not jti:
            raise AgentIDError(ErrorCode.MALFORMED, "invalid jti")
        self._revoked.add(jti)

    def is_revoked(self, jti: str) -> bool:
        """Return True if ``jti`` is revoked in the cached set."""
        return jti in self._revoked

    @property
    def updated_at(self) -> Optional[int]:
        return self._updated_at

    def __len__(self) -> int:
        return len(self._revoked)


class NonceStore:
    """Tracks seen per-request nonces to block replay inside the expiry window.

    A verifier records each accepted nonce; a second request presenting the same
    nonce is rejected. This is the cheap kill switch for a single compromised
    hop: revoke the nonce and the captured credential stops working immediately.
    """

    def __init__(self, *, max_entries: int = 100_000) -> None:
        if type(max_entries) is not int or max_entries <= 0:
            raise ValueError("max_entries must be a positive integer")
        self._seen: Dict[str, int] = {}
        self._max_entries = max_entries

    def check_and_record(self, nonce: str, *, now: Optional[int] = None) -> None:
        """Record ``nonce``; raise if it has already been seen (replay)."""
        if not isinstance(nonce, str) or not nonce:
            raise AgentIDError(ErrorCode.MALFORMED, "invalid nonce")
        if nonce in self._seen:
            raise AgentIDError(ErrorCode.REPLAY_DETECTED, "nonce has already been used")
        self._seen[nonce] = int(time.time() if now is None else now)
        self._evict_if_needed()

    def revoke(self, nonce: str) -> None:
        """Mark a nonce as used so any future presentation is rejected."""
        if not isinstance(nonce, str) or not nonce:
            raise AgentIDError(ErrorCode.MALFORMED, "invalid nonce")
        self._seen[nonce] = int(time.time())

    def _evict_if_needed(self) -> None:
        if len(self._seen) <= self._max_entries:
            return
        # Drop the oldest half to keep memory bounded without a full sort each call.
        ordered = sorted(self._seen.items(), key=lambda kv: kv[1])
        for nonce, _ in ordered[: len(ordered) // 2]:
            del self._seen[nonce]

    def __len__(self) -> int:
        return len(self._seen)
