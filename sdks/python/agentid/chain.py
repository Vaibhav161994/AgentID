"""Delegation chains with capability attenuation (SPEC.md §5).

A chain is an ordered list of signed hops. Each hop narrows (never widens) the
authority of its parent, so a verifier can enforce least privilege locally.
"""

from __future__ import annotations

import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Union

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from .crypto import b64url_decode, b64url_encode, decode_jws_unverified, sign_jws, verify_jws
from .errors import AgentIDError, ErrorCode
from .passport import (
    Passport,
    _claims_object,
    _common_claims_valid,
    _nonempty_string,
    _timestamp_valid,
)

HOP_REQUIRED = ("iss", "sub", "aud", "iat", "exp", "jti", "parent_jti", "cap", "hop")


@dataclass
class Caveat:
    """A predicate that restricts a capability, evaluated at request time."""

    type: str
    value: Any

    def to_dict(self) -> Dict[str, Any]:
        return {"type": self.type, "value": self.value}

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Caveat":
        if not isinstance(data, dict) or not _nonempty_string(data.get("type")) or "value" not in data:
            raise AgentIDError(ErrorCode.MALFORMED, "invalid caveat")
        return cls(type=data["type"], value=data["value"])


@dataclass
class Hop:
    """A single delegation hop: a signed grant from one agent to another."""

    iss: str
    sub: str
    aud: Union[str, List[str]]
    iat: int
    exp: int
    jti: str
    parent_jti: str
    cap: List[str]
    hop: int
    cav: List[Caveat] = field(default_factory=list)
    token: Optional[str] = field(default=None, repr=False)

    def to_claims(self) -> Dict[str, Any]:
        return {
            "iss": self.iss,
            "sub": self.sub,
            "aud": self.aud,
            "iat": self.iat,
            "exp": self.exp,
            "jti": self.jti,
            "parent_jti": self.parent_jti,
            "cap": self.cap,
            "hop": self.hop,
            "cav": [c.to_dict() for c in self.cav],
        }

    @classmethod
    def from_claims(cls, claims: Dict[str, Any], token: Optional[str] = None) -> "Hop":
        _claims_object(claims, HOP_REQUIRED, "hop")
        cav = claims.get("cav", [])
        if (
            not _common_claims_valid(claims)
            or not _nonempty_string(claims["parent_jti"])
            or not _timestamp_valid(claims["hop"])
            or claims["hop"] < 0
            or not isinstance(cav, list)
        ):
            raise AgentIDError(ErrorCode.MALFORMED, "invalid hop claims")
        return cls(
            iss=claims["iss"],
            sub=claims["sub"],
            aud=claims["aud"],
            iat=claims["iat"],
            exp=claims["exp"],
            jti=claims["jti"],
            parent_jti=claims["parent_jti"],
            cap=list(claims["cap"]),
            hop=claims["hop"],
            cav=[Caveat.from_dict(c) for c in claims.get("cav", [])],
            token=token,
        )


@dataclass
class DelegationChain:
    """An ordered list of hops, from the root grant to the latest delegation."""

    hops: List[Hop] = field(default_factory=list)

    # -- construction -----------------------------------------------------

    @classmethod
    def start(
        cls,
        *,
        parent: Passport,
        delegatee: str,
        capabilities: List[str],
        private_key: Ed25519PrivateKey,
        audience: Optional[Union[str, List[str]]] = None,
        caveats: Optional[List[Caveat]] = None,
        ttl_seconds: Optional[int] = None,
        now: Optional[int] = None,
    ) -> "DelegationChain":
        """Begin a chain by delegating from a passport to a first delegatee.

        The new hop's capabilities MUST be a subset of ``parent.cap`` and its
        expiry MUST NOT exceed ``parent.exp``.
        """
        current = int(time.time() if now is None else now)
        caps = sorted(set(capabilities))
        if not set(caps).issubset(set(parent.cap)):
            raise AgentIDError(
                ErrorCode.ATTENUATION_VIOLATION,
                "delegated capabilities exceed parent capabilities",
            )
        exp = parent.exp if ttl_seconds is None else min(parent.exp, current + int(ttl_seconds))
        hop = Hop(
            iss=parent.sub,
            sub=delegatee,
            aud=audience if audience is not None else parent.aud,
            iat=current,
            exp=exp,
            jti=str(uuid.uuid4()),
            parent_jti=parent.jti,
            cap=caps,
            hop=0,
            cav=list(caveats or []),
        )
        hop.token = sign_jws(hop.to_claims(), private_key)
        return cls(hops=[hop])

    def delegate(
        self,
        *,
        delegatee: str,
        capabilities: List[str],
        private_key: Ed25519PrivateKey,
        audience: Optional[Union[str, List[str]]] = None,
        caveats: Optional[List[Caveat]] = None,
        ttl_seconds: Optional[int] = None,
        now: Optional[int] = None,
    ) -> "DelegationChain":
        """Append a hop that further narrows authority. Returns a new chain."""
        if not self.hops:
            raise AgentIDError(ErrorCode.CHAIN_BROKEN, "cannot delegate from an empty chain")
        parent = self.hops[-1]
        current = int(time.time() if now is None else now)
        caps = sorted(set(capabilities))
        if not set(caps).issubset(set(parent.cap)):
            raise AgentIDError(
                ErrorCode.ATTENUATION_VIOLATION,
                "delegated capabilities exceed parent capabilities",
            )
        exp = parent.exp if ttl_seconds is None else min(parent.exp, current + int(ttl_seconds))
        hop = Hop(
            iss=parent.sub,
            sub=delegatee,
            aud=audience if audience is not None else parent.aud,
            iat=current,
            exp=exp,
            jti=str(uuid.uuid4()),
            parent_jti=parent.jti,
            cap=caps,
            hop=parent.hop + 1,
            cav=list(caveats or []),
        )
        hop.token = sign_jws(hop.to_claims(), private_key)
        return DelegationChain(hops=[*self.hops, hop])

    # -- serialization ----------------------------------------------------

    def to_header(self) -> str:
        """Encode the chain as a base64url JSON array of compact JWS strings."""
        import json

        tokens = [h.token for h in self.hops]
        return b64url_encode(json.dumps(tokens).encode("utf-8"))

    @classmethod
    def from_header(cls, header: str) -> "DelegationChain":
        """Decode a chain from its transport header value."""
        import json

        if not isinstance(header, str) or not header:
            raise AgentIDError(ErrorCode.MALFORMED, "invalid delegation chain header")
        try:
            tokens = json.loads(b64url_decode(header))
        except (ValueError, UnicodeError) as exc:
            raise AgentIDError(ErrorCode.MALFORMED, "invalid delegation chain header") from exc
        if not isinstance(tokens, list) or not tokens or not all(isinstance(t, str) for t in tokens):
            raise AgentIDError(
                ErrorCode.MALFORMED, "delegation chain must be a nonempty list of tokens"
            )
        hops = [Hop.from_claims(decode_jws_unverified(t), token=t) for t in tokens]
        return cls(hops=hops)

    # -- verification -----------------------------------------------------

    def verify(
        self,
        *,
        passport: Passport,
        resolve_key,
        audience: Optional[str] = None,
        now: Optional[int] = None,
        clock_skew: int = 60,
        passport_caveats: Optional[List[Caveat]] = None,
    ) -> Hop:
        """Verify the whole chain against a root passport.

        Args:
            passport: The verified root passport the chain descends from.
            resolve_key: Callable ``(issuer_id) -> Ed25519PublicKey`` used to
                verify each hop's signature.
            audience: If given, every hop ``aud`` MUST include it.
            now: Optional current time override (for tests).
            clock_skew: Allowed clock skew in seconds.
            passport_caveats: Caveats attached to the root passport, if any.
                Used to enforce that hop caveats are a strict superset of the
                parent's (SPEC.md §5.2, v2).

        Returns:
            The final (most attenuated) hop.

        Raises:
            AgentIDError: on any structural, signature, or attenuation failure.
        """
        if not self.hops:
            raise AgentIDError(ErrorCode.CHAIN_BROKEN, "empty delegation chain")

        current = int(time.time() if now is None else now)
        parent_cap = set(passport.cap)
        parent_exp = passport.exp
        parent_jti = passport.jti
        parent_sub = passport.sub
        parent_iat = passport.iat
        parent_caveats = list(passport_caveats or [])
        final_hop = None
        if not _timestamp_valid(clock_skew) or not 0 <= clock_skew <= 300:
            raise AgentIDError(ErrorCode.MALFORMED, "invalid clock skew")

        from .verifier import _resolve_key

        for index, hop in enumerate(self.hops):
            if not isinstance(hop.token, str):
                raise AgentIDError(ErrorCode.MALFORMED, "hop is missing its token")
            # Parse only to select the key; authorize against the signed claims below.
            unverified = decode_jws_unverified(hop.token)
            if not isinstance(unverified, dict) or not _nonempty_string(unverified.get("iss")):
                raise AgentIDError(ErrorCode.MALFORMED, "invalid hop issuer")
            if unverified["iss"] != parent_sub:
                raise AgentIDError(ErrorCode.CHAIN_BROKEN, "hop issuer is not parent subject")
            claims = verify_jws(hop.token, _resolve_key(resolve_key, unverified["iss"]))
            verified = Hop.from_claims(claims, token=hop.token)

            if verified.iss != parent_sub:
                raise AgentIDError(ErrorCode.CHAIN_BROKEN, "hop issuer is not parent subject")
            if verified.iss != (passport.sub if index == 0 else self.hops[index - 1].sub):
                raise AgentIDError(ErrorCode.CHAIN_BROKEN, "hop issuer is not parent subject")
            if verified.hop != index:
                raise AgentIDError(ErrorCode.CHAIN_BROKEN, f"hop index {verified.hop} != {index}")
            if verified.parent_jti != parent_jti:
                raise AgentIDError(ErrorCode.CHAIN_BROKEN, "parent_jti does not link to parent")
            if not set(verified.cap).issubset(parent_cap):
                raise AgentIDError(
                    ErrorCode.ATTENUATION_VIOLATION, "capabilities expand across hops"
                )
            # v2: caveats are additive. A hop MUST NOT remove or weaken a parent
            # caveat, so the parent's caveats must be a subset of the child's.
            _check_caveat_subset(parent_caveats, verified.cav, index)
            if verified.iat < parent_iat - clock_skew:
                raise AgentIDError(ErrorCode.CHAIN_BROKEN, "hop predates its parent")
            if verified.iat > current + clock_skew:
                raise AgentIDError(ErrorCode.NOT_YET_VALID, f"hop {index} issued in the future")
            if verified.exp > parent_exp:
                raise AgentIDError(ErrorCode.ATTENUATION_VIOLATION, "expiry expands across hops")
            if verified.exp < current - clock_skew:
                raise AgentIDError(ErrorCode.EXPIRED, f"hop {index} has expired")
            if audience is not None:
                auds = [verified.aud] if isinstance(verified.aud, str) else list(verified.aud)
                if audience not in auds:
                    raise AgentIDError(
                        ErrorCode.AUDIENCE_MISMATCH, f"hop {index} audience mismatch"
                    )

            parent_cap = set(verified.cap)
            parent_exp = verified.exp
            parent_jti = verified.jti
            parent_sub = verified.sub
            parent_iat = verified.iat
            parent_caveats = list(verified.cav)
            final_hop = verified
            self.hops[index] = verified

        return final_hop

    # -- helpers ----------------------------------------------------------

    def effective_capabilities(self) -> List[str]:
        """Return the capabilities of the final hop (the effective grant)."""
        return list(self.hops[-1].cap) if self.hops else []

    def effective_caveats(self) -> List[Caveat]:
        """Return all caveats accumulated across every hop."""
        return [c for hop in self.hops for c in hop.cav]

    def __len__(self) -> int:
        return len(self.hops)


def _caveat_key(caveat: Caveat) -> str:
    import json

    return json.dumps(caveat.to_dict(), sort_keys=True, separators=(",", ":"))


def _check_caveat_subset(parent: List[Caveat], child: List[Caveat], index: int) -> None:
    """Enforce that a hop's caveats are a superset of its parent's (SPEC.md §5.2).

    Caveats are additive: a hop may add caveats but must not drop or weaken an
    inherited one. We compare by canonical form, so a re-encoded but identical
    caveat still counts as present.
    """
    child_keys = {_caveat_key(c) for c in child}
    for caveat in parent:
        if _caveat_key(caveat) not in child_keys:
            raise AgentIDError(
                ErrorCode.ATTENUATION_VIOLATION,
                f"hop {index} drops or weakens an inherited caveat",
            )
