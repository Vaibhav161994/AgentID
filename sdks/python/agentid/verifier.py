"""Top-level verification entry point (SPEC.md §6.2).

Ties together passport verification, delegation chain validation, caveat
evaluation, and capability checks into a single fail-closed call.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .caveats import evaluate_caveats
from .chain import DelegationChain, Hop
from .errors import AgentIDError, ErrorCode
from .passport import Passport
from .revocation import NonceStore, RevocationStore

#: Callable that maps an issuer id to its Ed25519 public key.
KeyResolver = Callable[[str], Ed25519PublicKey]


@dataclass
class VerificationResult:
    """The outcome of a successful verification."""

    passport: Passport
    chain: Optional[DelegationChain]
    final_hop: Optional[Hop]
    capabilities: List[str]
    subject: str

    def has_capability(self, capability: str) -> bool:
        return capability in self.capabilities


def verify_request(
    *,
    passport_token: str,
    resolve_key: KeyResolver,
    chain_header: Optional[str] = None,
    audience: Optional[str] = None,
    required_capability: Optional[str] = None,
    request_context: Optional[Dict[str, Any]] = None,
    now: Optional[int] = None,
    clock_skew: int = 60,
    ignore_unknown_caveats: bool = False,
    revocation_store: Optional[RevocationStore] = None,
    nonce_store: Optional[NonceStore] = None,
    require_proof_of_possession: bool = False,
    proof_of_possession: Optional[Callable[[str], bool]] = None,
) -> VerificationResult:
    """Verify a passport (and optional delegation chain) for a request.

    This is the single entry point middleware should call. It performs the full
    SPEC.md §6.2 verification order and raises :class:`AgentIDError` on failure.

    Args:
        passport_token: The ``X-Agent-Passport`` compact JWS.
        resolve_key: Maps an issuer id to its Ed25519 public key.
        chain_header: Optional ``X-Delegation-Chain`` header value.
        audience: This verifier's identity; checked against passport/hop ``aud``.
        required_capability: Capability the request needs, e.g. ``tool:sql_read``.
        request_context: Context for caveat evaluation, e.g. ``{"tool": "sql_read"}``.
        now: Optional current time override (for tests).
        clock_skew: Allowed clock skew in seconds.
        ignore_unknown_caveats: If True, unknown caveat types are skipped.
        revocation_store: Optional local cache of revoked ids (SPEC.md §9). When
            provided, the passport and every hop ``jti`` are checked against it.
        nonce_store: Optional replay guard. When provided, the request nonce is
            recorded and a repeat presentation is rejected.
        require_proof_of_possession: If True, the caller must prove possession of
            the passport holder key (``cnf.jkt``) via ``proof_of_possession``.
        proof_of_possession: Callable that returns True when the caller proves
            possession of the holder key for the given passport.

    Returns:
        A :class:`VerificationResult` describing the effective authority.

    Raises:
        AgentIDError: on any verification failure.
    """
    current = int(time.time() if now is None else now)
    if not isinstance(passport_token, str):
        raise AgentIDError(ErrorCode.MALFORMED, "invalid passport token")

    # 1-3. Passport signature, audience, and time validity.
    passport = Passport.verify(
        passport_token,
        _resolve_key(resolve_key, _issuer_of(passport_token)),
        audience=audience,
        now=current,
        clock_skew=clock_skew,
    )

    # 3b. Revocation: reject a revoked passport before doing more work.
    if revocation_store is not None and revocation_store.is_revoked(passport.jti):
        raise AgentIDError(ErrorCode.REVOKED, "passport has been revoked")

    # 3c. Proof of possession: a signed passport alone is a bearer credential.
    if require_proof_of_possession:
        if proof_of_possession is None or proof_of_possession(passport_token) is not True:
            raise AgentIDError(
                ErrorCode.PROOF_OF_POSSESSION_INVALID,
                "caller did not prove possession of the holder key",
            )

    chain: Optional[DelegationChain] = None
    final_hop: Optional[Hop] = None
    capabilities = list(passport.cap)

    # 4. Delegation chain validation.
    if chain_header is not None:
        chain = DelegationChain.from_header(chain_header)
        final_hop = chain.verify(
            passport=passport,
            resolve_key=resolve_key,
            audience=audience,
            now=current,
            clock_skew=clock_skew,
        )
        capabilities = list(final_hop.cap)

        # 4b. Revocation: reject a revoked hop.
        if revocation_store is not None:
            for hop in chain.hops:
                if revocation_store.is_revoked(hop.jti):
                    raise AgentIDError(ErrorCode.REVOKED, "delegation hop has been revoked")

        # 5. Caveat evaluation across all hops.
        evaluate_caveats(
            chain.effective_caveats(),
            request=request_context,
            now=current,
            ignore_unknown=ignore_unknown_caveats,
        )

    # 5b. Replay guard: record the request nonce and reject a repeat.
    if nonce_store is not None:
        nonce = (request_context or {}).get("nonce")
        if not isinstance(nonce, str) or not nonce:
            raise AgentIDError(ErrorCode.MALFORMED, "request is missing a nonce")
        nonce_store.check_and_record(nonce, now=current)

    # 6. Capability check.
    if required_capability is not None and required_capability not in capabilities:
        raise AgentIDError(
            ErrorCode.CAPABILITY_DENIED, f"capability {required_capability!r} not granted"
        )

    return VerificationResult(
        passport=passport,
        chain=chain,
        final_hop=final_hop,
        capabilities=capabilities,
        subject=final_hop.sub if final_hop is not None else passport.sub,
    )


def _resolve_key(resolve_key: KeyResolver, issuer: str) -> Ed25519PublicKey:
    try:
        key = resolve_key(issuer)
    except (LookupError, ValueError) as exc:
        raise AgentIDError(ErrorCode.BAD_SIGNATURE, "unknown issuer key") from exc
    if not isinstance(key, Ed25519PublicKey):
        raise AgentIDError(ErrorCode.BAD_SIGNATURE, "unknown issuer key")
    return key


def _issuer_of(token: str) -> str:
    """Read the ``iss`` claim without verifying, to look up the right key."""
    return Passport.inspect(token).iss
