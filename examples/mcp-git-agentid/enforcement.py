"""AgentID enforcement point for the official ``mcp-server-git`` reference server.

This is a thin adapter over the real ``agentid-core`` v0.2 API. It does not
re-implement any cryptography or caveat logic: it mints a real
:class:`~agentid.Passport` and :class:`~agentid.DelegationChain`, and it
authorizes each tool call with :func:`agentid.verify_request`, which performs
the full SPEC.md §6.2 verification order locally.

The enforcement point sits at the boundary in front of the unmodified reference
server: a denied call returns an :class:`EnforcementDecision` and the caller
never forwards it to ``mcp-server-git``.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, List, Optional

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from agentid import (
    AgentIDError,
    Caveat,
    DelegationChain,
    NonceStore,
    Passport,
    RevocationStore,
    verify_request,
)


@dataclass
class EnforcementDecision:
    """The outcome of an enforcement check, shaped for readable demo output."""

    allowed: bool
    code: str
    detail: str


@dataclass
class MintedCredential:
    """The credentials the enforcement point mints for one delegated request.

    Attributes:
        passport_token: The root passport compact JWS (``X-Agent-Passport``).
        chain_header: The delegation chain header (``X-Delegation-Chain``).
        nonce: The per-request nonce bound into the chain's ``nonce`` caveat.
        hop_jti: The final hop's ``jti``, for revocation demos.
    """

    passport_token: str
    chain_header: str
    nonce: str
    hop_jti: str


class AgentIDEnforcementPoint:
    """Verifies AgentID credentials locally before a git tool call runs.

    Args:
        issuer: ``iss`` of the root passport, e.g. ``did:agentid:org:acme``.
        orchestrator: ``sub`` of the root passport (the delegating agent).
        delegatee: ``sub`` of the delegated hop (the sub-agent).
        audience: This boundary's identity, checked against passport/hop ``aud``.
        issuer_key: The root issuer's Ed25519 private key.
        delegate_key: The delegating agent's Ed25519 private key.
        clock_skew: Allowed clock skew in seconds.
    """

    def __init__(
        self,
        *,
        issuer: str,
        orchestrator: str,
        delegatee: str,
        audience: str,
        issuer_key: Ed25519PrivateKey,
        delegate_key: Ed25519PrivateKey,
        clock_skew: int = 60,
    ) -> None:
        self._issuer = issuer
        self._orchestrator = orchestrator
        self._delegatee = delegatee
        self._audience = audience
        self._issuer_key = issuer_key
        self._delegate_key = delegate_key
        self._clock_skew = clock_skew
        # The SDK's own replay guard and revocation cache, not a hand-rolled set.
        self._nonce_store = NonceStore()
        self._revocation_store = RevocationStore()
        self._keys = {
            issuer: issuer_key.public_key(),
            orchestrator: delegate_key.public_key(),
        }

    # -- minting ----------------------------------------------------------

    def mint_hop(
        self,
        *,
        capabilities: List[str],
        allowed_tools: List[str],
        nonce: str,
        ttl_seconds: int = 60,
        root_capabilities: Optional[List[str]] = None,
    ) -> MintedCredential:
        """Mint a root passport and a delegated hop that narrows it.

        ``root_capabilities`` is what the orchestrator itself holds; it defaults
        to ``capabilities``. Pass a broader list to make the attenuation visible:
        the root passport then carries more authority than the hop it delegates.

        The hop carries two real v0.2 caveats: ``tool_allowlist`` (which tools
        the sub-agent may call) and ``nonce`` (a per-request replay guard).
        """
        passport = Passport.issue(
            issuer=self._issuer,
            subject=self._orchestrator,
            audience=self._audience,
            capabilities=root_capabilities if root_capabilities is not None else capabilities,
            private_key=self._issuer_key,
            ttl_seconds=ttl_seconds,
        )
        chain = DelegationChain.start(
            parent=passport,
            delegatee=self._delegatee,
            capabilities=capabilities,
            private_key=self._delegate_key,
            caveats=[
                Caveat("tool_allowlist", list(allowed_tools)),
                Caveat("nonce", nonce),
            ],
            ttl_seconds=ttl_seconds,
        )
        return MintedCredential(
            passport_token=passport.token,
            chain_header=chain.to_header(),
            nonce=nonce,
            hop_jti=chain.hops[-1].jti,
        )

    def revoke(self, hop_jti: str) -> None:
        """Revoke a hop id so any later presentation is denied."""
        self._revocation_store.add(hop_jti)

    # -- evaluation -------------------------------------------------------

    def evaluate(
        self,
        hop: MintedCredential,
        tool_name: str,
        arguments: Dict[str, Any],
        *,
        required_capability: Optional[str] = None,
    ) -> EnforcementDecision:
        """Authorize one tool call. Never raises; returns a decision."""
        request_context: Dict[str, Any] = {"tool": tool_name, "nonce": hop.nonce}
        try:
            verify_request(
                passport_token=hop.passport_token,
                resolve_key=self._keys.get,
                chain_header=hop.chain_header,
                audience=self._audience,
                required_capability=required_capability,
                request_context=request_context,
                clock_skew=self._clock_skew,
                revocation_store=self._revocation_store,
                nonce_store=self._nonce_store,
            )
        except AgentIDError as exc:
            return EnforcementDecision(False, exc.code.value, exc.detail)
        return EnforcementDecision(True, "AGENTID_VERIFIED", "Local v0.2 checks passed")
