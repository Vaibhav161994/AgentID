"""AgentID: vendor-neutral cryptographic identity and delegation for AI agents.

Quickstart::

    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from agentid import Passport, verify_request

    key = Ed25519PrivateKey.generate()
    passport = Passport.issue(
        issuer="did:agentid:org:acme",
        subject="did:agentid:agent:orchestrator-01",
        audience="mcp://tools.acme.internal",
        capabilities=["tool:sql_read"],
        private_key=key,
    )

    result = verify_request(
        passport_token=passport.token,
        resolve_key=lambda iss: key.public_key(),
        audience="mcp://tools.acme.internal",
        required_capability="tool:sql_read",
    )
"""

from .caveats import KNOWN_CAVEAT_TYPES, evaluate_caveats
from .chain import Caveat, DelegationChain, Hop
from .crypto import (
    b64url_decode,
    b64url_encode,
    canonical_json,
    decode_jws_unverified,
    sign_jws,
    thumbprint,
    verify_jws,
)
from .errors import AgentIDError, ErrorCode
from .passport import Passport
from .revocation import (
    DEFAULT_TTL_SECONDS,
    NonceStore,
    RevocationList,
    RevocationStore,
    recommended_ttl,
)
from .verifier import VerificationResult, verify_request

__version__ = "0.2.0a1"

__all__ = [
    "AgentIDError",
    "Caveat",
    "DEFAULT_TTL_SECONDS",
    "DelegationChain",
    "ErrorCode",
    "Hop",
    "KNOWN_CAVEAT_TYPES",
    "NonceStore",
    "Passport",
    "RevocationList",
    "RevocationStore",
    "VerificationResult",
    "__version__",
    "b64url_decode",
    "b64url_encode",
    "canonical_json",
    "decode_jws_unverified",
    "evaluate_caveats",
    "recommended_ttl",
    "sign_jws",
    "thumbprint",
    "verify_jws",
    "verify_request",
]
