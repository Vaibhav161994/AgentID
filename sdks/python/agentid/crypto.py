"""Cryptographic primitives and JWS compact serialization for AgentID.

Implements compact EdDSA JWS with RFC 8785 canonical payloads.
"""

from __future__ import annotations

import base64
import hashlib
import json
from typing import Any, Dict, Tuple

import rfc8785

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from .errors import AgentIDError, ErrorCode

ALG = "EdDSA"


def b64url_encode(data: bytes) -> str:
    """Encode bytes as base64url without padding (RFC 4648 §5)."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(data: str) -> bytes:
    """Decode base64url text, tolerating missing padding."""
    if isinstance(data, bytes):
        data = data.decode("ascii")
    padding = "=" * (-len(data) % 4)
    try:
        return base64.urlsafe_b64decode(data + padding)
    except (ValueError, TypeError) as exc:  # pragma: no cover - defensive
        raise AgentIDError(ErrorCode.MALFORMED, "invalid base64url") from exc


def canonical_json(obj: Any) -> bytes:
    """Serialize ``obj`` to RFC 8785 JCS UTF-8 bytes."""
    try:
        return rfc8785.dumps(obj)
    except (rfc8785.CanonicalizationError, ValueError, TypeError, OverflowError) as exc:
        raise AgentIDError(ErrorCode.MALFORMED, "unsupported canonical JSON value") from exc


def thumbprint(public_key: Ed25519PublicKey) -> str:
    """Return the base64url SHA-256 thumbprint of a raw Ed25519 public key.

    This is the value used in the passport ``cnf.jkt`` confirmation claim.
    """
    raw = public_key.public_bytes_raw()
    return b64url_encode(hashlib.sha256(raw).digest())


def sign_jws(payload: Dict[str, Any], private_key: Ed25519PrivateKey) -> str:
    """Sign ``payload`` and return a compact JWS string (``header.payload.sig``)."""
    header = {"alg": ALG, "typ": "JWT"}
    header_b64 = b64url_encode(canonical_json(header))
    payload_b64 = b64url_encode(canonical_json(payload))
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    signature = private_key.sign(signing_input)
    return f"{header_b64}.{payload_b64}.{b64url_encode(signature)}"


def _split_jws(token: str) -> Tuple[str, str, str]:
    parts = token.split(".")
    if len(parts) != 3:
        raise AgentIDError(ErrorCode.MALFORMED, "JWS must have three segments")
    return parts[0], parts[1], parts[2]


def decode_jws_unverified(token: str) -> Dict[str, Any]:
    """Decode a JWS payload without verifying the signature.

    Intended for inspection/debugging only. Never authorize on this output.
    """
    _, payload_b64, _ = _split_jws(token)
    try:
        return json.loads(b64url_decode(payload_b64))
    except json.JSONDecodeError as exc:
        raise AgentIDError(ErrorCode.MALFORMED, "payload is not valid JSON") from exc


def verify_jws(token: str, public_key: Ed25519PublicKey) -> Dict[str, Any]:
    """Verify a compact JWS and return its decoded payload.

    Raises:
        AgentIDError: with ``MALFORMED`` or ``BAD_SIGNATURE`` on failure.
    """
    header_b64, payload_b64, signature_b64 = _split_jws(token)

    try:
        header = json.loads(b64url_decode(header_b64))
    except json.JSONDecodeError as exc:
        raise AgentIDError(ErrorCode.MALFORMED, "header is not valid JSON") from exc

    if not isinstance(header, dict) or header.get("alg") != ALG:
        raise AgentIDError(ErrorCode.MALFORMED, "unsupported JWS header")

    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    signature = b64url_decode(signature_b64)

    try:
        public_key.verify(signature, signing_input)
    except InvalidSignature as exc:
        raise AgentIDError(ErrorCode.BAD_SIGNATURE, "signature verification failed") from exc

    try:
        return json.loads(b64url_decode(payload_b64))
    except json.JSONDecodeError as exc:
        raise AgentIDError(ErrorCode.MALFORMED, "payload is not valid JSON") from exc
