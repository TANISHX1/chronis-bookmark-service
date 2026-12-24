from __future__ import annotations

import base64
import hashlib
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID, uuid4

import jwt
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

_password_hasher: Any = None

EMPTY_SHA256 = hashlib.sha256(b"").hexdigest()


# ---------------------------------------------------------------------------
# Passwords
# ---------------------------------------------------------------------------

def _get_password_hasher() -> Any:
    global _password_hasher
    if _password_hasher is None:
        # Lazy import so lightweight CLI/client tools can reuse Ed25519 signing
        # helpers without requiring password-hashing dependencies.
        from pwdlib import PasswordHash

        _password_hasher = PasswordHash.recommended()
    return _password_hasher


def hash_password(plain: str) -> str:
    return str(_get_password_hasher().hash(plain))


def verify_password(plain: str, hashed: str) -> bool:
    try:
        return bool(_get_password_hasher().verify(plain, hashed))
    except Exception:
        return False


# ---------------------------------------------------------------------------
# User JWTs (HS256 with revocable jti)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class TokenClaims:
    user_id: UUID
    jti: UUID
    expires_at: datetime


def create_access_token(
    *, user_id: UUID, secret: str, ttl_seconds: int, algorithm: str = "HS256"
) -> tuple[str, UUID, datetime]:
    now = datetime.now(UTC)
    expires_at = now + timedelta(seconds=ttl_seconds)
    jti = uuid4()
    payload = {
        "sub": str(user_id),
        "jti": str(jti),
        "iat": int(now.timestamp()),
        "exp": int(expires_at.timestamp()),
    }
    token = jwt.encode(payload, secret, algorithm=algorithm)
    return token, jti, expires_at


def decode_access_token(
    token: str, *, secret: str, algorithm: str = "HS256"
) -> TokenClaims:
    payload = jwt.decode(
        token,
        secret,
        algorithms=[algorithm],
        options={"require": ["sub", "jti", "exp", "iat"]},
    )
    return TokenClaims(
        user_id=UUID(str(payload["sub"])),
        jti=UUID(str(payload["jti"])),
        expires_at=datetime.fromtimestamp(int(payload["exp"]), tz=UTC),
    )


# ---------------------------------------------------------------------------
# Device Ed25519 Request Signing
# ---------------------------------------------------------------------------

def generate_ed25519_keypair() -> tuple[Ed25519PrivateKey, str]:
    """Generate an Ed25519 private key and raw base64-encoded 32-byte public key."""
    private_key = Ed25519PrivateKey.generate()
    pub_bytes = private_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return private_key, base64.b64encode(pub_bytes).decode("ascii")


def parse_ed25519_public_key(public_key_b64: str) -> Ed25519PublicKey:
    raw = base64.b64decode(public_key_b64, validate=True)
    if len(raw) != 32:
        raise ValueError("Ed25519 raw public key must be exactly 32 bytes.")
    return Ed25519PublicKey.from_public_bytes(raw)


def build_canonical_signing_string(
    *,
    method: str,
    path: str,
    timestamp: str,
    content_sha256: str,
    device_id: str,
    key_id: str,
) -> bytes:
    """Canonical multi-line string signed by the pendant's secure element."""
    canonical = "\n".join(
        [
            method.upper(),
            path,
            timestamp,
            content_sha256.lower(),
            device_id.lower(),
            key_id,
        ]
    )
    return canonical.encode("utf-8")


def sign_device_request(
    *,
    private_key: Ed25519PrivateKey,
    method: str,
    path: str,
    timestamp: str,
    content_sha256: str,
    device_id: str,
    key_id: str,
) -> str:
    msg = build_canonical_signing_string(
        method=method,
        path=path,
        timestamp=timestamp,
        content_sha256=content_sha256,
        device_id=device_id,
        key_id=key_id,
    )
    sig = private_key.sign(msg)
    return base64.b64encode(sig).decode("ascii")


def verify_device_signature(
    *,
    public_key_b64: str,
    signature_b64: str,
    method: str,
    path: str,
    timestamp: str,
    content_sha256: str,
    device_id: str,
    key_id: str,
) -> bool:
    try:
        pub = parse_ed25519_public_key(public_key_b64)
        sig = base64.b64decode(signature_b64, validate=True)
        msg = build_canonical_signing_string(
            method=method,
            path=path,
            timestamp=timestamp,
            content_sha256=content_sha256,
            device_id=device_id,
            key_id=key_id,
        )
        pub.verify(sig, msg)
        return True
    except (InvalidSignature, ValueError):
        return False


def build_signed_headers(
    *,
    private_key: Ed25519PrivateKey,
    device_id: UUID | str,
    key_id: str,
    method: str,
    path: str,
    body_bytes: bytes = b"",
    timestamp: int | None = None,
) -> dict[str, str]:
    """Convenience helper for CLI and tests to sign any device request."""
    ts = str(int(datetime.now(UTC).timestamp()) if timestamp is None else timestamp)
    digest = hashlib.sha256(body_bytes).hexdigest()
    dev_str = str(device_id)
    sig = sign_device_request(
        private_key=private_key,
        method=method,
        path=path,
        timestamp=ts,
        content_sha256=digest,
        device_id=dev_str,
        key_id=key_id,
    )
    return {
        "X-Device-Id": dev_str,
        "X-Key-Id": key_id,
        "X-Timestamp": ts,
        "X-Content-SHA256": digest,
        "X-Device-Signature": sig,
    }
