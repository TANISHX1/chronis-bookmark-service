from __future__ import annotations

import hashlib
from dataclasses import dataclass
from datetime import UTC, datetime
from uuid import UUID, uuid4

import jwt
from fastapi import Depends, Request
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core.errors import AuthError, ForbiddenError
from app.core.security import decode_access_token, verify_device_signature
from app.db import repositories as repo
from app.db.session import db_session
from app.storage.base import BlobStore
from app.storage.local import LocalBlobStore
from app.storage.s3 import S3BlobStore

_blob_store_instance: BlobStore | None = None


def init_blob_store(settings: Settings) -> BlobStore:
    global _blob_store_instance
    if settings.storage_backend == "s3":
        _blob_store_instance = S3BlobStore(
            bucket=settings.s3_bucket,
            endpoint_url=settings.s3_endpoint_url,
            access_key=settings.s3_access_key,
            secret_key=settings.s3_secret_key,
            region=settings.s3_region,
        )
    else:
        _blob_store_instance = LocalBlobStore(settings.local_storage_dir)
    return _blob_store_instance


def get_blob_store(settings: Settings = Depends(get_settings)) -> BlobStore:
    if _blob_store_instance is None:
        return init_blob_store(settings)
    return _blob_store_instance


def get_request_id(request: Request) -> UUID:
    rid = getattr(request.state, "request_id", None)
    if isinstance(rid, UUID):
        return rid
    generated = uuid4()
    request.state.request_id = generated
    return generated


@dataclass(frozen=True)
class UserPrincipal:
    user_id: UUID
    email: str
    jti: UUID
    expires_at: datetime


@dataclass(frozen=True)
class DevicePrincipal:
    device_id: UUID
    owner_user_id: UUID
    key_id: str
    content_sha256: str


def require_user(
    request: Request,
    settings: Settings = Depends(get_settings),
) -> UserPrincipal:
    auth_header = request.headers.get("Authorization", "")
    if not auth_header.startswith("Bearer "):
        raise AuthError("Missing or malformed Bearer Authorization header.", code="MISSING_TOKEN")

    raw_token = auth_header[7:].strip()
    try:
        claims = decode_access_token(
            raw_token, secret=settings.jwt_secret, algorithm=settings.jwt_algorithm
        )
    except jwt.ExpiredSignatureError as exc:
        raise AuthError("Access token has expired.", code="TOKEN_EXPIRED") from exc
    except (jwt.PyJWTError, ValueError) as exc:
        raise AuthError("Invalid access token.", code="INVALID_TOKEN") from exc

    request_id = get_request_id(request)
    with db_session() as db:
        if repo.is_token_revoked(db, claims.jti):
            repo.record_ingestion_event(
                db,
                request_id=request_id,
                event_type="token_revoked",
                http_status=401,
                actor_user_id=claims.user_id,
                error_code="TOKEN_REVOKED",
            )
            db.commit()
            raise AuthError("Access token has been revoked.", code="TOKEN_REVOKED")

        user = repo.get_user_by_id(db, claims.user_id)
        if user is None or user["status"] != "active":
            raise AuthError("User account is not active.", code="ACCOUNT_DISABLED")

    return UserPrincipal(
        user_id=claims.user_id,
        email=str(user["email"]),
        jti=claims.jti,
        expires_at=claims.expires_at,
    )


def _verify_device_headers(
    request: Request,
    settings: Settings,
    *,
    actual_body_sha256: str | None,
) -> DevicePrincipal:
    request_id = get_request_id(request)
    device_id_hdr = request.headers.get("X-Device-Id")
    key_id = request.headers.get("X-Key-Id")
    timestamp_hdr = request.headers.get("X-Timestamp")
    content_sha256 = request.headers.get("X-Content-SHA256", "").lower()
    signature_b64 = request.headers.get("X-Device-Signature")

    if not all([device_id_hdr, key_id, timestamp_hdr, content_sha256, signature_b64]):
        raise AuthError(
            "Missing required device authentication headers "
            "(X-Device-Id, X-Key-Id, X-Timestamp, X-Content-SHA256, X-Device-Signature).",
            code="MISSING_DEVICE_AUTH_HEADERS",
        )
    assert device_id_hdr and key_id and timestamp_hdr and signature_b64

    try:
        device_id = UUID(device_id_hdr)
    except ValueError as exc:
        raise AuthError("Invalid X-Device-Id UUID.", code="INVALID_DEVICE_ID") from exc

    try:
        ts_int = int(timestamp_hdr)
    except ValueError as exc:
        raise AuthError("Invalid X-Timestamp epoch integer.", code="INVALID_TIMESTAMP") from exc

    now_epoch = int(datetime.now(UTC).timestamp())
    if abs(now_epoch - ts_int) > settings.signature_max_skew_seconds:
        with db_session() as db:
            repo.record_ingestion_event(
                db,
                request_id=request_id,
                event_type="auth_failed",
                http_status=401,
                device_id=device_id if _device_exists(db, device_id) else None,
                error_code="SIGNATURE_EXPIRED",
            )
            db.commit()
        raise AuthError(
            "Device signature timestamp is outside the allowed replay window.",
            code="SIGNATURE_EXPIRED",
        )

    if len(content_sha256) != 64:
        raise AuthError("Invalid X-Content-SHA256 digest format.", code="INVALID_CONTENT_DIGEST")

    if actual_body_sha256 is not None and actual_body_sha256 != content_sha256:
        raise AuthError(
            "X-Content-SHA256 header does not match the actual request body digest.",
            code="CONTENT_DIGEST_MISMATCH",
        )

    with db_session() as db:
        ctx = repo.get_device_auth_context(db, device_id=device_id, key_id=key_id)
        if ctx is None:
            raise AuthError("Unknown device.", code="DEVICE_NOT_FOUND")

        if ctx["device_status"] == "revoked":
            repo.record_ingestion_event(
                db,
                request_id=request_id,
                event_type="device_revoked",
                http_status=403,
                device_id=device_id,
                error_code="DEVICE_REVOKED",
            )
            db.commit()
            raise ForbiddenError("Device has been revoked.", code="DEVICE_REVOKED")

        if ctx["device_status"] != "active" or ctx["owner_status"] != "active":
            raise ForbiddenError("Device or owner account is not active.", code="DEVICE_INACTIVE")

        if ctx["public_key_b64"] is None:
            repo.record_ingestion_event(
                db,
                request_id=request_id,
                event_type="auth_failed",
                http_status=401,
                device_id=device_id,
                error_code="UNKNOWN_DEVICE_KEY",
            )
            db.commit()
            raise AuthError("Unknown device signing key.", code="UNKNOWN_DEVICE_KEY")

        if ctx["key_status"] == "revoked":
            repo.record_ingestion_event(
                db,
                request_id=request_id,
                event_type="device_revoked",
                http_status=403,
                device_id=device_id,
                error_code="DEVICE_KEY_REVOKED",
            )
            db.commit()
            raise ForbiddenError("Device signing key has been revoked.", code="DEVICE_KEY_REVOKED")

        valid = verify_device_signature(
            public_key_b64=str(ctx["public_key_b64"]),
            signature_b64=signature_b64,
            method=request.method,
            path=request.url.path,
            timestamp=timestamp_hdr,
            content_sha256=content_sha256,
            device_id=str(device_id),
            key_id=key_id,
        )
        if not valid:
            repo.record_ingestion_event(
                db,
                request_id=request_id,
                event_type="auth_failed",
                http_status=401,
                device_id=device_id,
                error_code="INVALID_DEVICE_SIGNATURE",
            )
            db.commit()
            raise AuthError("Invalid device Ed25519 signature.", code="INVALID_DEVICE_SIGNATURE")

        return DevicePrincipal(
            device_id=device_id,
            owner_user_id=ctx["owner_user_id"],
            key_id=key_id,
            content_sha256=content_sha256,
        )


def _device_exists(db: Session, device_id: UUID) -> bool:
    return db.execute(
        text("SELECT 1 FROM devices WHERE id = :id"), {"id": device_id}
    ).first() is not None


async def require_device_signed_body(
    request: Request,
    settings: Settings = Depends(get_settings),
) -> DevicePrincipal:
    """Verify Ed25519 signature against the actual SHA-256 of a buffered request body."""
    body = await request.body()
    actual_sha256 = hashlib.sha256(body).hexdigest()
    return _verify_device_headers(request, settings, actual_body_sha256=actual_sha256)


def require_device_stream(
    request: Request,
    settings: Settings = Depends(get_settings),
) -> DevicePrincipal:
    """Verify Ed25519 headers without buffering the streaming body in memory.

    The streaming handler verifies actual bytes and SHA-256 incrementally against
    ``principal.content_sha256`` and the upload session's declared digest.
    """
    return _verify_device_headers(request, settings, actual_body_sha256=None)
