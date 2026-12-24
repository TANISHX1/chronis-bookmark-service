from __future__ import annotations

import json
from datetime import datetime
from typing import Any
from uuid import UUID

from sqlalchemy import text
from sqlalchemy.orm import Session

RowDict = dict[str, Any]


def _one(session: Session, sql: str, params: dict[str, Any]) -> RowDict | None:
    row = session.execute(text(sql), params).mappings().first()
    return dict(row) if row is not None else None


def _all(session: Session, sql: str, params: dict[str, Any]) -> list[RowDict]:
    return [dict(r) for r in session.execute(text(sql), params).mappings().all()]


# ---------------------------------------------------------------------------
# Users & Revoked Tokens
# ---------------------------------------------------------------------------

def create_user(
    session: Session,
    *,
    user_id: UUID,
    email: str,
    password_hash: str,
) -> RowDict | None:
    return _one(
        session,
        """
        INSERT INTO users (id, email, password_hash)
        VALUES (:id, :email, :password_hash)
        ON CONFLICT (email) DO NOTHING
        RETURNING id, email, status, created_at
        """,
        {"id": user_id, "email": email.lower(), "password_hash": password_hash},
    )


def get_user_by_email(session: Session, email: str) -> RowDict | None:
    return _one(
        session,
        """
        SELECT id, email, password_hash, status, created_at
        FROM users
        WHERE email = :email
        """,
        {"email": email.lower()},
    )


def get_user_by_id(session: Session, user_id: UUID) -> RowDict | None:
    return _one(
        session,
        """
        SELECT id, email, status, created_at
        FROM users
        WHERE id = :id
        """,
        {"id": user_id},
    )


def revoke_token(session: Session, *, jti: UUID, user_id: UUID, expires_at: datetime) -> None:
    session.execute(
        text(
            """
            INSERT INTO revoked_tokens (jti, user_id, expires_at)
            VALUES (:jti, :user_id, :expires_at)
            ON CONFLICT (jti) DO NOTHING
            """
        ),
        {"jti": jti, "user_id": user_id, "expires_at": expires_at},
    )


def is_token_revoked(session: Session, jti: UUID) -> bool:
    row = session.execute(
        text("SELECT 1 FROM revoked_tokens WHERE jti = :jti"),
        {"jti": jti},
    ).first()
    return row is not None


# ---------------------------------------------------------------------------
# Devices & Ed25519 Keys
# ---------------------------------------------------------------------------

def create_device_with_key(
    session: Session,
    *,
    device_id: UUID,
    owner_user_id: UUID,
    hardware_serial: str,
    label: str,
    key_row_id: UUID,
    key_id: str,
    public_key_b64: str,
) -> RowDict:
    device = _one(
        session,
        """
        INSERT INTO devices (id, owner_user_id, hardware_serial, label)
        VALUES (:id, :owner_user_id, :hardware_serial, :label)
        RETURNING id, owner_user_id, hardware_serial, label, status, created_at, revoked_at
        """,
        {
            "id": device_id,
            "owner_user_id": owner_user_id,
            "hardware_serial": hardware_serial,
            "label": label,
        },
    )
    assert device is not None
    key = _one(
        session,
        """
        INSERT INTO device_keys (id, device_id, key_id, public_key_b64)
        VALUES (:id, :device_id, :key_id, :public_key_b64)
        RETURNING key_id, public_key_b64, status, created_at, revoked_at
        """,
        {
            "id": key_row_id,
            "device_id": device_id,
            "key_id": key_id,
            "public_key_b64": public_key_b64,
        },
    )
    assert key is not None
    device["active_key_id"] = key["key_id"]
    return device


def list_devices_for_owner(session: Session, owner_user_id: UUID) -> list[RowDict]:
    return _all(
        session,
        """
        SELECT d.id, d.owner_user_id, d.hardware_serial, d.label, d.status,
               d.created_at, d.revoked_at,
               (
                   SELECT dk.key_id FROM device_keys dk
                   WHERE dk.device_id = d.id AND dk.status = 'active'
                   ORDER BY dk.created_at DESC
                   LIMIT 1
               ) AS active_key_id
        FROM devices d
        WHERE d.owner_user_id = :owner_user_id
        ORDER BY d.created_at DESC
        """,
        {"owner_user_id": owner_user_id},
    )


def get_device_for_owner(
    session: Session, *, device_id: UUID, owner_user_id: UUID
) -> RowDict | None:
    return _one(
        session,
        """
        SELECT id, owner_user_id, hardware_serial, label, status, created_at, revoked_at
        FROM devices
        WHERE id = :device_id AND owner_user_id = :owner_user_id
        """,
        {"device_id": device_id, "owner_user_id": owner_user_id},
    )


def get_device_auth_context(session: Session, *, device_id: UUID, key_id: str) -> RowDict | None:
    return _one(
        session,
        """
        SELECT d.id AS device_id,
               d.owner_user_id,
               d.status AS device_status,
               d.revoked_at AS device_revoked_at,
               dk.key_id,
               dk.public_key_b64,
               dk.status AS key_status,
               dk.revoked_at AS key_revoked_at,
               u.status AS owner_status
        FROM devices d
        LEFT JOIN device_keys dk
               ON dk.device_id = d.id AND dk.key_id = :key_id
        JOIN users u ON u.id = d.owner_user_id
        WHERE d.id = :device_id
        """,
        {"device_id": device_id, "key_id": key_id},
    )


def revoke_device(session: Session, *, device_id: UUID, owner_user_id: UUID) -> RowDict | None:
    device = _one(
        session,
        """
        UPDATE devices
        SET status = 'revoked',
            revoked_at = COALESCE(revoked_at, now())
        WHERE id = :device_id AND owner_user_id = :owner_user_id
        RETURNING id, owner_user_id, hardware_serial, label, status, created_at, revoked_at
        """,
        {"device_id": device_id, "owner_user_id": owner_user_id},
    )
    if device is None:
        return None
    session.execute(
        text(
            """
            UPDATE device_keys
            SET status = 'revoked',
                revoked_at = COALESCE(revoked_at, now())
            WHERE device_id = :device_id AND status = 'active'
            """
        ),
        {"device_id": device_id},
    )
    session.execute(
        text(
            """
            UPDATE upload_sessions
            SET status = 'aborted',
                updated_at = now()
            WHERE device_id = :device_id AND status IN ('pending', 'uploaded')
            """
        ),
        {"device_id": device_id},
    )
    return device


def rotate_device_key(
    session: Session,
    *,
    device_id: UUID,
    owner_user_id: UUID,
    new_key_row_id: UUID,
    new_key_id: str,
    new_public_key_b64: str,
) -> RowDict | None:
    device = get_device_for_owner(session, device_id=device_id, owner_user_id=owner_user_id)
    if device is None or device["status"] != "active":
        return None
    session.execute(
        text(
            """
            UPDATE device_keys
            SET status = 'revoked',
                revoked_at = COALESCE(revoked_at, now())
            WHERE device_id = :device_id AND status = 'active'
            """
        ),
        {"device_id": device_id},
    )
    return _one(
        session,
        """
        INSERT INTO device_keys (id, device_id, key_id, public_key_b64)
        VALUES (:id, :device_id, :key_id, :public_key_b64)
        RETURNING key_id, public_key_b64, status, created_at, revoked_at
        """,
        {
            "id": new_key_row_id,
            "device_id": device_id,
            "key_id": new_key_id,
            "public_key_b64": new_public_key_b64,
        },
    )


# ---------------------------------------------------------------------------
# Upload Sessions (Idempotent Two-Phase Staging)
# ---------------------------------------------------------------------------

_SESSION_COLS = """
    id, device_id, owner_user_id, device_event_id, payload_sha256,
    expected_bytes, received_bytes, content_type, storage_key, status,
    bookmark_metadata, attempt_count, expires_at, created_at, updated_at, completed_at
"""


def insert_or_get_upload_session(
    session: Session,
    *,
    upload_id: UUID,
    device_id: UUID,
    owner_user_id: UUID,
    device_event_id: UUID,
    payload_sha256: str,
    expected_bytes: int,
    content_type: str,
    bookmark_metadata: dict[str, Any],
    expires_at: datetime,
) -> tuple[RowDict, bool]:
    """Atomically create a new upload session or lock & return the existing one."""
    created = _one(
        session,
        f"""
        INSERT INTO upload_sessions (
            id, device_id, owner_user_id, device_event_id,
            payload_sha256, expected_bytes, content_type,
            bookmark_metadata, expires_at
        )
        VALUES (
            :id, :device_id, :owner_user_id, :device_event_id,
            :payload_sha256, :expected_bytes, :content_type,
            CAST(:bookmark_metadata AS jsonb), :expires_at
        )
        ON CONFLICT (device_id, device_event_id) DO NOTHING
        RETURNING {_SESSION_COLS}
        """,
        {
            "id": upload_id,
            "device_id": device_id,
            "owner_user_id": owner_user_id,
            "device_event_id": device_event_id,
            "payload_sha256": payload_sha256,
            "expected_bytes": expected_bytes,
            "content_type": content_type,
            "bookmark_metadata": json.dumps(bookmark_metadata, sort_keys=True),
            "expires_at": expires_at,
        },
    )
    if created is not None:
        return created, True

    existing = _one(
        session,
        f"""
        UPDATE upload_sessions
        SET attempt_count = attempt_count + 1,
            updated_at = now()
        WHERE device_id = :device_id AND device_event_id = :device_event_id
        RETURNING {_SESSION_COLS}
        """,
        {"device_id": device_id, "device_event_id": device_event_id},
    )
    assert existing is not None
    return existing, False


def get_upload_session_for_device(
    session: Session, *, upload_id: UUID, device_id: UUID, for_update: bool = False
) -> RowDict | None:
    lock_clause = "FOR UPDATE" if for_update else ""
    return _one(
        session,
        f"""
        SELECT {_SESSION_COLS}
        FROM upload_sessions
        WHERE id = :upload_id AND device_id = :device_id
        {lock_clause}
        """,
        {"upload_id": upload_id, "device_id": device_id},
    )


def reopen_expired_upload_session(
    session: Session,
    *,
    upload_id: UUID,
    device_id: UUID,
    bookmark_metadata: dict[str, Any],
    expires_at: datetime,
) -> RowDict | None:
    """Safely reopen an expired session when the device retries the same event."""
    return _one(
        session,
        f"""
        UPDATE upload_sessions
        SET status = 'pending',
            received_bytes = 0,
            storage_key = NULL,
            bookmark_metadata = CAST(:bookmark_metadata AS jsonb),
            expires_at = :expires_at,
            updated_at = now()
        WHERE id = :upload_id
          AND device_id = :device_id
          AND status = 'expired'
        RETURNING {_SESSION_COLS}
        """,
        {
            "upload_id": upload_id,
            "device_id": device_id,
            "bookmark_metadata": json.dumps(bookmark_metadata, sort_keys=True),
            "expires_at": expires_at,
        },
    )


def mark_upload_blob_received(
    session: Session,
    *,
    upload_id: UUID,
    device_id: UUID,
    storage_key: str,
    received_bytes: int,
) -> RowDict | None:
    return _one(
        session,
        f"""
        UPDATE upload_sessions
        SET status = 'uploaded',
            storage_key = :storage_key,
            received_bytes = :received_bytes,
            updated_at = now()
        WHERE id = :upload_id
          AND device_id = :device_id
          AND status IN ('pending', 'uploaded')
        RETURNING {_SESSION_COLS}
        """,
        {
            "upload_id": upload_id,
            "device_id": device_id,
            "storage_key": storage_key,
            "received_bytes": received_bytes,
        },
    )


# ---------------------------------------------------------------------------
# Bookmarks (Atomic Finalize + Owner/Grant/Twin Queries)
# ---------------------------------------------------------------------------

_BOOKMARK_COLS = """
    b.id, b.upload_session_id, b.owner_user_id, b.device_id, b.device_event_id,
    b.schema_version, b.firmware_version, b.sequence_no, b.bookmark_type,
    b.captured_at, b.server_received_at, b.clock_skew_ms, b.duration_ms,
    b.content_sha256, b.byte_length, b.content_type, b.storage_key,
    b.transcript_hint, b.telemetry, b.visibility, b.share_with_twin,
    b.deleted_at, b.created_at
"""


def insert_bookmark_idempotent(
    session: Session,
    *,
    bookmark_id: UUID,
    upload_session_id: UUID,
    owner_user_id: UUID,
    device_id: UUID,
    device_event_id: UUID,
    schema_version: str,
    firmware_version: str,
    sequence_no: int | None,
    bookmark_type: str,
    captured_at: datetime,
    server_received_at: datetime,
    clock_skew_ms: int,
    duration_ms: int,
    content_sha256: str,
    byte_length: int,
    content_type: str,
    storage_key: str,
    transcript_hint: str | None,
    telemetry: dict[str, Any],
    share_with_twin: bool,
) -> tuple[RowDict, bool]:
    """Insert bookmark guarded by UNIQUE (device_id, device_event_id).

    Returns (bookmark_row, created_new).
    """
    inserted = _one(
        session,
        f"""
        INSERT INTO bookmarks AS b (
            id, upload_session_id, owner_user_id, device_id, device_event_id,
            schema_version, firmware_version, sequence_no, bookmark_type,
            captured_at, server_received_at, clock_skew_ms, duration_ms,
            content_sha256, byte_length, content_type, storage_key,
            transcript_hint, telemetry, share_with_twin
        )
        VALUES (
            :id, :upload_session_id, :owner_user_id, :device_id, :device_event_id,
            :schema_version, :firmware_version, :sequence_no, :bookmark_type,
            :captured_at, :server_received_at, :clock_skew_ms, :duration_ms,
            :content_sha256, :byte_length, :content_type, :storage_key,
            :transcript_hint, CAST(:telemetry AS jsonb), :share_with_twin
        )
        ON CONFLICT (device_id, device_event_id) DO NOTHING
        RETURNING {_BOOKMARK_COLS}
        """,
        {
            "id": bookmark_id,
            "upload_session_id": upload_session_id,
            "owner_user_id": owner_user_id,
            "device_id": device_id,
            "device_event_id": device_event_id,
            "schema_version": schema_version,
            "firmware_version": firmware_version,
            "sequence_no": sequence_no,
            "bookmark_type": bookmark_type,
            "captured_at": captured_at,
            "server_received_at": server_received_at,
            "clock_skew_ms": clock_skew_ms,
            "duration_ms": duration_ms,
            "content_sha256": content_sha256,
            "byte_length": byte_length,
            "content_type": content_type,
            "storage_key": storage_key,
            "transcript_hint": transcript_hint,
            "telemetry": json.dumps(telemetry, sort_keys=True),
            "share_with_twin": share_with_twin,
        },
    )
    if inserted is not None:
        return inserted, True

    existing = get_bookmark_by_device_event(
        session, device_id=device_id, device_event_id=device_event_id
    )
    assert existing is not None
    return existing, False


def mark_upload_completed(session: Session, *, upload_id: UUID) -> None:
    session.execute(
        text(
            """
            UPDATE upload_sessions
            SET status = 'completed',
                completed_at = COALESCE(completed_at, now()),
                updated_at = now()
            WHERE id = :upload_id
            """
        ),
        {"upload_id": upload_id},
    )


def get_bookmark_by_device_event(
    session: Session, *, device_id: UUID, device_event_id: UUID
) -> RowDict | None:
    return _one(
        session,
        f"""
        SELECT {_BOOKMARK_COLS}
        FROM bookmarks b
        WHERE b.device_id = :device_id AND b.device_event_id = :device_event_id
        """,
        {"device_id": device_id, "device_event_id": device_event_id},
    )


def get_bookmark_for_user(
    session: Session, *, bookmark_id: UUID, user_id: UUID
) -> RowDict | None:
    """Return bookmark if caller is the owner OR holds an active share grant."""
    return _one(
        session,
        f"""
        SELECT {_BOOKMARK_COLS}
        FROM bookmarks b
        WHERE b.id = :bookmark_id
          AND b.deleted_at IS NULL
          AND (
              b.owner_user_id = :user_id
              OR EXISTS (
                  SELECT 1
                  FROM bookmark_grants bg
                  WHERE bg.bookmark_id = b.id
                    AND bg.grantee_user_id = :user_id
                    AND bg.revoked_at IS NULL
              )
          )
        """,
        {"bookmark_id": bookmark_id, "user_id": user_id},
    )


def list_bookmarks_for_owner(
    session: Session, *, owner_user_id: UUID, limit: int, offset: int
) -> list[RowDict]:
    return _all(
        session,
        f"""
        SELECT {_BOOKMARK_COLS}
        FROM bookmarks b
        WHERE b.owner_user_id = :owner_user_id
          AND b.deleted_at IS NULL
        ORDER BY b.captured_at DESC, b.id DESC
        LIMIT :limit OFFSET :offset
        """,
        {"owner_user_id": owner_user_id, "limit": limit, "offset": offset},
    )


def list_twin_knowledge(
    session: Session, *, owner_user_id: UUID, limit: int, offset: int
) -> list[RowDict]:
    return _all(
        session,
        f"""
        SELECT {_BOOKMARK_COLS}
        FROM bookmarks b
        WHERE b.owner_user_id = :owner_user_id
          AND b.share_with_twin = TRUE
          AND b.deleted_at IS NULL
        ORDER BY b.captured_at DESC, b.id DESC
        LIMIT :limit OFFSET :offset
        """,
        {"owner_user_id": owner_user_id, "limit": limit, "offset": offset},
    )


def update_bookmark_sharing(
    session: Session,
    *,
    bookmark_id: UUID,
    owner_user_id: UUID,
    visibility: str | None,
    share_with_twin: bool | None,
) -> RowDict | None:
    return _one(
        session,
        f"""
        UPDATE bookmarks b
        SET visibility = COALESCE(:visibility, b.visibility),
            share_with_twin = COALESCE(:share_with_twin, b.share_with_twin)
        WHERE b.id = :bookmark_id
          AND b.owner_user_id = :owner_user_id
          AND b.deleted_at IS NULL
        RETURNING {_BOOKMARK_COLS}
        """,
        {
            "bookmark_id": bookmark_id,
            "owner_user_id": owner_user_id,
            "visibility": visibility,
            "share_with_twin": share_with_twin,
        },
    )


def soft_delete_bookmark(
    session: Session, *, bookmark_id: UUID, owner_user_id: UUID
) -> bool:
    row = session.execute(
        text(
            """
            UPDATE bookmarks
            SET deleted_at = now(),
                share_with_twin = FALSE
            WHERE id = :bookmark_id
              AND owner_user_id = :owner_user_id
              AND deleted_at IS NULL
            RETURNING id
            """
        ),
        {"bookmark_id": bookmark_id, "owner_user_id": owner_user_id},
    ).first()
    if row is None:
        return False
    session.execute(
        text(
            """
            UPDATE bookmark_grants
            SET revoked_at = COALESCE(revoked_at, now())
            WHERE bookmark_id = :bookmark_id AND revoked_at IS NULL
            """
        ),
        {"bookmark_id": bookmark_id},
    )
    return True


# ---------------------------------------------------------------------------
# Revocable Share Grants
# ---------------------------------------------------------------------------

def create_grant(
    session: Session,
    *,
    grant_id: UUID,
    bookmark_id: UUID,
    owner_user_id: UUID,
    grantee_user_id: UUID,
) -> RowDict | None:
    return _one(
        session,
        """
        INSERT INTO bookmark_grants (id, bookmark_id, owner_user_id, grantee_user_id)
        VALUES (:id, :bookmark_id, :owner_user_id, :grantee_user_id)
        ON CONFLICT (bookmark_id, grantee_user_id) WHERE revoked_at IS NULL
        DO NOTHING
        RETURNING id, bookmark_id, owner_user_id, grantee_user_id, created_at, revoked_at
        """,
        {
            "id": grant_id,
            "bookmark_id": bookmark_id,
            "owner_user_id": owner_user_id,
            "grantee_user_id": grantee_user_id,
        },
    )


def revoke_grant(
    session: Session,
    *,
    grant_id: UUID,
    bookmark_id: UUID,
    owner_user_id: UUID,
) -> bool:
    row = session.execute(
        text(
            """
            UPDATE bookmark_grants
            SET revoked_at = now()
            WHERE id = :grant_id
              AND bookmark_id = :bookmark_id
              AND owner_user_id = :owner_user_id
              AND revoked_at IS NULL
            RETURNING id
            """
        ),
        {
            "grant_id": grant_id,
            "bookmark_id": bookmark_id,
            "owner_user_id": owner_user_id,
        },
    ).first()
    return row is not None


# ---------------------------------------------------------------------------
# Audit Ledger & Reconciler
# ---------------------------------------------------------------------------

def record_ingestion_event(
    session: Session,
    *,
    request_id: UUID,
    event_type: str,
    http_status: int,
    device_id: UUID | None = None,
    device_event_id: UUID | None = None,
    upload_session_id: UUID | None = None,
    actor_user_id: UUID | None = None,
    error_code: str | None = None,
    details: dict[str, Any] | None = None,
) -> None:
    session.execute(
        text(
            """
            INSERT INTO ingestion_events (
                request_id, device_id, device_event_id, upload_session_id,
                actor_user_id, event_type, http_status, error_code, details
            )
            VALUES (
                :request_id, :device_id, :device_event_id, :upload_session_id,
                :actor_user_id, :event_type, :http_status, :error_code,
                CAST(:details AS jsonb)
            )
            """
        ),
        {
            "request_id": request_id,
            "device_id": device_id,
            "device_event_id": device_event_id,
            "upload_session_id": upload_session_id,
            "actor_user_id": actor_user_id,
            "event_type": event_type,
            "http_status": http_status,
            "error_code": error_code,
            "details": json.dumps(details or {}, sort_keys=True),
        },
    )


def get_event_trace(
    session: Session, *, device_id: UUID, device_event_id: UUID
) -> list[RowDict]:
    return _all(
        session,
        """
        SELECT id, request_id, device_id, device_event_id, upload_session_id,
               actor_user_id, event_type, http_status, error_code, details, created_at
        FROM ingestion_events
        WHERE device_id = :device_id AND device_event_id = :device_event_id
        ORDER BY created_at ASC, id ASC
        """,
        {"device_id": device_id, "device_event_id": device_event_id},
    )


def expire_stale_upload_sessions(session: Session, *, now_utc: datetime) -> list[RowDict]:
    return _all(
        session,
        """
        UPDATE upload_sessions
        SET status = 'expired',
            updated_at = now()
        WHERE status IN ('pending', 'uploaded')
          AND expires_at < :now_utc
        RETURNING id, device_id, device_event_id, storage_key
        """,
        {"now_utc": now_utc},
    )
