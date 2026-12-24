from __future__ import annotations

import base64
import binascii
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID, uuid4

from app.core.config import Settings
from app.core.errors import (
    ConflictError,
    HashMismatchError,
    IncompleteUploadError,
    NotFoundError,
    PayloadTooLargeError,
    ValidationAppError,
)
from app.db import repositories as repo
from app.db.session import db_session, set_rls_system
from app.schemas.contracts import (
    BookmarkEventContractV1,
    BookmarkResponse,
    FinalizeResponse,
    UploadSessionResponse,
)
from app.storage.base import BlobStore


def row_to_bookmark_response(row: dict[str, Any], *, skew_warn_ms: int) -> BookmarkResponse:
    skew_ms = int(row["clock_skew_ms"])
    return BookmarkResponse(
        id=row["id"],
        upload_session_id=row["upload_session_id"],
        owner_user_id=row["owner_user_id"],
        device_id=row["device_id"],
        device_event_id=row["device_event_id"],
        schema_version=row["schema_version"],
        firmware_version=row["firmware_version"],
        sequence_no=row["sequence_no"],
        bookmark_type=row["bookmark_type"],
        captured_at=row["captured_at"],
        server_received_at=row["server_received_at"],
        clock_skew_ms=skew_ms,
        clock_skew_warning=abs(skew_ms) > skew_warn_ms,
        duration_ms=row["duration_ms"],
        content_sha256=row["content_sha256"],
        byte_length=row["byte_length"],
        content_type=row["content_type"],
        transcript_hint=row["transcript_hint"],
        telemetry=row["telemetry"] or {},
        visibility=row["visibility"],
        share_with_twin=bool(row["share_with_twin"]),
        created_at=row["created_at"],
    )


def _validate_event_business_rules(
    event: BookmarkEventContractV1,
    *,
    authenticated_device_id: UUID,
    settings: Settings,
) -> None:
    if event.device_id is not None and event.device_id != authenticated_device_id:
        raise ValidationAppError(
            "Payload device_id does not match the authenticated X-Device-Id header.",
            code="DEVICE_ID_MISMATCH",
            details=[
                {
                    "field": "device_id",
                    "expected": str(authenticated_device_id),
                    "actual": str(event.device_id),
                }
            ],
        )

    if event.expected_bytes > settings.max_upload_bytes:
        raise PayloadTooLargeError(
            f"expected_bytes exceeds server limit of {settings.max_upload_bytes} bytes.",
            details=[
                {"max_bytes": settings.max_upload_bytes, "expected_bytes": event.expected_bytes}
            ],
        )

    now = datetime.now(UTC)
    future_limit = now + timedelta(seconds=settings.clock_skew_reject_future_seconds)
    if event.captured_at > future_limit:
        raise ValidationAppError(
            "captured_at is unreasonably far in the future.",
            code="CLOCK_SKEW_TOO_LARGE",
            details=[
                {
                    "field": "captured_at",
                    "captured_at": event.captured_at.isoformat(),
                    "server_time": now.isoformat(),
                }
            ],
        )


def _fingerprint_matches(existing: dict[str, Any], event: BookmarkEventContractV1) -> bool:
    """Verify idempotent retries carry identical payload digest, size, and type."""
    return (
        existing["payload_sha256"] == event.payload_sha256
        and int(existing["expected_bytes"]) == event.expected_bytes
        and existing["content_type"] == event.content_type
    )


def _session_to_response(
    session_row: dict[str, Any],
    *,
    idempotent_replay: bool,
    bookmark: BookmarkResponse | None = None,
) -> UploadSessionResponse:
    return UploadSessionResponse(
        upload_id=session_row["id"],
        device_id=session_row["device_id"],
        device_event_id=session_row["device_event_id"],
        status=session_row["status"],
        payload_sha256=session_row["payload_sha256"],
        expected_bytes=int(session_row["expected_bytes"]),
        received_bytes=int(session_row["received_bytes"]),
        content_type=session_row["content_type"],
        attempt_count=int(session_row["attempt_count"]),
        expires_at=session_row["expires_at"],
        idempotent_replay=idempotent_replay,
        bookmark=bookmark,
    )


def create_or_resume_upload_session(
    *,
    device_id: UUID,
    owner_user_id: UUID,
    request_id: UUID,
    event: BookmarkEventContractV1,
    settings: Settings,
) -> tuple[UploadSessionResponse, int]:
    _validate_event_business_rules(
        event, authenticated_device_id=device_id, settings=settings
    )
    now = datetime.now(UTC)
    expires_at = now + timedelta(seconds=settings.upload_session_ttl_seconds)
    metadata = event.model_dump(mode="json")

    with db_session() as db:
        set_rls_system(db)
        row, created = repo.insert_or_get_upload_session(
            db,
            upload_id=uuid4(),
            device_id=device_id,
            owner_user_id=owner_user_id,
            device_event_id=event.device_event_id,
            payload_sha256=event.payload_sha256,
            expected_bytes=event.expected_bytes,
            content_type=event.content_type,
            bookmark_metadata=metadata,
            expires_at=expires_at,
        )

        if not created:
            if not _fingerprint_matches(row, event):
                repo.record_ingestion_event(
                    db,
                    request_id=request_id,
                    event_type="idempotency_conflict",
                    http_status=409,
                    device_id=device_id,
                    device_event_id=event.device_event_id,
                    upload_session_id=row["id"],
                    error_code="IDEMPOTENCY_KEY_CONFLICT",
                    details={
                        "existing_sha256": row["payload_sha256"],
                        "incoming_sha256": event.payload_sha256,
                    },
                )
                db.commit()
                raise ConflictError(
                    "device_event_id was already registered with a different payload.",
                    code="IDEMPOTENCY_KEY_CONFLICT",
                    retryable=False,
                    details=[
                        {
                            "field": "device_event_id",
                            "device_event_id": str(event.device_event_id),
                        }
                    ],
                )

            bookmark_resp: BookmarkResponse | None = None
            if row["status"] == "expired":
                reopened = repo.reopen_expired_upload_session(
                    db,
                    upload_id=row["id"],
                    device_id=device_id,
                    bookmark_metadata=metadata,
                    expires_at=expires_at,
                )
                if reopened is not None:
                    row = reopened
                repo.record_ingestion_event(
                    db,
                    request_id=request_id,
                    event_type="session_resumed",
                    http_status=200,
                    device_id=device_id,
                    device_event_id=event.device_event_id,
                    upload_session_id=row["id"],
                    details={
                        "reopened_from": "expired",
                        "status": row["status"],
                        "attempt_count": row["attempt_count"],
                    },
                )
            elif row["status"] == "completed":
                existing_bkm = repo.get_bookmark_by_device_event(
                    db, device_id=device_id, device_event_id=event.device_event_id
                )
                if existing_bkm is not None:
                    bookmark_resp = row_to_bookmark_response(
                        existing_bkm, skew_warn_ms=settings.clock_skew_warn_seconds * 1000
                    )
                repo.record_ingestion_event(
                    db,
                    request_id=request_id,
                    event_type="idempotent_replay",
                    http_status=200,
                    device_id=device_id,
                    device_event_id=event.device_event_id,
                    upload_session_id=row["id"],
                    details={"stage": "session_create", "attempt_count": row["attempt_count"]},
                )
            else:
                repo.record_ingestion_event(
                    db,
                    request_id=request_id,
                    event_type="session_resumed",
                    http_status=200,
                    device_id=device_id,
                    device_event_id=event.device_event_id,
                    upload_session_id=row["id"],
                    details={"status": row["status"], "attempt_count": row["attempt_count"]},
                )

            return _session_to_response(row, idempotent_replay=True, bookmark=bookmark_resp), 200

        repo.record_ingestion_event(
            db,
            request_id=request_id,
            event_type="session_created",
            http_status=201,
            device_id=device_id,
            device_event_id=event.device_event_id,
            upload_session_id=row["id"],
            details={"expected_bytes": event.expected_bytes, "content_type": event.content_type},
        )
        return _session_to_response(row, idempotent_replay=False), 201


async def store_upload_stream(
    *,
    upload_id: UUID,
    device_id: UUID,
    request_id: UUID,
    header_content_sha256: str,
    chunks: AsyncIterator[bytes],
    blob_store: BlobStore,
    settings: Settings,
) -> UploadSessionResponse:
    with db_session() as db:
        session_row = repo.get_upload_session_for_device(
            db, upload_id=upload_id, device_id=device_id
        )
        if session_row is None:
            raise NotFoundError("Upload session not found.", code="UPLOAD_SESSION_NOT_FOUND")
        if session_row["status"] == "completed":
            # Already finalized — safe idempotent replay.
            return _session_to_response(session_row, idempotent_replay=True)
        if session_row["status"] in {"aborted", "expired"}:
            raise ConflictError(
                f"Upload session is in terminal state '{session_row['status']}'.",
                code="UPLOAD_SESSION_CLOSED",
                retryable=False,
            )
        if session_row["expires_at"] < datetime.now(UTC):
            raise ConflictError(
                "Upload session has expired.",
                code="UPLOAD_SESSION_EXPIRED",
                retryable=False,
            )
        expected_sha256 = str(session_row["payload_sha256"])
        expected_bytes = int(session_row["expected_bytes"])
        device_event_id = session_row["device_event_id"]

    if header_content_sha256.lower() != expected_sha256:
        with db_session() as db:
            repo.record_ingestion_event(
                db,
                request_id=request_id,
                event_type="hash_mismatch",
                http_status=422,
                device_id=device_id,
                device_event_id=device_event_id,
                upload_session_id=upload_id,
                error_code="PAYLOAD_HASH_MISMATCH",
                details={
                    "declared_session_sha256": expected_sha256,
                    "header_content_sha256": header_content_sha256.lower(),
                },
            )
        raise HashMismatchError(
            "X-Content-SHA256 does not match the digest declared when creating the upload session.",
            details=[
                {
                    "field": "X-Content-SHA256",
                    "expected": expected_sha256,
                    "actual": header_content_sha256.lower(),
                }
            ],
        )

    try:
        stored = await blob_store.put_stream(
            chunks,
            expected_sha256=expected_sha256,
            expected_bytes=expected_bytes,
            max_bytes=settings.max_upload_bytes,
        )
    except IncompleteUploadError as exc:
        event_type = "size_mismatch" if exc.code == "PAYLOAD_SIZE_MISMATCH" else "blob_truncated"
        with db_session() as db:
            repo.record_ingestion_event(
                db,
                request_id=request_id,
                event_type=event_type,
                http_status=exc.status_code,
                device_id=device_id,
                device_event_id=device_event_id,
                upload_session_id=upload_id,
                error_code=exc.code,
                details={"details": exc.details},
            )
        raise
    except HashMismatchError as exc:
        with db_session() as db:
            repo.record_ingestion_event(
                db,
                request_id=request_id,
                event_type="hash_mismatch",
                http_status=exc.status_code,
                device_id=device_id,
                device_event_id=device_event_id,
                upload_session_id=upload_id,
                error_code=exc.code,
                details={"details": exc.details},
            )
        raise
    except Exception as exc:
        # Handles ClientDisconnect / mid-stream socket drops cleanly.
        with db_session() as db:
            repo.record_ingestion_event(
                db,
                request_id=request_id,
                event_type="blob_truncated",
                http_status=400,
                device_id=device_id,
                device_event_id=device_event_id,
                upload_session_id=upload_id,
                error_code="CLIENT_DISCONNECTED",
                details={"reason": type(exc).__name__},
            )
        raise IncompleteUploadError(
            "Connection dropped before the full upload payload was received. Safe to retry.",
            code="CLIENT_DISCONNECTED",
            retryable=True,
        ) from exc

    with db_session() as db:
        updated = repo.mark_upload_blob_received(
            db,
            upload_id=upload_id,
            device_id=device_id,
            storage_key=stored.storage_key,
            received_bytes=stored.byte_length,
        )
        if updated is None:
            current = repo.get_upload_session_for_device(
                db, upload_id=upload_id, device_id=device_id
            )
            if current is not None and current["status"] == "completed":
                return _session_to_response(current, idempotent_replay=True)
            raise ConflictError(
                "Upload session could not accept bytes in its current state.",
                code="UPLOAD_SESSION_CLOSED",
                retryable=False,
            )
        repo.record_ingestion_event(
            db,
            request_id=request_id,
            event_type="blob_received",
            http_status=200,
            device_id=device_id,
            device_event_id=device_event_id,
            upload_session_id=upload_id,
            details={"byte_length": stored.byte_length, "storage_key": stored.storage_key},
        )
        return _session_to_response(updated, idempotent_replay=False)


def finalize_upload_session(
    *,
    upload_id: UUID,
    device_id: UUID,
    request_id: UUID,
    blob_store: BlobStore,
    settings: Settings,
) -> tuple[FinalizeResponse, int]:
    """Atomically promote a verified upload session into exactly one bookmark."""
    with db_session() as db:
        set_rls_system(db)
        session_row = repo.get_upload_session_for_device(
            db, upload_id=upload_id, device_id=device_id, for_update=True
        )
        if session_row is None:
            raise NotFoundError("Upload session not found.", code="UPLOAD_SESSION_NOT_FOUND")

        device_event_id = session_row["device_event_id"]

        if session_row["status"] == "completed":
            existing = repo.get_bookmark_by_device_event(
                db, device_id=device_id, device_event_id=device_event_id
            )
            assert existing is not None
            repo.record_ingestion_event(
                db,
                request_id=request_id,
                event_type="idempotent_replay",
                http_status=200,
                device_id=device_id,
                device_event_id=device_event_id,
                upload_session_id=upload_id,
                details={"stage": "finalize", "bookmark_id": str(existing["id"])},
            )
            return (
                FinalizeResponse(
                    idempotent_replay=True,
                    bookmark=row_to_bookmark_response(
                        existing, skew_warn_ms=settings.clock_skew_warn_seconds * 1000
                    ),
                ),
                200,
            )

        if session_row["status"] in {"aborted", "expired"}:
            raise ConflictError(
                f"Cannot finalize upload session in state '{session_row['status']}'.",
                code="UPLOAD_SESSION_CLOSED",
                retryable=False,
            )

        if session_row["status"] != "uploaded" or not session_row["storage_key"]:
            raise IncompleteUploadError(
                "Upload payload has not been completely received yet.",
                code="UPLOAD_INCOMPLETE",
                retryable=True,
                details=[
                    {
                        "status": session_row["status"],
                        "expected_bytes": int(session_row["expected_bytes"]),
                        "received_bytes": int(session_row["received_bytes"]),
                    }
                ],
            )

        if not blob_store.exists(session_row["storage_key"]):
            raise IncompleteUploadError(
                "Verified payload object is missing from storage; please re-upload content.",
                code="STORAGE_OBJECT_MISSING",
                retryable=True,
            )

        meta = BookmarkEventContractV1.model_validate(session_row["bookmark_metadata"])
        server_received_at = datetime.now(UTC)
        clock_skew_ms = int((server_received_at - meta.captured_at).total_seconds() * 1000)

        bookmark_row, created_new = repo.insert_bookmark_idempotent(
            db,
            bookmark_id=uuid4(),
            upload_session_id=upload_id,
            owner_user_id=session_row["owner_user_id"],
            device_id=device_id,
            device_event_id=device_event_id,
            schema_version=meta.schema_version,
            firmware_version=meta.firmware_version,
            sequence_no=meta.sequence_no,
            bookmark_type=meta.bookmark_type,
            captured_at=meta.captured_at,
            server_received_at=server_received_at,
            clock_skew_ms=clock_skew_ms,
            duration_ms=meta.duration_ms,
            content_sha256=str(session_row["payload_sha256"]),
            byte_length=int(session_row["expected_bytes"]),
            content_type=str(session_row["content_type"]),
            storage_key=str(session_row["storage_key"]),
            transcript_hint=meta.transcript_hint,
            telemetry=meta.telemetry.model_dump(exclude_none=True),
            share_with_twin=meta.share_with_twin,
        )
        repo.mark_upload_completed(db, upload_id=upload_id)

        event_type = "finalized" if created_new else "idempotent_replay"
        http_status = 201 if created_new else 200
        repo.record_ingestion_event(
            db,
            request_id=request_id,
            event_type=event_type,
            http_status=http_status,
            device_id=device_id,
            device_event_id=device_event_id,
            upload_session_id=upload_id,
            details={"bookmark_id": str(bookmark_row["id"]), "clock_skew_ms": clock_skew_ms},
        )
        return (
            FinalizeResponse(
                idempotent_replay=not created_new,
                bookmark=row_to_bookmark_response(
                    bookmark_row, skew_warn_ms=settings.clock_skew_warn_seconds * 1000
                ),
            ),
            http_status,
        )


def ingest_inline_bookmark(
    *,
    device_id: UUID,
    owner_user_id: UUID,
    request_id: UUID,
    event: BookmarkEventContractV1,
    payload_b64: str,
    blob_store: BlobStore,
    settings: Settings,
) -> tuple[FinalizeResponse, int]:
    """Single-request upload convenience path using the exact same two-phase core."""
    try:
        raw_bytes = base64.b64decode(payload_b64, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValidationAppError(
            "payload_b64 is not valid base64 data.",
            code="INVALID_BASE64",
            details=[{"field": "payload_b64"}],
        ) from exc

    session_resp, _ = create_or_resume_upload_session(
        device_id=device_id,
        owner_user_id=owner_user_id,
        request_id=request_id,
        event=event,
        settings=settings,
    )
    if session_resp.status == "completed" and session_resp.bookmark is not None:
        return FinalizeResponse(idempotent_replay=True, bookmark=session_resp.bookmark), 200

    stored = blob_store.put_bytes(
        raw_bytes,
        expected_sha256=event.payload_sha256,
        expected_bytes=event.expected_bytes,
        max_bytes=settings.max_upload_bytes,
    )
    with db_session() as db:
        repo.mark_upload_blob_received(
            db,
            upload_id=session_resp.upload_id,
            device_id=device_id,
            storage_key=stored.storage_key,
            received_bytes=stored.byte_length,
        )
        repo.record_ingestion_event(
            db,
            request_id=request_id,
            event_type="blob_received",
            http_status=200,
            device_id=device_id,
            device_event_id=event.device_event_id,
            upload_session_id=session_resp.upload_id,
            details={"byte_length": stored.byte_length, "inline": True},
        )

    return finalize_upload_session(
        upload_id=session_resp.upload_id,
        device_id=device_id,
        request_id=request_id,
        blob_store=blob_store,
        settings=settings,
    )
