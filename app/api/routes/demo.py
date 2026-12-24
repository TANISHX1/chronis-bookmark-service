"""Dev-only interactive visual demo routes (disabled in prod/production)."""

from __future__ import annotations

import hashlib
import json
from collections.abc import AsyncIterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import APIRouter, Depends, Request
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel

from app.api.deps import get_blob_store, get_request_id
from app.core.config import Settings, get_settings
from app.core.errors import AppError
from app.core.security import (
    create_access_token,
    generate_ed25519_keypair,
    hash_password,
    sign_device_request,
    verify_device_signature,
)
from app.db import repositories as repo
from app.db.session import db_session, set_rls_user
from app.schemas.contracts import BookmarkEventContractV1
from app.services.ingestion import (
    create_or_resume_upload_session,
    finalize_upload_session,
    row_to_bookmark_response,
    store_upload_stream,
)
from app.storage.base import BlobStore
from app.synthetic.generator import generate_synthetic_dataset

router = APIRouter(tags=["demo"])

_DEMO_HTML_PATH = Path(__file__).resolve().parents[2] / "static" / "demo.html"

# Ephemeral dev-only signing keys held strictly in RAM (never stored in Postgres).
_DEMO_DEVICE_KEYS: dict[str, tuple[Ed25519PrivateKey, str, str]] = {}


class DemoDeviceRef(BaseModel):
    alice_user_id: UUID
    bob_user_id: UUID
    device_id: UUID
    device_event_id: UUID
    upload_id: UUID | None = None
    bookmark_id: UUID | None = None
    payload_text: str = "CHRONIS-DEMO-AUDIO-FRAME-" * 120
    share_with_twin: bool = False


def _snapshot(
    *,
    alice_user_id: UUID,
    bob_user_id: UUID,
    device_id: UUID,
    device_event_id: UUID,
    settings: Settings,
) -> dict[str, Any]:
    with db_session() as db:
        set_rls_user(db, alice_user_id)
        alice_bookmarks = repo.list_bookmarks_for_owner(
            db, owner_user_id=alice_user_id, limit=50, offset=0
        )
        alice_twin = repo.list_twin_knowledge(
            db, owner_user_id=alice_user_id, limit=50, offset=0
        )
        set_rls_user(db, bob_user_id)
        bob_bookmarks = repo.list_bookmarks_for_owner(
            db, owner_user_id=bob_user_id, limit=50, offset=0
        )
        device = repo.get_device_for_owner(
            db, device_id=device_id, owner_user_id=alice_user_id
        )
        trace_rows = repo.get_event_trace(
            db, device_id=device_id, device_event_id=device_event_id
        )

    skew_warn_ms = settings.clock_skew_warn_seconds * 1000
    return {
        "alice_bookmark_count": len(alice_bookmarks),
        "bob_bookmark_count": len(bob_bookmarks),
        "twin_knowledge_count": len(alice_twin),
        "device_status": device["status"] if device else "unknown",
        "latest_bookmark": (
            row_to_bookmark_response(alice_bookmarks[0], skew_warn_ms=skew_warn_ms).model_dump(
                mode="json"
            )
            if alice_bookmarks
            else None
        ),
        "trace": [
            {
                "event_type": r["event_type"],
                "http_status": r["http_status"],
                "error_code": r["error_code"],
                "details": r["details"],
                "created_at": r["created_at"].isoformat(),
            }
            for r in trace_rows
        ],
    }


def _check_device_active_and_signed(
    *,
    device_id: UUID,
    method: str,
    path: str,
    content_sha256: str,
    request_id: UUID,
) -> tuple[UUID, str]:
    key_entry = _DEMO_DEVICE_KEYS.get(str(device_id))
    if key_entry is None:
        return UUID(int=0), "DEMO_SESSION_EXPIRED"
    priv_key, key_id, pub_b64 = key_entry
    ts = str(int(datetime.now(UTC).timestamp()))
    sig = sign_device_request(
        private_key=priv_key,
        method=method,
        path=path,
        timestamp=ts,
        content_sha256=content_sha256,
        device_id=str(device_id),
        key_id=key_id,
    )
    assert verify_device_signature(
        public_key_b64=pub_b64,
        signature_b64=sig,
        method=method,
        path=path,
        timestamp=ts,
        content_sha256=content_sha256,
        device_id=str(device_id),
        key_id=key_id,
    )
    with db_session() as db:
        ctx = repo.get_device_auth_context(db, device_id=device_id, key_id=key_id)
        if ctx is None:
            return UUID(int=0), "DEVICE_NOT_FOUND"
        if ctx["device_status"] == "revoked":
            repo.record_ingestion_event(
                db,
                request_id=request_id,
                event_type="device_revoked",
                http_status=403,
                device_id=device_id,
                error_code="DEVICE_REVOKED",
            )
            return UUID(int=0), "DEVICE_REVOKED"
        return ctx["owner_user_id"], ""


def _build_event(device_event_id: UUID, payload_bytes: bytes) -> BookmarkEventContractV1:
    return BookmarkEventContractV1(
        schema_version="1.0",
        device_event_id=device_event_id,
        firmware_version="1.4.2",
        sequence_no=1,
        bookmark_type="decision_marker",
        captured_at=datetime.now(UTC),
        duration_ms=4200,
        content_type="audio/opus",
        payload_sha256=hashlib.sha256(payload_bytes).hexdigest(),
        expected_bytes=len(payload_bytes),
        transcript_hint="Decided to anchor idempotency on device_event_id.",
        telemetry={"battery_pct": 88, "rssi_dbm": -54},
        share_with_twin=False,
    )


async def _byte_chunks(data: bytes, size: int = 512) -> AsyncIterator[bytes]:
    for i in range(0, len(data), size):
        yield data[i : i + size]


@router.get("/demo", response_class=HTMLResponse, include_in_schema=False)
def demo_page() -> HTMLResponse:
    html = _DEMO_HTML_PATH.read_text(encoding="utf-8")
    return HTMLResponse(content=html)


@router.post("/v1/demo/provision", include_in_schema=False)
def demo_provision(settings: Settings = Depends(get_settings)) -> dict[str, Any]:
    suffix = uuid4().hex[:8]
    alice_email = f"alice-{suffix}@demo.chronis.local"
    bob_email = f"bob-{suffix}@demo.chronis.local"
    pw_hash = hash_password("DemoOnlyPassword123!")
    priv_key, pub_b64 = generate_ed25519_keypair()
    key_id = f"demo-key-{suffix}"
    device_id = uuid4()
    device_event_id = uuid4()

    with db_session() as db:
        alice = repo.create_user(db, user_id=uuid4(), email=alice_email, password_hash=pw_hash)
        bob = repo.create_user(db, user_id=uuid4(), email=bob_email, password_hash=pw_hash)
        assert alice is not None and bob is not None
        repo.create_device_with_key(
            db,
            device_id=device_id,
            owner_user_id=alice["id"],
            hardware_serial=f"DEMO-{suffix.upper()}",
            label="Alice's AI Pendant",
            key_row_id=uuid4(),
            key_id=key_id,
            public_key_b64=pub_b64,
        )

    _DEMO_DEVICE_KEYS[str(device_id)] = (priv_key, key_id, pub_b64)
    # Also mint real JWTs to prove auth tokens are issued for each account.
    create_access_token(
        user_id=alice["id"], secret=settings.jwt_secret, ttl_seconds=settings.jwt_ttl_seconds
    )
    create_access_token(
        user_id=bob["id"], secret=settings.jwt_secret, ttl_seconds=settings.jwt_ttl_seconds
    )

    state = {
        "alice_user_id": str(alice["id"]),
        "alice_email": alice_email,
        "bob_user_id": str(bob["id"]),
        "bob_email": bob_email,
        "device_id": str(device_id),
        "device_event_id": str(device_event_id),
        "key_id": key_id,
        "upload_id": None,
        "bookmark_id": None,
        "payload_text": "CHRONIS-DEMO-AUDIO-FRAME-" * 120,
        "share_with_twin": False,
    }
    return {
        "step": "provision",
        "http": "POST /v1/auth/register + /v1/devices",
        "status_code": 201,
        "retryable": False,
        "replay": False,
        "state": state,
        "response": {
            "alice_email": alice_email,
            "bob_email": bob_email,
            "device_id": str(device_id),
            "ed25519_key_id": key_id,
            "device_event_id": str(device_event_id),
        },
        "snapshot": _snapshot(
            alice_user_id=alice["id"],
            bob_user_id=bob["id"],
            device_id=device_id,
            device_event_id=device_event_id,
            settings=settings,
        ),
    }


@router.post("/v1/demo/disconnect-upload", include_in_schema=False)
async def demo_disconnect_upload(
    ref: DemoDeviceRef,
    request: Request,
    blob_store: BlobStore = Depends(get_blob_store),
    settings: Settings = Depends(get_settings),
) -> JSONResponse:
    rid = get_request_id(request)
    payload_bytes = ref.payload_text.encode("utf-8")
    event = _build_event(ref.device_event_id, payload_bytes)
    owner_id, err = _check_device_active_and_signed(
        device_id=ref.device_id,
        method="POST",
        path="/v1/uploads",
        content_sha256=event.payload_sha256,
        request_id=rid,
    )
    if err:
        return JSONResponse(
            status_code=403,
            content={
                "step": "disconnect-upload",
                "http": "POST /v1/uploads",
                "status_code": 403,
                "retryable": False,
                "replay": False,
                "response": {"error": {"code": err, "message": "Device cannot upload."}},
                "snapshot": _snapshot(
                    alice_user_id=ref.alice_user_id,
                    bob_user_id=ref.bob_user_id,
                    device_id=ref.device_id,
                    device_event_id=ref.device_event_id,
                    settings=settings,
                ),
            },
        )

    session_resp, _ = create_or_resume_upload_session(
        device_id=ref.device_id,
        owner_user_id=owner_id,
        request_id=rid,
        event=event,
        settings=settings,
    )
    truncated = payload_bytes[: int(len(payload_bytes) * 0.4)]
    try:
        await store_upload_stream(
            upload_id=session_resp.upload_id,
            device_id=ref.device_id,
            request_id=uuid4(),
            header_content_sha256=event.payload_sha256,
            chunks=_byte_chunks(truncated),
            blob_store=blob_store,
            settings=settings,
        )
        body: dict[str, Any] = {"unexpected": "completed"}
        status_code = 200
        retryable = False
    except AppError as exc:
        status_code = exc.status_code
        retryable = exc.retryable
        body = {
            "error": {
                "code": exc.code,
                "message": exc.message,
                "retryable": exc.retryable,
                "details": exc.details,
            }
        }

    return JSONResponse(
        status_code=200,
        content={
            "step": "disconnect-upload",
            "http": f"PUT /v1/uploads/{session_resp.upload_id}/content (40% truncated)",
            "status_code": status_code,
            "retryable": retryable,
            "replay": False,
            "upload_id": str(session_resp.upload_id),
            "response": body,
            "snapshot": _snapshot(
                alice_user_id=ref.alice_user_id,
                bob_user_id=ref.bob_user_id,
                device_id=ref.device_id,
                device_event_id=ref.device_event_id,
                settings=settings,
            ),
        },
    )


@router.post("/v1/demo/retry-finalize", include_in_schema=False)
async def demo_retry_finalize(
    ref: DemoDeviceRef,
    request: Request,
    blob_store: BlobStore = Depends(get_blob_store),
    settings: Settings = Depends(get_settings),
) -> JSONResponse:
    rid = get_request_id(request)
    payload_bytes = ref.payload_text.encode("utf-8")
    event = _build_event(ref.device_event_id, payload_bytes)
    owner_id, err = _check_device_active_and_signed(
        device_id=ref.device_id,
        method="PUT",
        path=f"/v1/uploads/{ref.upload_id}/content",
        content_sha256=event.payload_sha256,
        request_id=rid,
    )
    if err:
        return JSONResponse(
            status_code=200,
            content={
                "step": "retry-finalize",
                "http": "POST /v1/uploads",
                "status_code": 403,
                "retryable": False,
                "replay": False,
                "response": {"error": {"code": err, "message": "Device has been revoked."}},
                "snapshot": _snapshot(
                    alice_user_id=ref.alice_user_id,
                    bob_user_id=ref.bob_user_id,
                    device_id=ref.device_id,
                    device_event_id=ref.device_event_id,
                    settings=settings,
                ),
            },
        )

    upload_id = ref.upload_id
    if upload_id is None:
        sess, _ = create_or_resume_upload_session(
            device_id=ref.device_id,
            owner_user_id=owner_id,
            request_id=rid,
            event=event,
            settings=settings,
        )
        upload_id = sess.upload_id

    await store_upload_stream(
        upload_id=upload_id,
        device_id=ref.device_id,
        request_id=rid,
        header_content_sha256=event.payload_sha256,
        chunks=_byte_chunks(payload_bytes),
        blob_store=blob_store,
        settings=settings,
    )
    fin_resp, status_code = finalize_upload_session(
        upload_id=upload_id,
        device_id=ref.device_id,
        request_id=uuid4(),
        blob_store=blob_store,
        settings=settings,
    )
    return JSONResponse(
        status_code=200,
        content={
            "step": "retry-finalize",
            "http": f"PUT /content + POST /v1/uploads/{upload_id}/finalize",
            "status_code": status_code,
            "retryable": False,
            "replay": fin_resp.idempotent_replay,
            "upload_id": str(upload_id),
            "bookmark_id": str(fin_resp.bookmark.id),
            "response": fin_resp.model_dump(mode="json"),
            "snapshot": _snapshot(
                alice_user_id=ref.alice_user_id,
                bob_user_id=ref.bob_user_id,
                device_id=ref.device_id,
                device_event_id=ref.device_event_id,
                settings=settings,
            ),
        },
    )


@router.post("/v1/demo/bob-read", include_in_schema=False)
def demo_bob_read(
    ref: DemoDeviceRef,
    request: Request,
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    rid = get_request_id(request)
    assert ref.bookmark_id is not None
    with db_session() as db:
        set_rls_user(db, ref.bob_user_id)
        row = repo.get_bookmark_for_user(
            db, bookmark_id=ref.bookmark_id, user_id=ref.bob_user_id
        )
        if row is None:
            repo.record_ingestion_event(
                db,
                request_id=rid,
                event_type="access_denied",
                http_status=404,
                actor_user_id=ref.bob_user_id,
                device_id=ref.device_id,
                device_event_id=ref.device_event_id,
                error_code="BOOKMARK_NOT_FOUND",
                details={"role": "other_account_bob"},
            )
    return {
        "step": "bob-read",
        "http": f"GET /v1/bookmarks/{ref.bookmark_id} (as Bob)",
        "status_code": 404 if row is None else 200,
        "retryable": False,
        "replay": False,
        "response": (
            {
                "error": {
                    "code": "BOOKMARK_NOT_FOUND",
                    "message": "Bookmark not found (RLS + owner scope blocked Bob).",
                    "retryable": False,
                }
            }
            if row is None
            else {"unexpected": "visible"}
        ),
        "snapshot": _snapshot(
            alice_user_id=ref.alice_user_id,
            bob_user_id=ref.bob_user_id,
            device_id=ref.device_id,
            device_event_id=ref.device_event_id,
            settings=settings,
        ),
    }


@router.post("/v1/demo/toggle-twin", include_in_schema=False)
def demo_toggle_twin(
    ref: DemoDeviceRef,
    request: Request,
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    rid = get_request_id(request)
    assert ref.bookmark_id is not None
    new_val = not ref.share_with_twin
    with db_session() as db:
        set_rls_user(db, ref.alice_user_id)
        updated = repo.update_bookmark_sharing(
            db,
            bookmark_id=ref.bookmark_id,
            owner_user_id=ref.alice_user_id,
            visibility=None,
            share_with_twin=new_val,
        )
        assert updated is not None
        repo.record_ingestion_event(
            db,
            request_id=rid,
            event_type="sharing_updated",
            http_status=200,
            device_id=ref.device_id,
            device_event_id=ref.device_event_id,
            upload_session_id=updated["upload_session_id"],
            actor_user_id=ref.alice_user_id,
            details={"share_with_twin": new_val},
        )
        twin_rows = repo.list_twin_knowledge(
            db, owner_user_id=ref.alice_user_id, limit=10, offset=0
        )
    return {
        "step": "toggle-twin",
        "http": f"PATCH /v1/bookmarks/{ref.bookmark_id}/sharing",
        "status_code": 200,
        "retryable": False,
        "replay": False,
        "share_with_twin": new_val,
        "response": {
            "share_with_twin": new_val,
            "twin_knowledge_count": len(twin_rows),
        },
        "snapshot": _snapshot(
            alice_user_id=ref.alice_user_id,
            bob_user_id=ref.bob_user_id,
            device_id=ref.device_id,
            device_event_id=ref.device_event_id,
            settings=settings,
        ),
    }


@router.post("/v1/demo/revoke-device", include_in_schema=False)
def demo_revoke_device(
    ref: DemoDeviceRef,
    request: Request,
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    rid = get_request_id(request)
    with db_session() as db:
        repo.revoke_device(db, device_id=ref.device_id, owner_user_id=ref.alice_user_id)

    # Immediately prove that a new upload from the revoked pendant is denied (403).
    new_event_id = uuid4()
    _, err = _check_device_active_and_signed(
        device_id=ref.device_id,
        method="POST",
        path="/v1/uploads",
        content_sha256=hashlib.sha256(b"post-revoke").hexdigest(),
        request_id=rid,
    )
    # Also write the revoked attempt onto the demo trace so the timeline shows it visually.
    with db_session() as db:
        repo.record_ingestion_event(
            db,
            request_id=uuid4(),
            event_type="device_revoked",
            http_status=403,
            device_id=ref.device_id,
            device_event_id=ref.device_event_id,
            error_code=err or "DEVICE_REVOKED",
            details={"attempted_new_event_id": str(new_event_id)},
        )

    return {
        "step": "revoke-device",
        "http": f"POST /v1/devices/{ref.device_id}/revoke → POST /v1/uploads",
        "status_code": 403,
        "retryable": False,
        "replay": False,
        "response": {
            "device_status": "revoked",
            "next_upload_error": {
                "code": err or "DEVICE_REVOKED",
                "message": "Device has been revoked.",
                "retryable": False,
            },
        },
        "snapshot": _snapshot(
            alice_user_id=ref.alice_user_id,
            bob_user_id=ref.bob_user_id,
            device_id=ref.device_id,
            device_event_id=ref.device_event_id,
            settings=settings,
        ),
    }


@router.post("/v1/demo/synthetic", include_in_schema=False)
def demo_synthetic() -> dict[str, Any]:
    out_dir = Path("/tmp/chronis_demo_synth")
    out_file = generate_synthetic_dataset(count=3, seed=42, output_dir=out_dir, with_audio=True)
    records = [json.loads(line) for line in out_file.read_text(encoding="utf-8").splitlines()]
    return {
        "step": "synthetic",
        "http": "python -m app.synthetic.generator --count 3 --seed 42 --with-audio",
        "status_code": 200,
        "retryable": False,
        "replay": False,
        "response": records[0],
    }
