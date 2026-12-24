from __future__ import annotations

import hashlib
import json
import os
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text

from app.api.deps import init_blob_store
from app.core.config import Settings
from app.core.security import build_signed_headers, generate_ed25519_keypair
from app.db.session import dispose_engine, init_engine
from app.main import create_app

DEFAULT_APP_DB_URL = "postgresql+psycopg://chronis_app:chronis_app_dev@localhost:5432/chronis"
DEFAULT_ADMIN_DB_URL = "postgresql+psycopg://chronis:chronis_dev@localhost:5432/chronis"


def _db_urls() -> tuple[str, str]:
    app_url = os.getenv("DATABASE_URL", DEFAULT_APP_DB_URL)
    admin_url = os.getenv("MIGRATION_DATABASE_URL", DEFAULT_ADMIN_DB_URL)
    return app_url, admin_url


def _postgres_available(url: str) -> bool:
    try:
        engine = create_engine(url, pool_pre_ping=True, connect_args={"connect_timeout": 2})
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
        engine.dispose()
        return True
    except Exception:
        return False


@pytest.fixture(scope="session")
def pg_urls() -> tuple[str, str]:
    app_url, admin_url = _db_urls()
    if not _postgres_available(app_url) or not _postgres_available(admin_url):
        pytest.skip(
            "PostgreSQL 16 is not reachable. Start it with `docker compose up -d db && "
            "alembic upgrade head` (or set DATABASE_URL / MIGRATION_DATABASE_URL)."
        )
    return app_url, admin_url


@pytest.fixture()
def test_settings(tmp_path: Path, pg_urls: tuple[str, str]) -> Settings:
    app_url, admin_url = pg_urls
    return Settings(
        database_url=app_url,
        migration_database_url=admin_url,
        jwt_secret="test-jwt-secret-key-must-be-at-least-32-bytes",
        storage_backend="local",
        local_storage_dir=tmp_path / "storage",
        max_upload_bytes=1024 * 1024,  # 1 MiB for fast oversize tests
        signature_max_skew_seconds=300,
        clock_skew_warn_seconds=300,
    )


@pytest.fixture()
def clean_db(pg_urls: tuple[str, str]) -> Iterator[str]:
    _app_url, admin_url = pg_urls
    engine = create_engine(admin_url, pool_pre_ping=True)
    with engine.begin() as conn:
        conn.execute(
            text(
                "TRUNCATE TABLE ingestion_events, bookmark_grants, bookmarks, "
                "upload_sessions, device_keys, devices, revoked_tokens, users "
                "RESTART IDENTITY CASCADE"
            )
        )
    yield admin_url
    engine.dispose()


@pytest.fixture()
def app(test_settings: Settings, clean_db: str) -> Iterator[FastAPI]:
    application = create_app(test_settings)
    init_engine(test_settings.database_url)
    init_blob_store(test_settings)
    try:
        yield application
    finally:
        dispose_engine()


@pytest.fixture()
def client(app: FastAPI) -> Iterator[TestClient]:
    with TestClient(app, raise_server_exceptions=False) as tc:
        yield tc


def register_and_login(
    client: TestClient, *, email: str | None = None, password: str = "StrongPass123!"
) -> dict[str, Any]:
    addr = email or f"user-{uuid4().hex[:8]}@chronis.example"
    reg = client.post("/v1/auth/register", json={"email": addr, "password": password})
    assert reg.status_code == 201, reg.text
    login = client.post("/v1/auth/login", json={"email": addr, "password": password})
    assert login.status_code == 200, login.text
    data = login.json()
    return {
        "user_id": data["user_id"],
        "email": addr,
        "token": data["access_token"],
        "headers": {"Authorization": f"Bearer {data['access_token']}"},
    }


def provision_device(
    client: TestClient, *, user_headers: dict[str, str], label: str = "Test Pendant"
) -> dict[str, Any]:
    priv_key, pub_b64 = generate_ed25519_keypair()
    key_id = f"key-{uuid4().hex[:8]}"
    serial = f"SN-{uuid4().hex[:10].upper()}"
    resp = client.post(
        "/v1/devices",
        headers=user_headers,
        json={
            "hardware_serial": serial,
            "label": label,
            "key_id": key_id,
            "public_key_b64": pub_b64,
        },
    )
    assert resp.status_code == 201, resp.text
    data = resp.json()
    return {
        "device_id": data["id"],
        "key_id": key_id,
        "private_key": priv_key,
        "public_key_b64": pub_b64,
        "owner_user_id": data["owner_user_id"],
    }


def make_event_payload(
    *,
    payload_bytes: bytes = b"chronis-audio-sample-" * 50,
    device_event_id: str | None = None,
    content_type: str = "audio/opus",
    bookmark_type: str = "decision_marker",
    captured_at: str | None = None,
    duration_ms: int = 3500,
    share_with_twin: bool = False,
    device_id: str | None = None,
    transcript_hint: str | None = "Test decision bookmark.",
) -> tuple[dict[str, Any], bytes, str]:
    digest = hashlib.sha256(payload_bytes).hexdigest()
    event: dict[str, Any] = {
        "schema_version": "1.0",
        "device_event_id": device_event_id or str(uuid4()),
        "firmware_version": "1.4.2",
        "sequence_no": 1,
        "bookmark_type": bookmark_type,
        "captured_at": captured_at or datetime.now(UTC).isoformat(),
        "duration_ms": duration_ms,
        "content_type": content_type,
        "payload_sha256": digest,
        "expected_bytes": len(payload_bytes),
        "transcript_hint": transcript_hint,
        "telemetry": {"battery_pct": 84, "rssi_dbm": -58},
        "share_with_twin": share_with_twin,
    }
    if device_id is not None:
        event["device_id"] = device_id
    return event, payload_bytes, digest


def post_signed_json(
    client: TestClient,
    *,
    path: str,
    device: dict[str, Any],
    payload: dict[str, Any] | None = None,
) -> Any:
    raw = b"" if payload is None else json.dumps(payload).encode("utf-8")
    priv: Ed25519PrivateKey = device["private_key"]
    headers = build_signed_headers(
        private_key=priv,
        device_id=device["device_id"],
        key_id=device["key_id"],
        method="POST",
        path=path,
        body_bytes=raw,
    )
    if payload is not None:
        headers["Content-Type"] = "application/json"
    return client.post(path, headers=headers, content=raw)


def create_and_finalize_bookmark(
    client: TestClient,
    *,
    device: dict[str, Any],
    payload_bytes: bytes = b"chronis-bookmark-bytes-" * 32,
    share_with_twin: bool = False,
    device_event_id: str | None = None,
) -> tuple[dict[str, Any], str]:
    event, raw, digest = make_event_payload(
        payload_bytes=payload_bytes,
        share_with_twin=share_with_twin,
        device_event_id=device_event_id,
    )
    s_resp = post_signed_json(client, path="/v1/uploads", device=device, payload=event)
    assert s_resp.status_code in {200, 201}, s_resp.text
    upload_id = s_resp.json()["upload_id"]

    put_path = f"/v1/uploads/{upload_id}/content"
    put_headers = build_signed_headers(
        private_key=device["private_key"],
        device_id=device["device_id"],
        key_id=device["key_id"],
        method="PUT",
        path=put_path,
        body_bytes=raw,
    )
    u_resp = client.put(put_path, headers=put_headers, content=raw)
    assert u_resp.status_code == 200, u_resp.text

    f_resp = post_signed_json(client, path=f"/v1/uploads/{upload_id}/finalize", device=device)
    assert f_resp.status_code in {200, 201}, f_resp.text
    return f_resp.json()["bookmark"], digest


def count_bookmarks_for_event(admin_url: str, device_id: str, device_event_id: str) -> int:
    engine = create_engine(admin_url)
    try:
        with engine.connect() as conn:
            val = conn.execute(
                text(
                    "SELECT COUNT(*) FROM bookmarks "
                    "WHERE device_id = :d AND device_event_id = :e"
                ),
                {"d": UUID(device_id), "e": UUID(device_event_id)},
            ).scalar_one()
        return int(val)
    finally:
        engine.dispose()
