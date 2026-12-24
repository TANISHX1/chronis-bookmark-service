from __future__ import annotations

import os
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text

from app.core.config import Settings
from app.core.security import build_signed_headers
from app.services.reconciler import reap_expired_uploads
from app.storage.local import LocalBlobStore
from tests.conftest import (
    create_and_finalize_bookmark,
    make_event_payload,
    post_signed_json,
    provision_device,
    register_and_login,
)


def test_reconciler_expires_stale_sessions_and_preserves_finalized_blobs(
    client: TestClient, test_settings: Settings, clean_db: str
) -> None:
    user = register_and_login(client)
    device = provision_device(client, user_headers=user["headers"])

    # Create a finalized bookmark whose CAS blob must survive cleanup
    bkm, _ = create_and_finalize_bookmark(client, device=device, payload_bytes=b"keep-me-forever")

    # Create a pending session and backdate expires_at in DB
    ev, _, _ = make_event_payload(payload_bytes=b"never-uploaded")
    s_resp = post_signed_json(client, path="/v1/uploads", device=device, payload=ev)
    upload_id = s_resp.json()["upload_id"]

    engine = create_engine(clean_db)
    try:
        with engine.begin() as conn:
            conn.execute(
                text("UPDATE upload_sessions SET expires_at = :past WHERE id = :id"),
                {"past": datetime.now(UTC) - timedelta(hours=2), "id": upload_id},
            )
    finally:
        engine.dispose()

    store = LocalBlobStore(Path(test_settings.local_storage_dir))
    orphan_tmp = store.staging_dir / "orphan-crash.tmp"
    orphan_tmp.write_bytes(b"half-written-bytes")
    old_mtime = time.time() - 900
    os.utime(orphan_tmp, (old_mtime, old_mtime))

    stats = reap_expired_uploads(blob_store=store, staging_grace_seconds=300)
    assert stats["expired_sessions"] == 1
    assert stats["removed_staging_files"] == 1
    assert not orphan_tmp.exists()

    # Finalized bookmark content is still readable!
    content = client.get(f"/v1/bookmarks/{bkm['id']}/content", headers=user["headers"])
    assert content.status_code == 200
    assert content.content == b"keep-me-forever"

    # Retrying the expired event with the same fingerprint reopens it and commits 1 bookmark
    raw_ev = b"never-uploaded"
    reopened = post_signed_json(client, path="/v1/uploads", device=device, payload=ev)
    assert reopened.status_code == 200
    assert reopened.json()["status"] == "pending"
    assert reopened.json()["upload_id"] == upload_id

    put_path = f"/v1/uploads/{upload_id}/content"
    put_headers = build_signed_headers(
        private_key=device["private_key"],
        device_id=device["device_id"],
        key_id=device["key_id"],
        method="PUT",
        path=put_path,
        body_bytes=raw_ev,
    )
    assert client.put(put_path, headers=put_headers, content=raw_ev).status_code == 200
    fin = post_signed_json(client, path=f"/v1/uploads/{upload_id}/finalize", device=device)
    assert fin.status_code == 201
    assert fin.json()["bookmark"]["device_event_id"] == ev["device_event_id"]
