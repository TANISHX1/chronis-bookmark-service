from __future__ import annotations

import time
from datetime import UTC, datetime
from uuid import uuid4

from app.db import repositories as repo
from app.db.session import db_session, set_rls_system
from app.storage.base import BlobStore


def reap_expired_uploads(
    *, blob_store: BlobStore, staging_grace_seconds: int = 300
) -> dict[str, int]:
    """Mark expired incomplete upload sessions and remove orphaned staging temp files.

    Never deletes finalized content-addressed blobs because multiple bookmarks can
    legitimately reference identical payload bytes.
    """
    now = datetime.now(UTC)
    expired_count = 0
    with db_session() as db:
        set_rls_system(db)
        expired_rows = repo.expire_stale_upload_sessions(db, now_utc=now)
        for row in expired_rows:
            expired_count += 1
            repo.record_ingestion_event(
                db,
                request_id=uuid4(),
                event_type="session_expired",
                http_status=200,
                device_id=row["device_id"],
                device_event_id=row["device_event_id"],
                upload_session_id=row["id"],
            )

    removed_staging = blob_store.delete_staging_prefix(time.time() - staging_grace_seconds)
    return {
        "expired_sessions": expired_count,
        "removed_staging_files": removed_staging,
    }
