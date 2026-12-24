# Interview Notes & Walkthrough Guide

## Key Design Decisions & Tradeoffs

1. **Why Ed25519 instead of static API keys or HMAC?**
   - With HMAC, the server must store a reversible symmetric secret to recompute the signature. A DB leak lets an attacker impersonate every pendant.
   - With **Ed25519**, the private key stays inside the pendant's secure element and the server stores only the 32-byte public key. Zero secrets in Postgres, fast verification, simple key rotation.
2. **Why `404 Not Found` instead of `403 Forbidden` on cross-account reads?**
   - Returning `403` confirms that a bookmark UUID exists (IDOR enumeration leak). Returning `404` gives attackers zero information about other accounts' data.
3. **Why content-addressed storage (`blobs/<aa>/<bb>/<sha256>`)?**
   - Re-uploading the same payload after a crash is naturally idempotent.
   - Tradeoff: deleting a bookmark *soft-deletes* the DB row rather than unlinking the CAS file, because another bookmark could legitimately share identical bytes. Production GC uses reference counting or mark-and-sweep over `bookmarks.storage_key`.
4. **Why both `upload_sessions` and `bookmarks` tables?**
   - Separates noisy network retry/upload state from clean, immutable user-facing records.
   - The owner query (`GET /v1/bookmarks`) never has to filter out half-uploaded or aborted records, and the composite FK guarantees source attribution can never drift.
5. **Why `SELECT set_config('app.current_user_id', :uid, true)` instead of `SET LOCAL`?**
   - PostgreSQL `SET LOCAL` doesn't accept parameterized placeholders; `set_config(..., is_local=true)` works cleanly with bound parameters (zero SQL injection risk) and automatically resets at transaction end.
6. **Why return `409 Conflict` when `device_event_id` matches but payload SHA-256 differs?**
   - Blindly returning the old bookmark would silently drop the second recording if firmware had a UUID-generation bug. `409` with `retryable: false` prevents silent data loss and stops retry storms.
7. **What I'd add next for production scale:**
   - Direct-to-S3 presigned multipart uploads so API workers never proxy raw audio bytes.
   - Rate limiting per device/IP (`429`, `retryable: true`) and per-device monotonic `sequence_no` gap alerting.
   - Reference-counted CAS blob garbage collection worker.
   - OpenTelemetry distributed traces exported alongside `request_id` and `device_event_id`.
   - Cursor-based pagination instead of `OFFSET` for large bookmark timelines.

## 2-Minute Live Demo Script

1. Run `docker compose up --build -d`.
2. Run `python -m app.cli demo-disconnect-upload` — watch the truncated 40% upload fail cleanly with `UPLOAD_INCOMPLETE (retryable: true)`, full retry succeed, duplicate finalize return `idempotent_replay: true` with the **same** `bookmark_id`, owner bookmark count equal **1**, and the full `/trace` event timeline print in order.
3. Run `pytest -v` — highlight the ghost-disconnect ASGI middleware test, 10× concurrent retry race, cross-account isolation test, and direct PostgreSQL RLS test.
4. Run `python -m app.synthetic.generator --count 10 --seed 42 --with-audio --out /tmp/synth` — show valid JSONL + pure-tone WAVs with zero DB dependency.
