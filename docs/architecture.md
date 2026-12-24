# Architecture & Permission Enforcement

## Core Components

1. **FastAPI Edge (`app/main.py`, `app/api/deps.py`)**
   - Assigns or propagates `X-Request-Id` on every request for end-to-end tracing.
   - Normalizes *all* errors (domain, Pydantic validation, HTTP, unexpected 500) into one JSON envelope with `retryable` guidance.
   - Separates device auth (`require_device_signed_body` / `require_device_stream`) from user auth (`require_user`).
2. **Ingestion Service (`app/services/ingestion.py`)**
   - Two-phase upload state machine: `pending -> uploaded -> completed` (plus `aborted` / `expired`).
   - Never exposes incomplete uploads in `bookmarks`.
   - Enforces payload fingerprint equality on replay (`409 Conflict` if same `device_event_id` carries different digest/size/type).
3. **Storage Layer (`app/storage/`)**
   - `BlobStore` protocol with `LocalBlobStore` (default, POSIX atomic `os.replace` into `blobs/<aa>/<bb>/<sha256>`) and `S3BlobStore` (optional MinIO/AWS S3 adapter).
   - Streaming uploads write to `staging/<uuid>.tmp`, verify exact byte count and incremental SHA-256, `fsync`, and only then move into `blobs/`. On any error or disconnect, the temp file is unlinked in `finally`.
4. **PostgreSQL 16 (`alembic/versions/0001_initial_schema.py`)**
   - Enforces invariants in the database itself: regex SHA-256 checks, size bounds, state-transition checks, `UNIQUE (device_id, device_event_id)` on both `upload_sessions` and `bookmarks`, composite FK preventing cross-user/cross-device session hijacking, and partial unique index on active `bookmark_grants`.
   - Command-scoped `FORCE ROW LEVEL SECURITY` on `bookmarks` under the non-superuser `chronis_app` role.
5. **Reconciler (`app/services/reconciler.py`)**
   - Marks expired incomplete sessions as `expired` and cleans up orphaned staging `.tmp` files. Never deletes finalized CAS blobs without reference counting.

## Where Permissions Are Enforced (Defense in Depth)

| Layer | Enforced Check | Failure Response |
| :--- | :--- | :--- |
| API Auth Dependency | Ed25519 signature + timestamp replay window + active device/key; JWT signature + `revoked_tokens` `jti` + active user | `401` / `403` |
| Service / Route Layer | `owner_user_id` & `device_id` derived strictly from verified principal; body mismatch rejected | `422` (`DEVICE_ID_MISMATCH`) |
| SQL Repository | Every query filters by `owner_user_id = :uid` (or active `bookmark_grants`) | `404` / empty list |
| PostgreSQL RLS | `FORCE ROW LEVEL SECURITY` using `set_config('app.current_user_id', :uid, true)` | 0 rows returned even without `WHERE` |

## Streaming Signature Tradeoff

On `PUT /v1/uploads/{upload_id}/content`, buffering a 10 MiB audio stream in memory before checking the signature would undermine streaming backpressure. Instead:
1. `require_device_stream` verifies the Ed25519 signature over the declared `X-Content-SHA256` header before accepting body chunks.
2. `store_upload_stream` checks that `X-Content-SHA256` matches the session's `payload_sha256` declared during `POST /v1/uploads`.
3. `LocalBlobStore.put_stream` verifies the **actual** received byte stream length and SHA-256 incrementally before committing to content-addressed storage.
A tampered byte or dropped packet fails verification and unlinks the temp file before any DB state advances to `uploaded`.
