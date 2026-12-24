# Problem Statement & Solution Design

> **Core Question:** *"If a pendant loses its connection halfway through an upload, how do you make sure a user's bookmark appears exactly once?"*

---

## 1. The Problem Statement

Chronis builds an AI pendant that lets people capture moments and decisions and share selected memories on their own terms. Over time, those opt-in memories power a personal digital twin that answers questions **using only the knowledge its owner chooses to share**.

The backend assignment asks us to build a service that turns unreliable device uploads into trustworthy, owner-controlled database records:

1. **Reliable ingestion over flaky networks:** Accept a bookmark upload from a pendant, survive simulated disconnects, and guarantee the owner sees **exactly one** bookmark — never zero (lost data), never half-written (corrupted data), and never two (duplicates).
2. **Hardware data contract & strict validation:** Define what every bookmark carries, verify that the request genuinely came from an active authorized pendant, check upload integrity, and return clear, actionable errors.
3. **Source-linked PostgreSQL schema:** Persist events with real database constraints linking every bookmark to its originating device, upload session, and owner.
4. **Access control & revocation:** Prove one account cannot read another account's bookmark, support revoking compromised devices, tokens, and share grants immediately, and enforce an explicit opt-in boundary for digital twin knowledge.
5. **Privacy-safe ML data:** Provide synthetic events that match the production contract without exposing real user recordings.
6. **Observability & tests:** Trace any device event from upload attempt to database query, and reproduce real network failures inside automated tests.

---

## 2. Why This Problem Is Tricky (Explained with Examples)

A naive API does this:

```text
POST /bookmarks -> save audio bytes -> INSERT INTO bookmarks -> return 201
```

Under real mobile/BLE/Wi-Fi conditions, **five things go wrong**.

### Example A — Halfway Disconnect (Truncated Upload)
Maya presses her pendant button while walking into a subway tunnel. Her phone starts uploading a 10 KB Opus clip. At byte 4,096 (40%), the signal dies.

- **Naive service:** Saves the 4 KB truncated file, creates a broken bookmark, and returns an error (or worse, hangs). Maya retries later and now has a broken bookmark *plus* a real bookmark.
- **What must happen:** Partial bytes must be discarded, zero bookmarks created, and retrying must succeed cleanly.

### Example B — The "Ghost Disconnect" (Two Generals Problem)
Maya retries in a weak signal area. This time all 10 KB arrive, the server writes the file, runs `COMMIT` in PostgreSQL, and prepares `201 Created`. Right before the response packet reaches her phone, the connection resets.

- **Pendant's view:** *"My request timed out! The server probably didn't get it — I'll retry!"*
- **Naive service:** Inserts a **second** identical bookmark. Maya now sees two copies of the same decision.
- **Key distributed-systems insight:** Over an unreliable network, **you cannot achieve exactly-once packet delivery**. Instead, you combine **at-least-once retries** from the device with **idempotent server handling + atomic DB commits** to achieve **exactly-once observable state**.

### Example C — Concurrent Duplicate Retries (TOCTOU Race)
The pendant sends upload #1 on a slow cellular link. Its timeout fires before the server finishes committing, so it fires retry #2 simultaneously.

- **Naive service (`SELECT` then `INSERT`):** Both requests run `SELECT ... WHERE device_event_id = X`. Both get `0 rows`. Both run `INSERT`. Now you either get duplicate rows (if there's no `UNIQUE` constraint) or an unhandled `500 Internal Server Error` (`UniqueViolation`).

### Example D — Same Event ID, Different Payload (Conflict / Buggy Firmware)
A firmware bug accidentally reuses `device_event_id = abc-123` for two *different* recordings with different SHA-256 hashes.

- **Naive idempotency (ignoring payload hash):** Silently returns bookmark #1 for recording #2 — **recording #2 is permanently lost!**
- **What must happen:** Reject with `409 Conflict` (`IDEMPOTENCY_KEY_CONFLICT`, `retryable: false`) so firmware stops retrying and alerts engineering.

### Example E — Broken Privacy & Revocation Boundaries
- Maya's pendant is stolen and she revokes it — the thief tries to upload fake memories using an old request or key.
- Bob guesses Maya's bookmark UUID and calls `GET /v1/bookmarks/<maya_id>`.
- A future developer accidentally forgets `WHERE owner_user_id = :uid` in a new SQL query.
- Maya marks a bookmark private (`share_with_twin = false`), yet it leaks into the digital twin endpoint.
- The ML team wants realistic test events without touching Maya's private audio.

---

## 3. Our Solution

### 3.1 Exactly-Once Bookmark State via 4 Guarantees

| Guarantee | Mechanism | Failure Mode Eliminated |
| :--- | :--- | :--- |
| **1. Stable client identity** | Pendant generates a UUID `device_event_id` once at button press and reuses it on every retry. | Distinguishes retries of one moment from two separate presses. |
| **2. Two-phase staged upload** | `POST /v1/uploads` (metadata) → `PUT /v1/uploads/{id}/content` (streaming bytes to temp file, verified by exact length + SHA-256, atomically moved to content-addressed `blobs/<aa>/<bb>/<sha256>`) → `POST /v1/uploads/{id}/finalize`. | Truncated uploads (Ex. A) and orphan crashes never create visible bookmarks. |
| **3. Atomic PostgreSQL commit + constraints** | Single transaction locks session (`FOR UPDATE`), inserts bookmark with `UNIQUE (device_id, device_event_id)` + `ON CONFLICT DO NOTHING`, and flips session to `completed`. Composite FK binds bookmark `(session_id, device_id, owner_user_id, device_event_id)` to `upload_sessions`. | Ghost disconnects (Ex. B), concurrent retry storms (Ex. C), and mismatched source attribution. |
| **4. Fingerprint replay vs. conflict** | Retrying the same `(device_id, device_event_id)` with matching `(payload_sha256, expected_bytes, content_type)` returns `200 OK` + `X-Idempotent-Replay: true` + the original `bookmark.id`. Different payload returns `409 Conflict` (`retryable: false`). | Silent data loss from reused event IDs (Ex. D). |

### Walkthrough: Maya's Subway Tunnel Upload in Our Service

```text
1. POST /v1/uploads (device_event_id="e1", sha256="ab12...", expected_bytes=10240)
   -> 201 Created { upload_id: "u1", status: "pending" }
   -> DB bookmarks count for Maya: 0

2. PUT /v1/uploads/u1/content (drops at 4,096 bytes)
   -> LocalBlobStore unlinks staging/<uuid>.tmp in `finally`
   -> DB logs ingestion_event('blob_truncated')
   -> Returns 400 UPLOAD_INCOMPLETE (retryable: true)
   -> DB bookmarks count for Maya: 0

3. PUT /v1/uploads/u1/content (retries all 10,240 bytes)
   -> Byte count matches (10,240) AND SHA-256 matches ("ab12...")
   -> Temp file fsynced & atomically renamed to blobs/ab/12/ab12...
   -> upload_sessions.status -> 'uploaded'
   -> 200 OK
   -> DB bookmarks count for Maya: 0 (still invisible until finalized!)

4. POST /v1/uploads/u1/finalize
   -> BEGIN;
      LOCK upload_sessions u1;
      INSERT INTO bookmarks ... ON CONFLICT (device_id, device_event_id) DO NOTHING;
      UPDATE upload_sessions SET status='completed';
      INSERT INTO ingestion_events ('finalized');
      COMMIT;
   -> [SIMULATED GHOST DISCONNECT: response packet lost on wire!]
   -> DB bookmarks count for Maya: 1 (id="b1")

5. Pendant retries POST /v1/uploads/u1/finalize
   -> Sees status='completed' AND matching payload fingerprint
   -> Logs ingestion_event('idempotent_replay')
   -> 200 OK, header X-Idempotent-Replay: true, bookmark.id="b1"
   -> DB bookmarks count for Maya: STILL EXACTLY 1!
```

Even if the pendant lost its local `upload_id` and restarted from step 1 (`POST /v1/uploads` with `device_event_id="e1"` and the same SHA-256), our service detects the completed session and returns the exact same bookmark (`id="b1"`).

### 3.2 Solving Auth, Privacy & Revocation (Defense-in-Depth)

1. **Device Authentication (Ed25519 asymmetric signing):**
   - Each pendant signs `METHOD\nPATH\nTIMESTAMP\nCONTENT_SHA256\nDEVICE_ID\nKEY_ID` using a private key stored only on the hardware.
   - Server stores **only the public key** in `device_keys` — even a full DB dump cannot forge device uploads.
   - Rejects stale timestamps outside `±300s` (blocks replay attacks) and checks `devices.status` / `device_keys.status` on **every** request (revocation is instant).
2. **User Authentication (JWT + Revocation List):**
   - Passwords hashed with Argon2id; JWTs carry a `jti` checked against `revoked_tokens` on every request so logout revokes immediately.
3. **3-Layer Isolation + PostgreSQL Row-Level Security (RLS):**
   - **API layer:** Derives `user_id` / `device_id` exclusively from verified credentials.
   - **SQL layer:** Every query explicitly scopes to `owner_user_id = :uid` (or active `bookmark_grants`).
   - **Database layer:** PostgreSQL `FORCE ROW LEVEL SECURITY` on `bookmarks` using a non-superuser runtime role (`chronis_app`) and per-transaction `set_config('app.current_user_id', ...)`. Even a buggy SQL query omitting a `WHERE` clause returns 0 rows for another user.
   - **No IDOR enumeration:** Non-owners querying `/v1/bookmarks/{id}` receive `404 Not Found` (not `403`).
4. **Digital Twin Opt-In Boundary:**
   - Bookmarks default to `visibility='private'` and `share_with_twin=false`.
   - `GET /v1/twin/knowledge` returns **only** non-deleted bookmarks where the owner explicitly opted in.
5. **Actionable Firmware Error Envelope:**
   - Every error returns `{ error: { code, message, request_id, retryable, details } }` so firmware immediately knows whether to retry with backoff (`retryable: true`) or stop and alert (`retryable: false`).
6. **Privacy-Safe Synthetic ML Events:**
   - `app/synthetic/generator.py` has **zero imports** from `app.db` or `app.storage`. It deterministically emits schema-validated JSONL (plus optional pure sine-wave synthetic WAV files with matching SHA-256 digests), including `retry_duplicate`, `clock_skew`, and `out_of_order_seq` scenarios.
7. **End-to-End Traceability:**
   - Every attempt writes to the append-only `ingestion_events` table. Calling `GET /v1/devices/{device_id}/events/{device_event_id}/trace` prints the full story: `session_created → blob_truncated → blob_received → finalized → idempotent_replay`.

---

## 4. How Every Solution Claim Is Proven

| Claim | Automated Test |
| :--- | :--- |
| Survives mid-stream disconnect | `tests/test_disconnect_and_idempotency.py::test_mid_stream_disconnect_then_retry` |
| Survives post-commit ghost disconnect | `tests/test_disconnect_and_idempotency.py::test_post_commit_ghost_disconnect_replay` |
| Survives pre-commit crash | `tests/test_disconnect_and_idempotency.py::test_pre_commit_failure_rolls_back_cleanly` |
| Survives 10× concurrent retry race | `tests/test_disconnect_and_idempotency.py::test_concurrent_duplicate_finalize_storm` |
| Rejects reused event ID with different payload | `tests/test_disconnect_and_idempotency.py::test_idempotency_key_conflict_different_payload` |
| Rejects invalid data with `retryable` flag | `tests/test_validation_and_errors.py` |
| Another account cannot read/modify/delete | `tests/test_auth_and_isolation.py::test_cross_account_isolation` |
| DB RLS blocks cross-user reads without `WHERE` | `tests/test_auth_and_isolation.py::test_postgres_rls_enforced_directly` |
| Revoked device/token/grant immediately denied | `tests/test_auth_and_isolation.py` |
| Twin endpoint respects opt-in flag | `tests/test_auth_and_isolation.py::test_digital_twin_opt_in_boundary` |
| Expired orphan uploads are cleaned safely | `tests/test_reconciler.py` |
| Synthetic events match v1 schema & stay isolated | `tests/test_synthetic_generator.py` |
