# Hardware Bookmark Event Contract (`v1.0`)

Machine-readable JSON Schema: [../schemas/bookmark_event.v1.json](../schemas/bookmark_event.v1.json)  
Regenerate with: `python -m app.schemas.export`

## Payload Fields

| Field | Type | Required | Constraints | Purpose |
| :--- | :--- | :---: | :--- | :--- |
| `schema_version` | `"1.0"` | No (default `"1.0"`) | Exact literal | Forward-compatible contract versioning |
| `device_id` | UUID | No | Must match `X-Device-Id` header if present | Prevents accidental cross-device spoofing |
| `device_event_id` | UUID | **Yes** | Pendant-generated once at capture | Idempotency anchor across all retries |
| `firmware_version` | string | **Yes** | Semver (`^\d+\.\d+\.\d+(-...)?$`) | Debugging regressions per firmware build |
| `sequence_no` | int | No | `>= 0` | Monotonic per-device counter for gap detection |
| `bookmark_type` | enum | **Yes** | `voice_memo`, `decision_marker`, `highlight`, `manual_pin` | Event semantics for retrieval & ML |
| `captured_at` | ISO-8601 | **Yes** | Must be timezone-aware; not >24h in future | Pendant RTC time (stored alongside `server_received_at` & `clock_skew_ms`) |
| `duration_ms` | int | **Yes** | `0..300000` (5 min max) | Clip duration |
| `content_type` | enum | **Yes** | `audio/opus`, `audio/wav`, `audio/ogg`, `application/json`, `application/octet-stream` | Allowlisted MIME type |
| `payload_sha256` | hex64 | **Yes** | `^[0-9a-f]{64}$` | End-to-end payload integrity & conflict detection |
| `expected_bytes` | int | **Yes** | `0..10485760` (10 MiB max) | Detects truncated uploads & caps storage |
| `transcript_hint` | string | No | `<= 2000` chars | Private hint; **never** exported to ML synthetic tool |
| `telemetry.battery_pct` | int | No | `0..100` | Battery level at capture |
| `telemetry.rssi_dbm` | int | No | `-120..0` | BLE/signal strength during capture |
| `share_with_twin` | bool | No (default `false`) | Boolean | Explicit opt-in for digital twin knowledge |

## Device Request Signing Headers

Every device upload endpoint requires:

- `X-Device-Id`: Device UUID
- `X-Key-Id`: Active signing key ID registered under that device
- `X-Timestamp`: Unix epoch seconds (must be within `±300s` of server clock)
- `X-Content-SHA256`: Lowercase SHA-256 hex digest of the payload bytes
- `X-Device-Signature`: Base64 Ed25519 signature over:

```text
<METHOD_UPPER>
<PATH>
<X-Timestamp>
<X-Content-SHA256_LOWER>
<X-Device-Id_LOWER>
<X-Key-Id>
```

## Firmware Retry Rules

The API error envelope includes `"retryable": true|false`:

- **`retryable: true`** (`UPLOAD_INCOMPLETE`, `CLIENT_DISCONNECTED`, `PAYLOAD_HASH_MISMATCH`, `PAYLOAD_SIZE_MISMATCH`, `STORAGE_OBJECT_MISSING`, `INTERNAL_ERROR`): Retry with exponential backoff + jitter using the **exact same `device_event_id`**.
- **`retryable: false`** (`IDEMPOTENCY_KEY_CONFLICT`, `DEVICE_REVOKED`, `DEVICE_KEY_REVOKED`, `SCHEMA_VALIDATION_FAILED`, `PAYLOAD_TOO_LARGE`, `CLOCK_SKEW_TOO_LARGE`): Stop retrying and surface/log the error.
