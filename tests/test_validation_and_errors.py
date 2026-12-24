from __future__ import annotations

import base64
import hashlib
from datetime import UTC, datetime, timedelta

from fastapi.testclient import TestClient

from app.core.security import build_signed_headers
from tests.conftest import (
    make_event_payload,
    post_signed_json,
    provision_device,
    register_and_login,
)


def test_schema_validation_and_error_envelope(client: TestClient) -> None:
    user = register_and_login(client)
    device = provision_device(client, user_headers=user["headers"])

    bad_event, _raw, _ = make_event_payload()
    bad_event["duration_ms"] = -10
    bad_event["content_type"] = "video/mp4"
    bad_event["payload_sha256"] = "not-a-hex-digest"
    bad_event["extra_unknown_field"] = "reject-me"

    resp = post_signed_json(client, path="/v1/uploads", device=device, payload=bad_event)
    assert resp.status_code == 422
    body = resp.json()
    assert "error" in body
    assert body["error"]["code"] == "SCHEMA_VALIDATION_FAILED"
    assert body["error"]["retryable"] is False
    assert len(body["error"]["details"]) >= 3
    assert resp.headers.get("X-Request-Id") == body["error"]["request_id"]


def test_device_id_mismatch_and_oversized_and_future_timestamp(client: TestClient) -> None:
    user = register_and_login(client)
    device_a = provision_device(client, user_headers=user["headers"])
    device_b = provision_device(client, user_headers=user["headers"])

    mismatch_event, _, _ = make_event_payload(device_id=device_b["device_id"])
    r1 = post_signed_json(client, path="/v1/uploads", device=device_a, payload=mismatch_event)
    assert r1.status_code == 422
    assert r1.json()["error"]["code"] == "DEVICE_ID_MISMATCH"

    oversize_event, _, _ = make_event_payload()
    oversize_event["expected_bytes"] = 5 * 1024 * 1024  # > 1 MiB test limit
    r2 = post_signed_json(client, path="/v1/uploads", device=device_a, payload=oversize_event)
    assert r2.status_code == 413
    assert r2.json()["error"]["code"] == "PAYLOAD_TOO_LARGE"
    assert r2.json()["error"]["retryable"] is False

    future_ts = (datetime.now(UTC) + timedelta(days=3)).isoformat()
    future_event, _, _ = make_event_payload(captured_at=future_ts)
    r3 = post_signed_json(client, path="/v1/uploads", device=device_a, payload=future_event)
    assert r3.status_code == 422
    assert r3.json()["error"]["code"] == "CLOCK_SKEW_TOO_LARGE"


def test_hash_mismatch_rejected_and_clock_skew_warning_flagged(client: TestClient) -> None:
    user = register_and_login(client)
    device = provision_device(client, user_headers=user["headers"])
    payload = b"legitimate-recording-bytes" * 8
    past_ts = (datetime.now(UTC) - timedelta(minutes=15)).isoformat()
    event, raw, _digest = make_event_payload(payload_bytes=payload, captured_at=past_ts)

    s_resp = post_signed_json(client, path="/v1/uploads", device=device, payload=event)
    upload_id = s_resp.json()["upload_id"]
    put_path = f"/v1/uploads/{upload_id}/content"

    # Send corrupted bytes of the SAME length -> hash mismatch (retryable!)
    corrupted = b"X" * len(raw)
    put_headers = build_signed_headers(
        private_key=device["private_key"],
        device_id=device["device_id"],
        key_id=device["key_id"],
        method="PUT",
        path=put_path,
        body_bytes=raw,
    )
    bad = client.put(put_path, headers=put_headers, content=corrupted)
    assert bad.status_code == 422
    assert bad.json()["error"]["code"] == "PAYLOAD_HASH_MISMATCH"
    assert bad.json()["error"]["retryable"] is True

    # Retry valid bytes and finalize -> clock_skew_warning must be True
    good = client.put(put_path, headers=put_headers, content=raw)
    assert good.status_code == 200
    fin = post_signed_json(client, path=f"/v1/uploads/{upload_id}/finalize", device=device)
    assert fin.status_code == 201
    assert fin.json()["bookmark"]["clock_skew_warning"] is True


def test_inline_upload_and_replay(client: TestClient) -> None:
    user = register_and_login(client)
    device = provision_device(client, user_headers=user["headers"])
    raw = b'{"marker":"quick-inline"}'
    event, _, _ = make_event_payload(payload_bytes=raw, content_type="application/json")
    body = {"event": event, "payload_b64": base64.b64encode(raw).decode("ascii")}

    r1 = post_signed_json(client, path="/v1/bookmarks/upload", device=device, payload=body)
    assert r1.status_code == 201
    assert r1.json()["bookmark"]["content_sha256"] == hashlib.sha256(raw).hexdigest()

    r2 = post_signed_json(client, path="/v1/bookmarks/upload", device=device, payload=body)
    assert r2.status_code == 200
    assert r2.json()["idempotent_replay"] is True
    assert r2.json()["bookmark"]["id"] == r1.json()["bookmark"]["id"]

    # Invalid base64 rejected clearly
    ev_bad, _, _ = make_event_payload(payload_bytes=b"abc")
    bad_body = {"event": ev_bad, "payload_b64": "%%%NOT_BASE64%%%"}
    r3 = post_signed_json(client, path="/v1/bookmarks/upload", device=device, payload=bad_body)
    assert r3.status_code == 422
    assert r3.json()["error"]["code"] == "INVALID_BASE64"
