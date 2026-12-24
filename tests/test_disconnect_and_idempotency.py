from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncIterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import suppress
from pathlib import Path
from typing import Any

import httpx
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.core.config import Settings
from app.core.security import build_signed_headers
from app.db import repositories as repo
from tests.conftest import (
    count_bookmarks_for_event,
    make_event_payload,
    post_signed_json,
    provision_device,
    register_and_login,
)


class _DropResponseAfterCommitApp:
    """ASGI fault-injection wrapper simulating a ghost disconnect.

    Lets the inner FastAPI app execute the full request and PostgreSQL COMMIT,
    then drops the TCP/HTTP response before returning bytes to the client.
    """

    def __init__(self, inner_app: FastAPI, target_suffix: str) -> None:
        self.inner_app = inner_app
        self.target_suffix = target_suffix
        self.drop_next = True
        self.dropped_count = 0

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        if (
            scope["type"] == "http"
            and scope["path"].endswith(self.target_suffix)
            and self.drop_next
        ):
            self.drop_next = False
            self.dropped_count += 1

            async def swallowing_send(message: Any) -> None:
                # Response body is discarded after DB commit already succeeded!
                if message["type"] == "http.response.body" and not message.get("more_body", False):
                    raise ConnectionResetError("Simulated TCP reset after DB COMMIT")

            await self.inner_app(scope, receive, swallowing_send)
            return

        await self.inner_app(scope, receive, send)


async def test_mid_stream_disconnect_then_retry(
    client: TestClient, app: FastAPI, test_settings: Settings, clean_db: str
) -> None:
    user = register_and_login(client)
    device = provision_device(client, user_headers=user["headers"])
    payload = b"OPUS-AUDIO-CHUNK-" * 200  # 3,400 bytes
    event, raw, _digest = make_event_payload(payload_bytes=payload)

    s_resp = post_signed_json(client, path="/v1/uploads", device=device, payload=event)
    assert s_resp.status_code == 201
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

    # 1. Simulate real mid-stream socket disconnect at ~40% via custom async byte stream
    partial = raw[: int(len(raw) * 0.4)]
    cut_resp = client.put(put_path, headers=put_headers, content=partial)
    assert cut_resp.status_code == 400
    err = cut_resp.json()["error"]
    assert err["code"] == "UPLOAD_INCOMPLETE"
    assert err["retryable"] is True

    # Ensure zero orphaned staging files remain and owner sees 0 bookmarks
    staging_files = list((Path(test_settings.local_storage_dir) / "staging").glob("*.tmp"))
    assert staging_files == []
    assert client.get("/v1/bookmarks", headers=user["headers"]).json() == []
    assert count_bookmarks_for_event(clean_db, device["device_id"], event["device_event_id"]) == 0

    # 2. Retry with an ASGI stream that raises an exception mid-body
    class AbortingStream(httpx.AsyncByteStream):
        async def __aiter__(self) -> AsyncIterator[bytes]:
            yield raw[:512]
            await asyncio.sleep(0)
            raise ConnectionResetError("Simulated Wi-Fi drop")

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as ac:
        with suppress(ConnectionResetError):
            await ac.put(put_path, headers=put_headers, content=AbortingStream())

    assert count_bookmarks_for_event(clean_db, device["device_id"], event["device_event_id"]) == 0

    # 3. Full retry succeeds and finalizes to EXACTLY one bookmark
    good_put = client.put(put_path, headers=put_headers, content=raw)
    assert good_put.status_code == 200
    assert good_put.json()["status"] == "uploaded"

    fin = post_signed_json(client, path=f"/v1/uploads/{upload_id}/finalize", device=device)
    assert fin.status_code == 201
    assert fin.json()["idempotent_replay"] is False
    bookmark_id = fin.json()["bookmark"]["id"]

    # 4. Retry finalize -> returns SAME bookmark with X-Idempotent-Replay header
    fin_retry = post_signed_json(client, path=f"/v1/uploads/{upload_id}/finalize", device=device)
    assert fin_retry.status_code == 200
    assert fin_retry.headers.get("X-Idempotent-Replay") == "true"
    assert fin_retry.json()["idempotent_replay"] is True
    assert fin_retry.json()["bookmark"]["id"] == bookmark_id

    owner_list = client.get("/v1/bookmarks", headers=user["headers"]).json()
    assert len(owner_list) == 1
    assert owner_list[0]["id"] == bookmark_id
    assert count_bookmarks_for_event(clean_db, device["device_id"], event["device_event_id"]) == 1

    # 5. Verify end-to-end event audit trace
    trace_resp = client.get(
        f"/v1/devices/{device['device_id']}/events/{event['device_event_id']}/trace",
        headers=user["headers"],
    )
    assert trace_resp.status_code == 200
    event_types = [e["event_type"] for e in trace_resp.json()["events"]]
    assert event_types[0] == "session_created"
    assert "blob_truncated" in event_types
    assert "blob_received" in event_types
    assert "finalized" in event_types
    assert event_types[-1] == "idempotent_replay"


async def test_post_commit_ghost_disconnect_replay(
    client: TestClient, app: FastAPI, clean_db: str
) -> None:
    user = register_and_login(client)
    device = provision_device(client, user_headers=user["headers"])
    event, raw, _digest = make_event_payload(payload_bytes=b"ghost-disconnect-audio" * 20)

    s_resp = post_signed_json(client, path="/v1/uploads", device=device, payload=event)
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
    assert client.put(put_path, headers=put_headers, content=raw).status_code == 200

    faulty_app = _DropResponseAfterCommitApp(app, target_suffix="/finalize")
    fin_path = f"/v1/uploads/{upload_id}/finalize"
    fin_headers = build_signed_headers(
        private_key=device["private_key"],
        device_id=device["device_id"],
        key_id=device["key_id"],
        method="POST",
        path=fin_path,
        body_bytes=b"",
    )

    transport = httpx.ASGITransport(app=faulty_app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as ac:
        with suppress(ConnectionResetError):
            await ac.post(fin_path, headers=fin_headers)

    assert faulty_app.dropped_count == 1
    # DB commit DID happen even though client saw a disconnect!
    assert count_bookmarks_for_event(clean_db, device["device_id"], event["device_event_id"]) == 1

    # Client retries finalize -> receives 200 replay, still EXACTLY 1 bookmark
    retry_resp = post_signed_json(client, path=fin_path, device=device)
    assert retry_resp.status_code == 200
    assert retry_resp.headers.get("X-Idempotent-Replay") == "true"
    assert retry_resp.json()["idempotent_replay"] is True
    assert count_bookmarks_for_event(clean_db, device["device_id"], event["device_event_id"]) == 1

    # Even restarting from POST /v1/uploads with same event ID returns the single bookmark
    restart = post_signed_json(client, path="/v1/uploads", device=device, payload=event)
    assert restart.status_code == 200
    assert restart.json()["status"] == "completed"
    assert restart.json()["bookmark"]["id"] == retry_resp.json()["bookmark"]["id"]
    assert count_bookmarks_for_event(clean_db, device["device_id"], event["device_event_id"]) == 1


def test_pre_commit_failure_rolls_back_cleanly(
    client: TestClient, clean_db: str, monkeypatch: Any
) -> None:
    user = register_and_login(client)
    device = provision_device(client, user_headers=user["headers"])
    event, raw, _digest = make_event_payload(payload_bytes=b"pre-commit-crash" * 10)

    s_resp = post_signed_json(client, path="/v1/uploads", device=device, payload=event)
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
    assert client.put(put_path, headers=put_headers, content=raw).status_code == 200

    original_mark = repo.mark_upload_completed

    def crash_once(*args: Any, **kwargs: Any) -> None:
        raise RuntimeError("Simulated DB crash right before COMMIT")

    monkeypatch.setattr(repo, "mark_upload_completed", crash_once)
    failed = post_signed_json(client, path=f"/v1/uploads/{upload_id}/finalize", device=device)
    assert failed.status_code == 500
    assert failed.json()["error"]["retryable"] is True
    assert count_bookmarks_for_event(clean_db, device["device_id"], event["device_event_id"]) == 0

    monkeypatch.setattr(repo, "mark_upload_completed", original_mark)
    recovered = post_signed_json(client, path=f"/v1/uploads/{upload_id}/finalize", device=device)
    assert recovered.status_code == 201
    assert count_bookmarks_for_event(clean_db, device["device_id"], event["device_event_id"]) == 1


def test_concurrent_duplicate_session_and_finalize_storm(
    client: TestClient, app: FastAPI, clean_db: str
) -> None:
    user = register_and_login(client)
    device = provision_device(client, user_headers=user["headers"])
    event, raw, _digest = make_event_payload(payload_bytes=b"concurrent-race-payload" * 16)

    def send_create(_: int) -> tuple[int, str]:
        # Omit `with`: outer `client` fixture already owns the shared app lifespan/DB pool.
        tc = TestClient(app)
        r = post_signed_json(tc, path="/v1/uploads", device=device, payload=event)
        return r.status_code, r.json()["upload_id"]

    with ThreadPoolExecutor(max_workers=10) as pool:
        create_results = list(pool.map(send_create, range(10)))

    assert all(code in {200, 201} for code, _ in create_results)
    upload_ids = {uid for _, uid in create_results}
    assert len(upload_ids) == 1
    upload_id = next(iter(upload_ids))

    put_path = f"/v1/uploads/{upload_id}/content"
    put_headers = build_signed_headers(
        private_key=device["private_key"],
        device_id=device["device_id"],
        key_id=device["key_id"],
        method="PUT",
        path=put_path,
        body_bytes=raw,
    )
    assert client.put(put_path, headers=put_headers, content=raw).status_code == 200

    fin_path = f"/v1/uploads/{upload_id}/finalize"

    def send_finalize(_: int) -> tuple[int, str]:
        tc = TestClient(app)
        r = post_signed_json(tc, path=fin_path, device=device)
        return r.status_code, r.json()["bookmark"]["id"]

    with ThreadPoolExecutor(max_workers=10) as pool:
        fin_results = list(pool.map(send_finalize, range(10)))

    statuses = [code for code, _ in fin_results]
    bookmark_ids = {bid for _, bid in fin_results}
    assert all(code in {200, 201} for code in statuses)
    assert statuses.count(201) == 1
    assert statuses.count(200) == 9
    assert len(bookmark_ids) == 1
    assert count_bookmarks_for_event(clean_db, device["device_id"], event["device_event_id"]) == 1


def test_idempotency_key_conflict_different_payload(client: TestClient, clean_db: str) -> None:
    user = register_and_login(client)
    device = provision_device(client, user_headers=user["headers"])
    event1, raw1, _ = make_event_payload(payload_bytes=b"recording-number-one")
    event_id = event1["device_event_id"]

    s1 = post_signed_json(client, path="/v1/uploads", device=device, payload=event1)
    assert s1.status_code == 201

    # Same device_event_id reused with DIFFERENT bytes/SHA-256 -> must fail with 409!
    event2, _raw2, _ = make_event_payload(
        payload_bytes=b"completely-different-recording", device_event_id=event_id
    )
    conflict = post_signed_json(client, path="/v1/uploads", device=device, payload=event2)
    assert conflict.status_code == 409
    err = conflict.json()["error"]
    assert err["code"] == "IDEMPOTENCY_KEY_CONFLICT"
    assert err["retryable"] is False

    # Original upload remains intact
    put_path = f"/v1/uploads/{s1.json()['upload_id']}/content"
    put_headers = build_signed_headers(
        private_key=device["private_key"],
        device_id=device["device_id"],
        key_id=device["key_id"],
        method="PUT",
        path=put_path,
        body_bytes=raw1,
    )
    assert client.put(put_path, headers=put_headers, content=raw1).status_code == 200
    assert json.loads(
        post_signed_json(
            client, path=f"/v1/uploads/{s1.json()['upload_id']}/finalize", device=device
        ).text
    )["bookmark"]["content_sha256"] == event1["payload_sha256"]
