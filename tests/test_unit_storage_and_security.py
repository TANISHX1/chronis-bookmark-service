from __future__ import annotations

import hashlib
import json
from collections.abc import AsyncIterator
from pathlib import Path

import pytest

from app.core.errors import HashMismatchError, IncompleteUploadError, PayloadTooLargeError
from app.core.security import (
    create_access_token,
    decode_access_token,
    generate_ed25519_keypair,
    sign_device_request,
    verify_device_signature,
)
from app.schemas.contracts import BookmarkEventContractV1
from app.storage.local import LocalBlobStore


async def _chunks(data: bytes, size: int = 4) -> AsyncIterator[bytes]:
    for i in range(0, len(data), size):
        yield data[i : i + size]


async def test_local_blob_store_atomic_commit_and_cleanup(tmp_path: Path) -> None:
    store = LocalBlobStore(tmp_path / "storage")
    payload = b"hello-chronis-pendant-audio"
    digest = hashlib.sha256(payload).hexdigest()

    # Truncated stream unlinks temp file
    with pytest.raises(IncompleteUploadError):
        await store.put_stream(
            _chunks(payload[:10]),
            expected_sha256=digest,
            expected_bytes=len(payload),
            max_bytes=1024,
        )
    assert list(store.staging_dir.glob("*.tmp")) == []

    # Hash mismatch unlinks temp file
    with pytest.raises(HashMismatchError):
        await store.put_stream(
            _chunks(b"X" * len(payload)),
            expected_sha256=digest,
            expected_bytes=len(payload),
            max_bytes=1024,
        )
    assert list(store.staging_dir.glob("*.tmp")) == []

    # Oversize stream unlinks temp file
    with pytest.raises(PayloadTooLargeError):
        await store.put_stream(
            _chunks(payload),
            expected_sha256=digest,
            expected_bytes=len(payload),
            max_bytes=8,
        )
    assert list(store.staging_dir.glob("*.tmp")) == []

    # Valid stream commits atomically into content-addressed path
    stored = await store.put_stream(
        _chunks(payload),
        expected_sha256=digest,
        expected_bytes=len(payload),
        max_bytes=1024,
    )
    assert stored.storage_key == f"blobs/{digest[:2]}/{digest[2:4]}/{digest}"
    assert store.exists(stored.storage_key)
    assert b"".join(store.open_stream(stored.storage_key)) == payload
    assert list(store.staging_dir.glob("*.tmp")) == []

    # Path traversal is blocked
    with pytest.raises(ValueError):
        store.exists("../../etc/passwd")


def test_ed25519_signing_and_tamper_detection() -> None:
    priv, pub_b64 = generate_ed25519_keypair()
    digest = hashlib.sha256(b"payload").hexdigest()
    sig = sign_device_request(
        private_key=priv,
        method="POST",
        path="/v1/uploads",
        timestamp="1700000000",
        content_sha256=digest,
        device_id="11111111-1111-1111-1111-111111111111",
        key_id="k1",
    )
    assert verify_device_signature(
        public_key_b64=pub_b64,
        signature_b64=sig,
        method="POST",
        path="/v1/uploads",
        timestamp="1700000000",
        content_sha256=digest,
        device_id="11111111-1111-1111-1111-111111111111",
        key_id="k1",
    )
    assert not verify_device_signature(
        public_key_b64=pub_b64,
        signature_b64=sig,
        method="PUT",
        path="/v1/uploads",
        timestamp="1700000000",
        content_sha256=digest,
        device_id="11111111-1111-1111-1111-111111111111",
        key_id="k1",
    )


def test_jwt_roundtrip_and_wrong_secret() -> None:
    from uuid import uuid4

    uid = uuid4()
    secret = "a-very-strong-test-secret-key-at-least-32-chars"
    token, jti, _exp = create_access_token(user_id=uid, secret=secret, ttl_seconds=60)
    claims = decode_access_token(token, secret=secret)
    assert claims.user_id == uid
    assert claims.jti == jti

    with pytest.raises(Exception):
        decode_access_token(token, secret="wrong-secret-key-at-least-32-characters-long")


def test_exported_json_schema_matches_pydantic_model() -> None:
    schema_path = Path(__file__).resolve().parents[1] / "schemas" / "bookmark_event.v1.json"
    exported = json.loads(schema_path.read_text(encoding="utf-8"))
    generated = BookmarkEventContractV1.model_json_schema()
    generated["$schema"] = "https://json-schema.org/draft/2020-12/schema"
    generated["$id"] = "https://chronis.example/schemas/bookmark_event.v1.json"
    assert exported == generated
