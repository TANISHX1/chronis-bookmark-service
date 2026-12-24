from __future__ import annotations

import hashlib
import os
import time
from collections.abc import AsyncIterator, Iterator
from pathlib import Path
from uuid import uuid4

from app.core.errors import HashMismatchError, IncompleteUploadError, PayloadTooLargeError
from app.storage.base import StoredBlob, make_cas_key


class LocalBlobStore:
    """Atomic content-addressed local filesystem blob store.

    Every upload streams into ``staging/<uuid>.tmp``. The file is fsynced and
    atomically moved into ``blobs/<aa>/<bb>/<sha256>`` only after exact byte
    count and SHA-256 verification succeed. Any disconnect, truncation, size
    overflow, or digest mismatch unlinks the temp file in ``finally``.
    """

    def __init__(self, root_dir: Path) -> None:
        self.root_dir = root_dir.resolve()
        self.staging_dir = self.root_dir / "staging"
        self.blobs_dir = self.root_dir / "blobs"
        self.staging_dir.mkdir(parents=True, exist_ok=True)
        self.blobs_dir.mkdir(parents=True, exist_ok=True)

    def _resolve_key(self, storage_key: str) -> Path:
        candidate = (self.root_dir / storage_key).resolve()
        if not candidate.is_relative_to(self.root_dir):
            raise ValueError("Invalid storage key path traversal attempt.")
        return candidate

    def _commit_temp(self, tmp_path: Path, expected_sha256: str, byte_length: int) -> StoredBlob:
        storage_key = make_cas_key(expected_sha256)
        dest_path = self._resolve_key(storage_key)
        dest_path.parent.mkdir(parents=True, exist_ok=True)
        # Atomic rename on POSIX filesystems; safe if another retry wrote identical bytes.
        os.replace(tmp_path, dest_path)
        return StoredBlob(storage_key=storage_key, sha256=expected_sha256, byte_length=byte_length)

    async def put_stream(
        self,
        chunks: AsyncIterator[bytes],
        *,
        expected_sha256: str,
        expected_bytes: int,
        max_bytes: int,
    ) -> StoredBlob:
        tmp_path = self.staging_dir / f"{uuid4()}.tmp"
        hasher = hashlib.sha256()
        received = 0
        committed = False

        try:
            with tmp_path.open("wb") as fh:
                async for chunk in chunks:
                    if not chunk:
                        continue
                    received += len(chunk)
                    if received > max_bytes:
                        raise PayloadTooLargeError(
                            f"Upload exceeds maximum allowed size of {max_bytes} bytes.",
                            details=[{"max_bytes": max_bytes, "received_bytes": received}],
                        )
                    if received > expected_bytes:
                        raise IncompleteUploadError(
                            "Upload exceeded declared expected_bytes.",
                            code="PAYLOAD_SIZE_MISMATCH",
                            retryable=True,
                            details=[
                                {"expected_bytes": expected_bytes, "received_bytes": received}
                            ],
                        )
                    hasher.update(chunk)
                    fh.write(chunk)
                fh.flush()
                os.fsync(fh.fileno())

            if received != expected_bytes:
                raise IncompleteUploadError(
                    "Upload ended before expected byte count was received.",
                    code="UPLOAD_INCOMPLETE",
                    retryable=True,
                    details=[{"expected_bytes": expected_bytes, "received_bytes": received}],
                )

            actual_sha256 = hasher.hexdigest()
            if actual_sha256 != expected_sha256.lower():
                raise HashMismatchError(
                    "Uploaded content SHA-256 does not match the declared digest.",
                    details=[
                        {
                            "field": "payload_sha256",
                            "expected": expected_sha256.lower(),
                            "actual": actual_sha256,
                        }
                    ],
                )

            stored = self._commit_temp(tmp_path, expected_sha256.lower(), received)
            committed = True
            return stored
        finally:
            if not committed and tmp_path.exists():
                tmp_path.unlink(missing_ok=True)

    def put_bytes(
        self,
        data: bytes,
        *,
        expected_sha256: str,
        expected_bytes: int,
        max_bytes: int,
    ) -> StoredBlob:
        if len(data) > max_bytes:
            raise PayloadTooLargeError(
                f"Upload exceeds maximum allowed size of {max_bytes} bytes.",
                details=[{"max_bytes": max_bytes, "received_bytes": len(data)}],
            )
        if len(data) != expected_bytes:
            raise IncompleteUploadError(
                "Uploaded byte length does not match declared expected_bytes.",
                code="PAYLOAD_SIZE_MISMATCH",
                retryable=True,
                details=[{"expected_bytes": expected_bytes, "received_bytes": len(data)}],
            )
        actual_sha256 = hashlib.sha256(data).hexdigest()
        if actual_sha256 != expected_sha256.lower():
            raise HashMismatchError(
                "Uploaded content SHA-256 does not match the declared digest.",
                details=[
                    {
                        "field": "payload_sha256",
                        "expected": expected_sha256.lower(),
                        "actual": actual_sha256,
                    }
                ],
            )

        tmp_path = self.staging_dir / f"{uuid4()}.tmp"
        committed = False
        try:
            with tmp_path.open("wb") as fh:
                fh.write(data)
                fh.flush()
                os.fsync(fh.fileno())
            stored = self._commit_temp(tmp_path, actual_sha256, len(data))
            committed = True
            return stored
        finally:
            if not committed and tmp_path.exists():
                tmp_path.unlink(missing_ok=True)

    def exists(self, storage_key: str) -> bool:
        return self._resolve_key(storage_key).is_file()

    def open_stream(self, storage_key: str, *, chunk_size: int = 65536) -> Iterator[bytes]:
        path = self._resolve_key(storage_key)
        with path.open("rb") as fh:
            while True:
                chunk = fh.read(chunk_size)
                if not chunk:
                    break
                yield chunk

    def delete_staging_prefix(self, older_than_epoch: float | None = None) -> int:
        cutoff = time.time() if older_than_epoch is None else older_than_epoch
        removed = 0
        for entry in self.staging_dir.glob("*.tmp"):
            try:
                if entry.stat().st_mtime <= cutoff:
                    entry.unlink(missing_ok=True)
                    removed += 1
            except FileNotFoundError:
                continue
        return removed

    def delete_blob(self, storage_key: str) -> None:
        self._resolve_key(storage_key).unlink(missing_ok=True)
