from __future__ import annotations

from collections.abc import AsyncIterator, Iterator
from dataclasses import dataclass
from typing import Protocol


@dataclass(frozen=True)
class StoredBlob:
    storage_key: str
    sha256: str
    byte_length: int


def make_cas_key(sha256_hex: str) -> str:
    """Content-addressed storage key partitioned by digest prefix."""
    digest = sha256_hex.lower()
    return f"blobs/{digest[:2]}/{digest[2:4]}/{digest}"


class BlobStore(Protocol):
    async def put_stream(
        self,
        chunks: AsyncIterator[bytes],
        *,
        expected_sha256: str,
        expected_bytes: int,
        max_bytes: int,
    ) -> StoredBlob:
        """Stream bytes into staging, verify length & SHA-256, then commit atomically."""
        ...

    def put_bytes(
        self,
        data: bytes,
        *,
        expected_sha256: str,
        expected_bytes: int,
        max_bytes: int,
    ) -> StoredBlob:
        """Synchronously verify and store an in-memory payload."""
        ...

    def exists(self, storage_key: str) -> bool:
        ...

    def open_stream(self, storage_key: str, *, chunk_size: int = 65536) -> Iterator[bytes]:
        ...

    def delete_staging_prefix(self, older_than_epoch: float) -> int:
        """Remove orphaned staging temp files older than cutoff timestamp."""
        ...

    def delete_blob(self, storage_key: str) -> None:
        ...
