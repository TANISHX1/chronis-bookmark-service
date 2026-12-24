from __future__ import annotations

import hashlib
import io
from collections.abc import AsyncIterator, Iterator
from typing import Any

from app.core.errors import HashMismatchError, IncompleteUploadError, PayloadTooLargeError
from app.storage.base import StoredBlob, make_cas_key


class S3BlobStore:
    """Optional S3/MinIO content-addressed adapter (enabled via STORAGE_BACKEND=s3).

    Buffer-verifies payload length and SHA-256 before executing an idempotent
    ``put_object`` to the content-addressed key ``blobs/<aa>/<bb>/<sha256>``.
    """

    def __init__(
        self,
        *,
        bucket: str,
        endpoint_url: str | None = None,
        access_key: str | None = None,
        secret_key: str | None = None,
        region: str = "us-east-1",
    ) -> None:
        try:
            import boto3
        except ImportError as exc:
            raise RuntimeError(
                "boto3 is required when STORAGE_BACKEND=s3. Install with `pip install .[s3]`."
            ) from exc

        self.bucket = bucket
        self._client: Any = boto3.client(
            "s3",
            endpoint_url=endpoint_url,
            aws_access_key_id=access_key,
            aws_secret_access_key=secret_key,
            region_name=region,
        )

    async def put_stream(
        self,
        chunks: AsyncIterator[bytes],
        *,
        expected_sha256: str,
        expected_bytes: int,
        max_bytes: int,
    ) -> StoredBlob:
        buf = io.BytesIO()
        received = 0
        async for chunk in chunks:
            if not chunk:
                continue
            received += len(chunk)
            if received > max_bytes:
                raise PayloadTooLargeError(
                    f"Upload exceeds maximum allowed size of {max_bytes} bytes."
                )
            if received > expected_bytes:
                raise IncompleteUploadError(
                    "Upload exceeded declared expected_bytes.",
                    code="PAYLOAD_SIZE_MISMATCH",
                    retryable=True,
                )
            buf.write(chunk)
        return self.put_bytes(
            buf.getvalue(),
            expected_sha256=expected_sha256,
            expected_bytes=expected_bytes,
            max_bytes=max_bytes,
        )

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
                f"Upload exceeds maximum allowed size of {max_bytes} bytes."
            )
        if len(data) != expected_bytes:
            raise IncompleteUploadError(
                "Uploaded byte length does not match declared expected_bytes.",
                code="PAYLOAD_SIZE_MISMATCH",
                retryable=True,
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
        storage_key = make_cas_key(actual_sha256)
        self._client.put_object(Bucket=self.bucket, Key=storage_key, Body=data)
        return StoredBlob(storage_key=storage_key, sha256=actual_sha256, byte_length=len(data))

    def exists(self, storage_key: str) -> bool:
        from botocore.exceptions import ClientError

        try:
            self._client.head_object(Bucket=self.bucket, Key=storage_key)
            return True
        except ClientError as exc:
            error_code = str(exc.response.get("Error", {}).get("Code", ""))
            if error_code in {"404", "NoSuchKey", "NotFound"}:
                return False
            raise

    def open_stream(self, storage_key: str, *, chunk_size: int = 65536) -> Iterator[bytes]:
        obj = self._client.get_object(Bucket=self.bucket, Key=storage_key)
        body = obj["Body"]
        while True:
            chunk = body.read(chunk_size)
            if not chunk:
                break
            yield chunk

    def delete_staging_prefix(self, older_than_epoch: float | None = None) -> int:
        # S3 single-PUT objects commit atomically; lifecycle rules handle multipart aborts.
        return 0

    def delete_blob(self, storage_key: str) -> None:
        self._client.delete_object(Bucket=self.bucket, Key=storage_key)
