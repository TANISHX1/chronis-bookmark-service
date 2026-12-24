from __future__ import annotations

import base64
from datetime import datetime
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator

BookmarkType = Literal["voice_memo", "decision_marker", "highlight", "manual_pin"]
ContentType = Literal[
    "audio/opus",
    "audio/wav",
    "audio/ogg",
    "application/json",
    "application/octet-stream",
]
Visibility = Literal["private", "shared"]

SHA256_PATTERN = r"^[0-9a-f]{64}$"
SEMVER_PATTERN = r"^\d+\.\d+\.\d+(-[a-zA-Z0-9.-]+)?$"


# ---------------------------------------------------------------------------
# Auth & Devices
# ---------------------------------------------------------------------------

class RegisterRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    email: str = Field(min_length=5, max_length=254)
    password: str = Field(min_length=8, max_length=128)

    @field_validator("email")
    @classmethod
    def check_email(cls, v: str) -> str:
        v = v.strip().lower()
        if "@" not in v or "." not in v.split("@", 1)[1]:
            raise ValueError("Invalid email address format.")
        return v


class LoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    email: str
    password: str


class TokenResponse(BaseModel):
    access_token: str
    token_type: Literal["bearer"] = "bearer"
    expires_at: datetime
    user_id: UUID


class UserResponse(BaseModel):
    id: UUID
    email: str
    status: str
    created_at: datetime


class DeviceCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    hardware_serial: str = Field(min_length=3, max_length=64)
    label: str = Field(default="", max_length=100)
    key_id: str = Field(min_length=4, max_length=64)
    public_key_b64: str = Field(min_length=40, max_length=64)

    @field_validator("public_key_b64")
    @classmethod
    def validate_ed25519_key(cls, v: str) -> str:
        raw = base64.b64decode(v, validate=True)
        if len(raw) != 32:
            raise ValueError("public_key_b64 must decode to a 32-byte raw Ed25519 public key.")
        return v


class DeviceKeyRotateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    key_id: str = Field(min_length=4, max_length=64)
    public_key_b64: str = Field(min_length=40, max_length=64)

    @field_validator("public_key_b64")
    @classmethod
    def validate_ed25519_key(cls, v: str) -> str:
        raw = base64.b64decode(v, validate=True)
        if len(raw) != 32:
            raise ValueError("public_key_b64 must decode to a 32-byte raw Ed25519 public key.")
        return v


class DeviceResponse(BaseModel):
    id: UUID
    owner_user_id: UUID
    hardware_serial: str
    label: str
    status: str
    active_key_id: str | None = None
    created_at: datetime
    revoked_at: datetime | None = None


class DeviceKeyResponse(BaseModel):
    key_id: str
    public_key_b64: str
    status: str
    created_at: datetime
    revoked_at: datetime | None = None


# ---------------------------------------------------------------------------
# Hardware Bookmark Event Contract v1.0
# ---------------------------------------------------------------------------

class DeviceTelemetry(BaseModel):
    model_config = ConfigDict(extra="forbid")

    battery_pct: int | None = Field(default=None, ge=0, le=100)
    rssi_dbm: int | None = Field(default=None, ge=-120, le=0)


class BookmarkEventContractV1(BaseModel):
    """Canonical data contract agreed between hardware, backend, and ML teams."""

    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["1.0"] = "1.0"
    device_id: UUID | None = Field(
        default=None,
        description="Optional; if supplied, must exactly match the authenticated X-Device-Id.",
    )
    device_event_id: UUID = Field(
        description="Pendant-generated UUID anchoring idempotency across retries."
    )
    firmware_version: str = Field(pattern=SEMVER_PATTERN, max_length=32)
    sequence_no: int | None = Field(default=None, ge=0)
    bookmark_type: BookmarkType
    captured_at: datetime = Field(
        description="Timezone-aware ISO-8601 capture timestamp from pendant RTC."
    )
    duration_ms: int = Field(ge=0, le=300_000)
    content_type: ContentType
    payload_sha256: str = Field(pattern=SHA256_PATTERN)
    expected_bytes: int = Field(ge=0, le=10 * 1024 * 1024)
    transcript_hint: str | None = Field(default=None, max_length=2000)
    telemetry: DeviceTelemetry = Field(default_factory=DeviceTelemetry)
    share_with_twin: bool = Field(
        default=False,
        description="Explicit opt-in for including this bookmark in digital twin knowledge.",
    )

    @field_validator("captured_at")
    @classmethod
    def require_tz_aware(cls, v: datetime) -> datetime:
        if v.tzinfo is None or v.utcoffset() is None:
            raise ValueError(
                "captured_at must include timezone information (e.g. 'Z' or '+00:00')."
            )
        return v


class InlineBookmarkUploadRequest(BaseModel):
    """Single-request convenience upload for small inline payloads."""

    model_config = ConfigDict(extra="forbid")

    event: BookmarkEventContractV1
    payload_b64: str = Field(description="Base64-encoded raw payload matching payload_sha256.")


class UploadSessionResponse(BaseModel):
    upload_id: UUID
    device_id: UUID
    device_event_id: UUID
    status: str
    payload_sha256: str
    expected_bytes: int
    received_bytes: int
    content_type: str
    attempt_count: int
    expires_at: datetime
    idempotent_replay: bool = False
    bookmark: BookmarkResponse | None = None


class BookmarkResponse(BaseModel):
    id: UUID
    upload_session_id: UUID
    owner_user_id: UUID
    device_id: UUID
    device_event_id: UUID
    schema_version: str
    firmware_version: str
    sequence_no: int | None = None
    bookmark_type: BookmarkType
    captured_at: datetime
    server_received_at: datetime
    clock_skew_ms: int
    clock_skew_warning: bool = False
    duration_ms: int
    content_sha256: str
    byte_length: int
    content_type: str
    transcript_hint: str | None = None
    telemetry: dict[str, Any] = Field(default_factory=dict)
    visibility: Visibility
    share_with_twin: bool
    created_at: datetime


class FinalizeResponse(BaseModel):
    idempotent_replay: bool
    bookmark: BookmarkResponse


class BookmarkSharingUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    visibility: Visibility | None = None
    share_with_twin: bool | None = None


class GrantCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    grantee_user_id: UUID


class GrantResponse(BaseModel):
    id: UUID
    bookmark_id: UUID
    owner_user_id: UUID
    grantee_user_id: UUID
    created_at: datetime
    revoked_at: datetime | None = None


class IngestionTraceEntry(BaseModel):
    id: int
    request_id: UUID
    device_id: UUID | None = None
    device_event_id: UUID | None = None
    upload_session_id: UUID | None = None
    actor_user_id: UUID | None = None
    event_type: str
    http_status: int
    error_code: str | None = None
    details: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime


class EventTraceResponse(BaseModel):
    device_id: UUID
    device_event_id: UUID
    events: list[IngestionTraceEntry]


# Resolve forward reference for UploadSessionResponse.bookmark
UploadSessionResponse.model_rebuild()
