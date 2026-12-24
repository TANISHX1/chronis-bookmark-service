from __future__ import annotations

from uuid import UUID, uuid4

from fastapi import APIRouter, Depends
from sqlalchemy.exc import IntegrityError

from app.api.deps import UserPrincipal, require_user
from app.core.errors import ConflictError, NotFoundError
from app.db import repositories as repo
from app.db.session import db_session
from app.schemas.contracts import (
    DeviceCreateRequest,
    DeviceKeyResponse,
    DeviceKeyRotateRequest,
    DeviceResponse,
    EventTraceResponse,
    IngestionTraceEntry,
)

router = APIRouter(prefix="/v1/devices", tags=["devices"])


@router.post("", response_model=DeviceResponse, status_code=201)
def register_device(
    payload: DeviceCreateRequest,
    principal: UserPrincipal = Depends(require_user),
) -> DeviceResponse:
    try:
        with db_session() as db:
            device = repo.create_device_with_key(
                db,
                device_id=uuid4(),
                owner_user_id=principal.user_id,
                hardware_serial=payload.hardware_serial.strip(),
                label=payload.label.strip(),
                key_row_id=uuid4(),
                key_id=payload.key_id.strip(),
                public_key_b64=payload.public_key_b64,
            )
    except IntegrityError as exc:
        raise ConflictError(
            "A device with this hardware_serial or key_id already exists.",
            code="DEVICE_CONFLICT",
            retryable=False,
        ) from exc
    return DeviceResponse(**device)


@router.get("", response_model=list[DeviceResponse])
def list_devices(principal: UserPrincipal = Depends(require_user)) -> list[DeviceResponse]:
    with db_session() as db:
        rows = repo.list_devices_for_owner(db, principal.user_id)
    return [DeviceResponse(**r) for r in rows]


@router.post("/{device_id}/revoke", response_model=DeviceResponse)
def revoke_device(
    device_id: UUID,
    principal: UserPrincipal = Depends(require_user),
) -> DeviceResponse:
    with db_session() as db:
        device = repo.revoke_device(
            db, device_id=device_id, owner_user_id=principal.user_id
        )
        if device is None:
            raise NotFoundError("Device not found.", code="DEVICE_NOT_FOUND")
    return DeviceResponse(**device)


@router.post("/{device_id}/keys/rotate", response_model=DeviceKeyResponse)
def rotate_key(
    device_id: UUID,
    payload: DeviceKeyRotateRequest,
    principal: UserPrincipal = Depends(require_user),
) -> DeviceKeyResponse:
    try:
        with db_session() as db:
            key = repo.rotate_device_key(
                db,
                device_id=device_id,
                owner_user_id=principal.user_id,
                new_key_row_id=uuid4(),
                new_key_id=payload.key_id.strip(),
                new_public_key_b64=payload.public_key_b64,
            )
            if key is None:
                raise NotFoundError(
                    "Active device not found.", code="DEVICE_NOT_FOUND"
                )
    except IntegrityError as exc:
        raise ConflictError(
            "A signing key with this key_id already exists.",
            code="KEY_ID_CONFLICT",
            retryable=False,
        ) from exc
    return DeviceKeyResponse(**key)


@router.get("/{device_id}/events/{device_event_id}/trace", response_model=EventTraceResponse)
def trace_device_event(
    device_id: UUID,
    device_event_id: UUID,
    principal: UserPrincipal = Depends(require_user),
) -> EventTraceResponse:
    with db_session() as db:
        device = repo.get_device_for_owner(
            db, device_id=device_id, owner_user_id=principal.user_id
        )
        if device is None:
            raise NotFoundError("Device not found.", code="DEVICE_NOT_FOUND")
        events = repo.get_event_trace(
            db, device_id=device_id, device_event_id=device_event_id
        )
    return EventTraceResponse(
        device_id=device_id,
        device_event_id=device_event_id,
        events=[IngestionTraceEntry(**e) for e in events],
    )
