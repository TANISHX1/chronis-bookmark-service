from __future__ import annotations

from uuid import UUID

from fastapi import APIRouter, Depends, Request, Response

from app.api.deps import (
    DevicePrincipal,
    get_blob_store,
    get_request_id,
    require_device_signed_body,
    require_device_stream,
)
from app.core.config import Settings, get_settings
from app.schemas.contracts import (
    BookmarkEventContractV1,
    FinalizeResponse,
    InlineBookmarkUploadRequest,
    UploadSessionResponse,
)
from app.services.ingestion import (
    create_or_resume_upload_session,
    finalize_upload_session,
    ingest_inline_bookmark,
    store_upload_stream,
)
from app.storage.base import BlobStore

router = APIRouter(tags=["uploads"])


@router.post("/v1/uploads", response_model=UploadSessionResponse)
def create_upload_session(
    payload: BookmarkEventContractV1,
    response: Response,
    request: Request,
    device: DevicePrincipal = Depends(require_device_signed_body),
    settings: Settings = Depends(get_settings),
) -> UploadSessionResponse:
    result, status_code = create_or_resume_upload_session(
        device_id=device.device_id,
        owner_user_id=device.owner_user_id,
        request_id=get_request_id(request),
        event=payload,
        settings=settings,
    )
    response.status_code = status_code
    if result.idempotent_replay:
        response.headers["X-Idempotent-Replay"] = "true"
    return result


@router.put("/v1/uploads/{upload_id}/content", response_model=UploadSessionResponse)
async def upload_session_content(
    upload_id: UUID,
    request: Request,
    response: Response,
    device: DevicePrincipal = Depends(require_device_stream),
    blob_store: BlobStore = Depends(get_blob_store),
    settings: Settings = Depends(get_settings),
) -> UploadSessionResponse:
    result = await store_upload_stream(
        upload_id=upload_id,
        device_id=device.device_id,
        request_id=get_request_id(request),
        header_content_sha256=device.content_sha256,
        chunks=request.stream(),
        blob_store=blob_store,
        settings=settings,
    )
    if result.idempotent_replay:
        response.headers["X-Idempotent-Replay"] = "true"
    return result


@router.post("/v1/uploads/{upload_id}/finalize", response_model=FinalizeResponse)
def finalize_upload(
    upload_id: UUID,
    request: Request,
    response: Response,
    device: DevicePrincipal = Depends(require_device_signed_body),
    blob_store: BlobStore = Depends(get_blob_store),
    settings: Settings = Depends(get_settings),
) -> FinalizeResponse:
    result, status_code = finalize_upload_session(
        upload_id=upload_id,
        device_id=device.device_id,
        request_id=get_request_id(request),
        blob_store=blob_store,
        settings=settings,
    )
    response.status_code = status_code
    if result.idempotent_replay:
        response.headers["X-Idempotent-Replay"] = "true"
    return result


@router.post("/v1/bookmarks/upload", response_model=FinalizeResponse)
def inline_bookmark_upload(
    payload: InlineBookmarkUploadRequest,
    request: Request,
    response: Response,
    device: DevicePrincipal = Depends(require_device_signed_body),
    blob_store: BlobStore = Depends(get_blob_store),
    settings: Settings = Depends(get_settings),
) -> FinalizeResponse:
    result, status_code = ingest_inline_bookmark(
        device_id=device.device_id,
        owner_user_id=device.owner_user_id,
        request_id=get_request_id(request),
        event=payload.event,
        payload_b64=payload.payload_b64,
        blob_store=blob_store,
        settings=settings,
    )
    response.status_code = status_code
    if result.idempotent_replay:
        response.headers["X-Idempotent-Replay"] = "true"
    return result
