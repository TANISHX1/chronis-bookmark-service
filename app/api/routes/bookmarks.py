from __future__ import annotations

from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, Query, Request, Response
from fastapi.responses import StreamingResponse

from app.api.deps import UserPrincipal, get_blob_store, get_request_id, require_user
from app.core.config import Settings, get_settings
from app.core.errors import ConflictError, NotFoundError, ValidationAppError
from app.db import repositories as repo
from app.db.session import db_session, set_rls_user
from app.schemas.contracts import (
    BookmarkResponse,
    BookmarkSharingUpdateRequest,
    GrantCreateRequest,
    GrantResponse,
)
from app.services.ingestion import row_to_bookmark_response
from app.storage.base import BlobStore

router = APIRouter(prefix="/v1/bookmarks", tags=["bookmarks"])


@router.get("", response_model=list[BookmarkResponse])
def list_bookmarks(
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    principal: UserPrincipal = Depends(require_user),
    settings: Settings = Depends(get_settings),
) -> list[BookmarkResponse]:
    with db_session() as db:
        set_rls_user(db, principal.user_id)
        rows = repo.list_bookmarks_for_owner(
            db, owner_user_id=principal.user_id, limit=limit, offset=offset
        )
    skew_warn_ms = settings.clock_skew_warn_seconds * 1000
    return [row_to_bookmark_response(r, skew_warn_ms=skew_warn_ms) for r in rows]


@router.get("/{bookmark_id}", response_model=BookmarkResponse)
def get_bookmark(
    bookmark_id: UUID,
    request: Request,
    principal: UserPrincipal = Depends(require_user),
    settings: Settings = Depends(get_settings),
) -> BookmarkResponse:
    request_id = get_request_id(request)
    with db_session() as db:
        set_rls_user(db, principal.user_id)
        row = repo.get_bookmark_for_user(
            db, bookmark_id=bookmark_id, user_id=principal.user_id
        )
        if row is None:
            repo.record_ingestion_event(
                db,
                request_id=request_id,
                event_type="access_denied",
                http_status=404,
                actor_user_id=principal.user_id,
                error_code="BOOKMARK_NOT_FOUND",
                details={"bookmark_id": str(bookmark_id)},
            )
            db.commit()
            raise NotFoundError("Bookmark not found.", code="BOOKMARK_NOT_FOUND")
        repo.record_ingestion_event(
            db,
            request_id=request_id,
            event_type="bookmark_read",
            http_status=200,
            device_id=row["device_id"],
            device_event_id=row["device_event_id"],
            upload_session_id=row["upload_session_id"],
            actor_user_id=principal.user_id,
        )
    return row_to_bookmark_response(row, skew_warn_ms=settings.clock_skew_warn_seconds * 1000)


@router.get("/{bookmark_id}/content")
def download_bookmark_content(
    bookmark_id: UUID,
    principal: UserPrincipal = Depends(require_user),
    blob_store: BlobStore = Depends(get_blob_store),
) -> StreamingResponse:
    with db_session() as db:
        set_rls_user(db, principal.user_id)
        row = repo.get_bookmark_for_user(
            db, bookmark_id=bookmark_id, user_id=principal.user_id
        )
        if row is None:
            raise NotFoundError("Bookmark not found.", code="BOOKMARK_NOT_FOUND")
        storage_key = str(row["storage_key"])
        content_type = str(row["content_type"])
        digest = str(row["content_sha256"])

    if not blob_store.exists(storage_key):
        raise NotFoundError("Bookmark content object not found.", code="CONTENT_NOT_FOUND")

    return StreamingResponse(
        blob_store.open_stream(storage_key),
        media_type=content_type,
        headers={"ETag": f'"{digest}"'},
    )


@router.patch("/{bookmark_id}/sharing", response_model=BookmarkResponse)
def update_sharing(
    bookmark_id: UUID,
    payload: BookmarkSharingUpdateRequest,
    request: Request,
    principal: UserPrincipal = Depends(require_user),
    settings: Settings = Depends(get_settings),
) -> BookmarkResponse:
    if payload.visibility is None and payload.share_with_twin is None:
        raise ValidationAppError("Provide visibility and/or share_with_twin to update.")

    with db_session() as db:
        set_rls_user(db, principal.user_id)
        row = repo.update_bookmark_sharing(
            db,
            bookmark_id=bookmark_id,
            owner_user_id=principal.user_id,
            visibility=payload.visibility,
            share_with_twin=payload.share_with_twin,
        )
        if row is None:
            raise NotFoundError("Bookmark not found.", code="BOOKMARK_NOT_FOUND")
        repo.record_ingestion_event(
            db,
            request_id=get_request_id(request),
            event_type="sharing_updated",
            http_status=200,
            device_id=row["device_id"],
            device_event_id=row["device_event_id"],
            upload_session_id=row["upload_session_id"],
            actor_user_id=principal.user_id,
            details={"visibility": row["visibility"], "share_with_twin": row["share_with_twin"]},
        )
    return row_to_bookmark_response(row, skew_warn_ms=settings.clock_skew_warn_seconds * 1000)


@router.post("/{bookmark_id}/grants", response_model=GrantResponse, status_code=201)
def create_share_grant(
    bookmark_id: UUID,
    payload: GrantCreateRequest,
    request: Request,
    principal: UserPrincipal = Depends(require_user),
) -> GrantResponse:
    if payload.grantee_user_id == principal.user_id:
        raise ValidationAppError("Cannot grant access to yourself.", code="SELF_GRANT_INVALID")

    with db_session() as db:
        set_rls_user(db, principal.user_id)
        bookmark = repo.get_bookmark_for_user(
            db, bookmark_id=bookmark_id, user_id=principal.user_id
        )
        if bookmark is None or bookmark["owner_user_id"] != principal.user_id:
            raise NotFoundError("Bookmark not found.", code="BOOKMARK_NOT_FOUND")
        grantee = repo.get_user_by_id(db, payload.grantee_user_id)
        if grantee is None:
            raise NotFoundError("Grantee user not found.", code="GRANTEE_NOT_FOUND")

        grant = repo.create_grant(
            db,
            grant_id=uuid4(),
            bookmark_id=bookmark_id,
            owner_user_id=principal.user_id,
            grantee_user_id=payload.grantee_user_id,
        )
        if grant is None:
            raise ConflictError(
                "An active grant already exists for this user.",
                code="GRANT_ALREADY_EXISTS",
                retryable=False,
            )
        repo.record_ingestion_event(
            db,
            request_id=get_request_id(request),
            event_type="grant_created",
            http_status=201,
            device_id=bookmark["device_id"],
            device_event_id=bookmark["device_event_id"],
            upload_session_id=bookmark["upload_session_id"],
            actor_user_id=principal.user_id,
            details={"grantee_user_id": str(payload.grantee_user_id)},
        )
    return GrantResponse(**grant)


@router.delete("/{bookmark_id}/grants/{grant_id}", status_code=204)
def revoke_share_grant(
    bookmark_id: UUID,
    grant_id: UUID,
    request: Request,
    principal: UserPrincipal = Depends(require_user),
) -> Response:
    with db_session() as db:
        set_rls_user(db, principal.user_id)
        bookmark = repo.get_bookmark_for_user(
            db, bookmark_id=bookmark_id, user_id=principal.user_id
        )
        if bookmark is None or bookmark["owner_user_id"] != principal.user_id:
            raise NotFoundError("Bookmark not found.", code="BOOKMARK_NOT_FOUND")
        revoked = repo.revoke_grant(
            db,
            grant_id=grant_id,
            bookmark_id=bookmark_id,
            owner_user_id=principal.user_id,
        )
        if not revoked:
            raise NotFoundError("Active grant not found.", code="GRANT_NOT_FOUND")
        repo.record_ingestion_event(
            db,
            request_id=get_request_id(request),
            event_type="grant_revoked",
            http_status=204,
            device_id=bookmark["device_id"],
            device_event_id=bookmark["device_event_id"],
            upload_session_id=bookmark["upload_session_id"],
            actor_user_id=principal.user_id,
            details={"grant_id": str(grant_id)},
        )
    return Response(status_code=204)


@router.delete("/{bookmark_id}", status_code=204)
def delete_bookmark(
    bookmark_id: UUID,
    request: Request,
    principal: UserPrincipal = Depends(require_user),
) -> Response:
    with db_session() as db:
        set_rls_user(db, principal.user_id)
        deleted = repo.soft_delete_bookmark(
            db, bookmark_id=bookmark_id, owner_user_id=principal.user_id
        )
        if not deleted:
            raise NotFoundError("Bookmark not found.", code="BOOKMARK_NOT_FOUND")
        repo.record_ingestion_event(
            db,
            request_id=get_request_id(request),
            event_type="bookmark_deleted",
            http_status=204,
            actor_user_id=principal.user_id,
            details={"bookmark_id": str(bookmark_id)},
        )
    return Response(status_code=204)
