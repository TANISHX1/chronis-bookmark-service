from __future__ import annotations

from fastapi import APIRouter, Depends, Query, Request

from app.api.deps import UserPrincipal, get_request_id, require_user
from app.core.config import Settings, get_settings
from app.db import repositories as repo
from app.db.session import db_session, set_rls_user
from app.schemas.contracts import BookmarkResponse
from app.services.ingestion import row_to_bookmark_response

router = APIRouter(prefix="/v1/twin", tags=["digital-twin"])


@router.get("/knowledge", response_model=list[BookmarkResponse])
def get_twin_knowledge(
    request: Request,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    principal: UserPrincipal = Depends(require_user),
    settings: Settings = Depends(get_settings),
) -> list[BookmarkResponse]:
    """Return ONLY non-deleted bookmarks explicitly opted into share_with_twin=true."""
    with db_session() as db:
        set_rls_user(db, principal.user_id)
        rows = repo.list_twin_knowledge(
            db, owner_user_id=principal.user_id, limit=limit, offset=offset
        )
        repo.record_ingestion_event(
            db,
            request_id=get_request_id(request),
            event_type="twin_read",
            http_status=200,
            actor_user_id=principal.user_id,
            details={"returned_count": len(rows)},
        )
    skew_warn_ms = settings.clock_skew_warn_seconds * 1000
    return [row_to_bookmark_response(r, skew_warn_ms=skew_warn_ms) for r in rows]
