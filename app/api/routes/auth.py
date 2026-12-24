from __future__ import annotations

from uuid import uuid4

from fastapi import APIRouter, Depends, Response

from app.api.deps import UserPrincipal, require_user
from app.core.config import Settings, get_settings
from app.core.errors import AuthError, ConflictError
from app.core.security import create_access_token, hash_password, verify_password
from app.db import repositories as repo
from app.db.session import db_session
from app.schemas.contracts import LoginRequest, RegisterRequest, TokenResponse, UserResponse

router = APIRouter(prefix="/v1/auth", tags=["auth"])


@router.post("/register", response_model=UserResponse, status_code=201)
def register(payload: RegisterRequest) -> UserResponse:
    pw_hash = hash_password(payload.password)
    with db_session() as db:
        user = repo.create_user(db, user_id=uuid4(), email=payload.email, password_hash=pw_hash)
        if user is None:
            raise ConflictError(
                "An account with this email already exists.",
                code="EMAIL_ALREADY_EXISTS",
                retryable=False,
            )
    return UserResponse(**user)


@router.post("/login", response_model=TokenResponse)
def login(
    payload: LoginRequest,
    settings: Settings = Depends(get_settings),
) -> TokenResponse:
    with db_session() as db:
        user = repo.get_user_by_email(db, payload.email)
        if user is None or not verify_password(payload.password, str(user["password_hash"])):
            raise AuthError("Invalid email or password.", code="INVALID_CREDENTIALS")
        if user["status"] != "active":
            raise AuthError("Account is disabled.", code="ACCOUNT_DISABLED")

    token, _jti, expires_at = create_access_token(
        user_id=user["id"],
        secret=settings.jwt_secret,
        ttl_seconds=settings.jwt_ttl_seconds,
        algorithm=settings.jwt_algorithm,
    )
    return TokenResponse(
        access_token=token,
        expires_at=expires_at,
        user_id=user["id"],
    )


@router.post("/logout", status_code=204)
def logout(principal: UserPrincipal = Depends(require_user)) -> Response:
    with db_session() as db:
        repo.revoke_token(
            db,
            jti=principal.jti,
            user_id=principal.user_id,
            expires_at=principal.expires_at,
        )
    return Response(status_code=204)
