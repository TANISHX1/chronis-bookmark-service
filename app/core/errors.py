from __future__ import annotations

import logging
from typing import Any
from uuid import uuid4

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

logger = logging.getLogger("chronis.errors")


class AppError(Exception):
    """Base structured domain error carrying retry guidance for firmware clients."""

    status_code: int = 500
    code: str = "INTERNAL_ERROR"
    retryable: bool = False

    def __init__(
        self,
        message: str,
        *,
        code: str | None = None,
        status_code: int | None = None,
        retryable: bool | None = None,
        details: list[dict[str, Any]] | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        if code is not None:
            self.code = code
        if status_code is not None:
            self.status_code = status_code
        if retryable is not None:
            self.retryable = retryable
        self.details = details or []


class AuthError(AppError):
    status_code = 401
    code = "AUTHENTICATION_FAILED"
    retryable = False


class ForbiddenError(AppError):
    status_code = 403
    code = "FORBIDDEN"
    retryable = False


class NotFoundError(AppError):
    status_code = 404
    code = "NOT_FOUND"
    retryable = False


class ConflictError(AppError):
    status_code = 409
    code = "CONFLICT"
    retryable = False


class PayloadTooLargeError(AppError):
    status_code = 413
    code = "PAYLOAD_TOO_LARGE"
    retryable = False


class ValidationAppError(AppError):
    status_code = 422
    code = "VALIDATION_FAILED"
    retryable = False


class IncompleteUploadError(AppError):
    status_code = 400
    code = "UPLOAD_INCOMPLETE"
    retryable = True


class HashMismatchError(AppError):
    status_code = 422
    code = "PAYLOAD_HASH_MISMATCH"
    retryable = True


def _get_request_id(request: Request) -> str:
    rid = getattr(request.state, "request_id", None)
    return str(rid) if rid else str(uuid4())


def error_response(
    *,
    request: Request,
    status_code: int,
    code: str,
    message: str,
    retryable: bool,
    details: list[dict[str, Any]] | None = None,
) -> JSONResponse:
    rid = _get_request_id(request)
    return JSONResponse(
        status_code=status_code,
        headers={"X-Request-Id": rid},
        content={
            "error": {
                "code": code,
                "message": message,
                "request_id": rid,
                "retryable": retryable,
                "details": details or [],
            }
        },
    )


def register_exception_handlers(app: FastAPI) -> None:
    @app.exception_handler(AppError)
    async def handle_app_error(request: Request, exc: AppError) -> JSONResponse:
        return error_response(
            request=request,
            status_code=exc.status_code,
            code=exc.code,
            message=exc.message,
            retryable=exc.retryable,
            details=exc.details,
        )

    @app.exception_handler(RequestValidationError)
    async def handle_validation_error(
        request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        details = [
            {
                "field": ".".join(str(p) for p in err.get("loc", ())),
                "reason": err.get("msg", "Invalid value"),
                "type": err.get("type", "value_error"),
            }
            for err in exc.errors()
        ]
        return error_response(
            request=request,
            status_code=422,
            code="SCHEMA_VALIDATION_FAILED",
            message="Request payload failed schema validation.",
            retryable=False,
            details=details,
        )

    @app.exception_handler(StarletteHTTPException)
    async def handle_http_exception(
        request: Request, exc: StarletteHTTPException
    ) -> JSONResponse:
        return error_response(
            request=request,
            status_code=exc.status_code,
            code=f"HTTP_{exc.status_code}",
            message=str(exc.detail),
            retryable=exc.status_code in {408, 429, 502, 503, 504},
        )

    @app.exception_handler(Exception)
    async def handle_unexpected_error(request: Request, exc: Exception) -> JSONResponse:
        rid = _get_request_id(request)
        logger.exception(
            "unhandled exception request_id=%s method=%s path=%s",
            rid,
            request.method,
            request.url.path,
            exc_info=exc,
        )
        return error_response(
            request=request,
            status_code=500,
            code="INTERNAL_ERROR",
            message="An unexpected internal error occurred.",
            retryable=True,
        )
