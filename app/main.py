from __future__ import annotations

import logging
import time
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from uuid import UUID, uuid4

from fastapi import FastAPI, Request, Response

from app.api.deps import init_blob_store
from app.api.routes import auth, bookmarks, devices, health, twin, uploads
from app.core.config import Settings, get_settings
from app.core.errors import register_exception_handlers
from app.db.session import dispose_engine, init_engine

logger = logging.getLogger("chronis.api")


def create_app(settings_override: Settings | None = None) -> FastAPI:
    settings = settings_override or get_settings()

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        init_engine(settings.database_url)
        init_blob_store(settings)
        try:
            yield
        finally:
            dispose_engine()

    app = FastAPI(
        title=settings.app_name,
        version="1.0.0",
        description=(
            "Idempotent, disconnect-safe bookmark ingestion API for the Chronis AI pendant."
        ),
        lifespan=lifespan,
    )

    if settings_override is not None:
        app.dependency_overrides[get_settings] = lambda: settings_override

    @app.middleware("http")
    async def request_context_middleware(
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        incoming_rid = request.headers.get("X-Request-Id")
        try:
            request_id = UUID(incoming_rid) if incoming_rid else uuid4()
        except ValueError:
            request_id = uuid4()
        request.state.request_id = request_id

        started = time.perf_counter()
        response = await call_next(request)
        elapsed_ms = (time.perf_counter() - started) * 1000.0
        response.headers["X-Request-Id"] = str(request_id)
        logger.info(
            "request completed method=%s path=%s status=%s duration_ms=%.2f request_id=%s",
            request.method,
            request.url.path,
            response.status_code,
            elapsed_ms,
            request_id,
        )
        return response

    register_exception_handlers(app)

    app.include_router(health.router)
    app.include_router(auth.router)
    app.include_router(devices.router)
    app.include_router(uploads.router)
    app.include_router(bookmarks.router)
    app.include_router(twin.router)

    return app


app = create_app()
