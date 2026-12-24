from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager, suppress
from uuid import UUID, uuid4

from fastapi import FastAPI, Request, Response

from app.api.deps import init_blob_store
from app.api.routes import auth, bookmarks, demo, devices, health, twin, uploads
from app.core.config import Settings, get_settings
from app.core.errors import register_exception_handlers
from app.db.session import dispose_engine, init_engine
from app.services.reconciler import reap_expired_uploads

logger = logging.getLogger("chronis.api")


def create_app(settings_override: Settings | None = None) -> FastAPI:
    settings = settings_override or get_settings()

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        init_engine(settings.database_url)
        blob_store = init_blob_store(settings)
        reconciler_task: asyncio.Task[None] | None = None

        async def _reconciler_loop(interval_seconds: int) -> None:
            while True:
                await asyncio.sleep(interval_seconds)
                try:
                    stats = await asyncio.to_thread(
                        reap_expired_uploads, blob_store=blob_store
                    )
                    if stats["expired_sessions"] or stats["removed_staging_files"]:
                        logger.info("reconciler completed stats=%s", stats)
                except Exception:
                    logger.exception("reconciler iteration failed")

        if settings.reconciler_interval_seconds > 0:
            reconciler_task = asyncio.create_task(
                _reconciler_loop(settings.reconciler_interval_seconds)
            )
        try:
            yield
        finally:
            if reconciler_task is not None:
                reconciler_task.cancel()
                with suppress(asyncio.CancelledError):
                    await reconciler_task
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

    if settings.environment.strip().lower() not in {"prod", "production"}:
        app.include_router(demo.router)

    return app


app = create_app()
