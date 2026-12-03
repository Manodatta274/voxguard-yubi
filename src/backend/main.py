"""FastAPI application entry point for VoxGuard."""

from __future__ import annotations

from contextlib import asynccontextmanager
import os
from pathlib import Path
from typing import AsyncIterator

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles

from src.backend.api.routes import router as api_router
from src.backend.core.config import BASE_DIR, settings
from src.backend.core.logging import get_logger
from src.backend.services.audit_service import AuditService


logger = get_logger(__name__)


def create_app(db_path: str | None = None) -> FastAPI:
    """Create and configure a FastAPI instance for VoxGuard."""

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        service = AuditService(db_path=db_path)
        app.state.audit_service = service
        if os.getenv("VOXGUARD_AUTO_SEED_SAMPLES", "").lower() == "true":
            _, total = service.db.check_health()
            if total == 0:
                try:
                    service.load_sample_datasets()
                    logger.info("Auto-seeded bundled sample evaluation transcripts into SQLite.")
                except Exception as exc:
                    logger.warning("Sample auto-seeding skipped: %s", exc)
        yield

    app = FastAPI(
        title=settings.app_name,
        version=settings.app_version,
        description=(
            "Autonomous Voice Agent Safety & Invariant Verification Framework "
            "for auditing transcripts against policy violations, sensitive data exposure, "
            "multi-turn drift, adversarial attacks, and formal invariants."
        ),
        lifespan=lifespan,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    # Ensure audit_service exists even if lifespan isn't triggered by simple test setups
    app.state.audit_service = AuditService(db_path=db_path)

    @app.exception_handler(Exception)
    async def unhandled_exception_handler(request: Request, exc: Exception) -> JSONResponse:
        logger.exception("Unhandled error processing %s %s", request.method, request.url.path)
        return JSONResponse(
            status_code=500,
            content={"detail": "Internal verification engine error."},
        )

    app.include_router(api_router)

    frontend_dist = Path(BASE_DIR / "src" / "frontend" / "dist")
    if frontend_dist.exists():
        app.mount("/", StaticFiles(directory=str(frontend_dist), html=True), name="frontend")

    return app


app = create_app()
