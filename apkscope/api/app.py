"""FastAPI application. Run with `apkscope serve` or `uvicorn apkscope.api.app:app`."""

from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from apkscope import __version__
from apkscope.analysis.decompiler import jadx_version
from apkscope.api.routes import checks, inventory, reports, scans
from apkscope.config import get_settings
from apkscope.db import init_db


@asynccontextmanager
async def lifespan(_app: FastAPI):
    get_settings().ensure_dirs()
    init_db()
    yield


def create_app() -> FastAPI:
    app = FastAPI(title="APKScope", version=__version__, lifespan=lifespan)
    # The Vite dev server (feature 6) runs on :5173.
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
        allow_methods=["*"],
        allow_headers=["*"],
    )
    app.include_router(scans.router)
    app.include_router(inventory.router)
    app.include_router(checks.router)
    app.include_router(reports.router)

    @app.get("/api/health", tags=["meta"])
    def health() -> dict:
        settings = get_settings()
        return {
            "status": "ok",
            "version": __version__,
            "jadx": {"path": settings.resolved_jadx(), "version": jadx_version(settings)},
        }

    return app


app = create_app()
