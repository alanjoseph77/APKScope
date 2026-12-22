"""FastAPI application. Run with `apkscope serve` or `uvicorn apkscope.api.app:app`."""

from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, HTMLResponse
from fastapi.staticfiles import StaticFiles

from apkscope import __version__
from apkscope.analysis.decompiler import jadx_version
from apkscope.api.routes import checks, inventory, reports, scans
from apkscope.config import get_settings
from apkscope.db import init_db
from apkscope.logs import configure_logging
from apkscope.pipeline import recover_interrupted


@asynccontextmanager
async def lifespan(_app: FastAPI):
    settings = get_settings()
    configure_logging(settings.log_level)
    settings.ensure_dirs()
    init_db()
    recover_interrupted()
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

    _mount_dashboard(app)
    return app


def _mount_dashboard(app: FastAPI) -> None:
    """Serve the built React dashboard, with client-side routes falling back to index.html."""
    dist = get_settings().frontend_dir
    index = dist / "index.html"
    if not index.is_file():

        @app.get("/", include_in_schema=False)
        def no_dashboard() -> HTMLResponse:
            return HTMLResponse(
                "<h1>APKScope API is running</h1><p>The dashboard is not bundled with this "
                "install. Install a release build (see the README), or run <code>npm run "
                "build</code> in frontend/. The API docs are at <a href='/docs'>/docs</a>.</p>"
            )

        return
    if (dist / "assets").is_dir():
        app.mount("/assets", StaticFiles(directory=dist / "assets"), name="assets")

    @app.get("/{full_path:path}", include_in_schema=False)
    def spa(full_path: str) -> FileResponse:
        if full_path.startswith("api/"):
            raise HTTPException(404, "Not Found")
        candidate = (dist / full_path).resolve()
        if full_path and candidate.is_file() and dist.resolve() in candidate.parents:
            return FileResponse(candidate)
        return FileResponse(index)


app = create_app()
