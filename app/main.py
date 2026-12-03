"""THREAT-PULSE FastAPI application entry point."""
from __future__ import annotations

import logging
import os
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, HTMLResponse
from fastapi.staticfiles import StaticFiles

from app.api.routes import router
from app.core import config
from app.core.database import SessionLocal, init_db
from app.seed import seed_users
from app.services.engine import engine

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s: %(message)s",
)
logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    db = SessionLocal()
    try:
        seed_users(db)
    finally:
        db.close()
    if not engine.detector.load() and os.environ.get("THREAT_PULSE_DISABLE_AUTOTRAIN") != "1":
        logger.info("No saved model found; training now (first run).")
        try:
            from ml.train import train

            train()
            engine.detector.load()
        except Exception:
            logger.exception("Initial model training failed; app will run without a model until retrained.")
    if engine.mode == "live":
        engine.apply_settings(mode="live")
    engine_enabled = os.environ.get("THREAT_PULSE_DISABLE_ENGINE") != "1"
    if engine_enabled:
        engine.start()
    logger.info("THREAT-PULSE engine started (mode=%s, model_loaded=%s, engine_enabled=%s)",
                engine.mode, engine.detector.model_loaded, engine_enabled)
    yield
    if engine_enabled:
        engine.stop()


app = FastAPI(title="THREAT-PULSE", version="1.0.0", lifespan=lifespan)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:8000", "http://127.0.0.1:8000"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)
app.include_router(router)

if config.STATIC_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(config.STATIC_DIR)), name="static")


def _serve_static(filename: str) -> FileResponse | HTMLResponse:
    path = config.STATIC_DIR / filename
    if path.exists():
        return FileResponse(path)
    return HTMLResponse(
        "<h1>THREAT-PULSE</h1><p>The frontend assets are not present in this "
        "checkout. The API is available under /api and /health.</p>",
        status_code=200,
    )


@app.get("/")
def landing():
    return _serve_static("landing.html")


@app.get("/app")
def console():
    return _serve_static("app.html")


@app.get("/login")
def login_page():
    return _serve_static("app.html")


@app.get("/health")
def health():
    return {
        "status": "ok",
        "model_loaded": engine.detector.model_loaded,
        "mode": engine.mode,
    }
