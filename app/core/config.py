"""Application configuration loaded from environment / .env."""
from __future__ import annotations

import os
from pathlib import Path

from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parents[2]
load_dotenv(BASE_DIR / ".env")

STATIC_DIR = BASE_DIR / "app" / "static"
MODELS_DIR = BASE_DIR / "models"
DATA_DIR = BASE_DIR / "data"
MODEL_PATH = MODELS_DIR / "best_model.joblib"
METRICS_PATH = MODELS_DIR / "metrics.json"
DATASET_PATH = DATA_DIR / "dataset.csv"


def _env(name: str, default: str = "") -> str:
    return os.environ.get(name, default).strip()


JWT_SECRET = _env("JWT_SECRET", "dev-only-change-me-threat-pulse-secret")
JWT_ALGORITHM = "HS256"
JWT_EXPIRE_MINUTES = int(_env("JWT_EXPIRE_MINUTES", "480") or "480")

DB_BACKEND = _env("DB_BACKEND", "sqlite").lower()


def database_url() -> str:
    override = _env("DATABASE_URL")
    if override:
        return override
    if DB_BACKEND == "mysql":
        host = _env("MYSQL_HOST", "127.0.0.1")
        port = _env("MYSQL_PORT", "3306")
        user = _env("MYSQL_USER", "threat_pulse")
        password = _env("MYSQL_PASSWORD", "")
        name = _env("MYSQL_DATABASE", "threat_pulse")
        return f"mysql+pymysql://{user}:{password}@{host}:{port}/{name}?charset=utf8mb4"
    db_path = (BASE_DIR / "threat_pulse.db").as_posix()
    return f"sqlite:///{db_path}"


DEMO_MODE = _env("DEMO_MODE", "true").lower() in ("1", "true", "yes", "on")

WINDOW_SECONDS = float(_env("WINDOW_SECONDS", "3") or "3")
CONSECUTIVE_N = int(_env("CONSECUTIVE_N", "3") or "3")
DEFAULT_MODE = _env("MODE", "simulation").lower()
CAPTURE_INTERFACE = _env("CAPTURE_INTERFACE")

ALERT_WEBHOOK_URL = _env("ALERT_WEBHOOK_URL")
ALERT_EMAIL_TO = _env("ALERT_EMAIL_TO")
SMTP_HOST = _env("SMTP_HOST")
SMTP_PORT = int(_env("SMTP_PORT", "587") or "587")
SMTP_USER = _env("SMTP_USER")
SMTP_PASSWORD = _env("SMTP_PASSWORD")
SMTP_FROM = _env("SMTP_FROM")
