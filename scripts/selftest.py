"""THREAT-PULSE end-to-end self-test.

Starts the app in-process with FastAPI's TestClient against a throwaway
SQLite database, then exercises the real HTTP/WebSocket surface:

  1. GET  /api/health            -> 200, demo_mode present
  2. POST /api/auth/login        -> admin/Admin@123 returns a token
  3. POST /api/auth/login        -> wrong password returns 401
  4. GET  /api/auth/me           -> returns the admin user
  5. GET  /api/status            -> 200 with the expected shape
  6. WS   /ws/live               -> connects and receives the hello message
  7. GET  /api/model/metrics     -> 200 with an "available" key
  8. GET  /, /app, /login        -> all serve 200

Run from the project root:  python scripts/selftest.py
Exit code is 0 only when every step passes.
"""
from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

# --- Test environment (must be set before importing the application) ---
_TEST_DIR = tempfile.mkdtemp(prefix="threat_pulse_selftest_")
_DB_PATH = os.path.join(_TEST_DIR, "selftest.db").replace("\\", "/")
os.environ["DATABASE_URL"] = "sqlite:///" + _DB_PATH
os.environ["DB_BACKEND"] = "sqlite"
os.environ["THREAT_PULSE_DISABLE_ENGINE"] = "1"
os.environ["THREAT_PULSE_DISABLE_AUTOTRAIN"] = "1"
os.environ["JWT_SECRET"] = "selftest-secret"

from fastapi.testclient import TestClient  # noqa: E402

from app.main import app  # noqa: E402

RESULTS: list[tuple[str, bool, str]] = []


def record(name: str, ok: bool, detail: str = "") -> bool:
    RESULTS.append((name, ok, detail))
    print(f"{'PASS' if ok else 'FAIL'}  {name}" + (f"  ({detail})" if detail else ""))
    return ok


def main() -> int:
    with TestClient(app) as client:
        # 1. Health endpoint
        try:
            r = client.get("/api/health")
            body = r.json()
            record(
                "GET /api/health",
                r.status_code == 200 and body.get("status") == "ok" and "demo_mode" in body,
                f"status={r.status_code} demo_mode={body.get('demo_mode')}",
            )
        except Exception as exc:  # noqa: BLE001
            record("GET /api/health", False, repr(exc))

        # 2. Login as admin
        token = ""
        try:
            r = client.post(
                "/api/auth/login",
                json={"username": "admin", "password": "Admin@123"},
            )
            body = r.json()
            token = body.get("access_token", "")
            record(
                "POST /api/auth/login (admin)",
                r.status_code == 200 and bool(token),
                f"status={r.status_code}",
            )
        except Exception as exc:  # noqa: BLE001
            record("POST /api/auth/login (admin)", False, repr(exc))

        # 3. Wrong password is rejected
        try:
            r = client.post(
                "/api/auth/login",
                json={"username": "admin", "password": "definitely-wrong"},
            )
            record(
                "POST /api/auth/login (wrong password -> 401)",
                r.status_code == 401,
                f"status={r.status_code}",
            )
        except Exception as exc:  # noqa: BLE001
            record("POST /api/auth/login (wrong password -> 401)", False, repr(exc))

        headers = {"Authorization": f"Bearer {token}"}

        # 4. Current user
        try:
            r = client.get("/api/auth/me", headers=headers)
            body = r.json()
            record(
                "GET /api/auth/me",
                r.status_code == 200 and body.get("username") == "admin",
                f"status={r.status_code} user={body.get('username')}",
            )
        except Exception as exc:  # noqa: BLE001
            record("GET /api/auth/me", False, repr(exc))

        # 5. Live status shape
        try:
            r = client.get("/api/status", headers=headers)
            body = r.json()
            record(
                "GET /api/status",
                r.status_code == 200
                and "current_state" in body
                and "model_loaded" in body,
                f"status={r.status_code} state={body.get('current_state')}",
            )
        except Exception as exc:  # noqa: BLE001
            record("GET /api/status", False, repr(exc))

        # 6. WebSocket hello
        try:
            with client.websocket_connect("/ws/live") as ws:
                msg = ws.receive_json()
            record(
                "WS /ws/live hello",
                msg.get("type") == "hello" and "status" in msg,
                f"type={msg.get('type')}",
            )
        except Exception as exc:  # noqa: BLE001
            record("WS /ws/live hello", False, repr(exc))

        # 7. Model metrics shape
        try:
            r = client.get("/api/model/metrics", headers=headers)
            body = r.json()
            record(
                "GET /api/model/metrics",
                r.status_code == 200 and "available" in body,
                f"status={r.status_code} available={body.get('available')}",
            )
        except Exception as exc:  # noqa: BLE001
            record("GET /api/model/metrics", False, repr(exc))

        # 8. Pages serve
        for path in ("/", "/app", "/login"):
            try:
                r = client.get(path)
                record(f"GET {path}", r.status_code == 200, f"status={r.status_code}")
            except Exception as exc:  # noqa: BLE001
                record(f"GET {path}", False, repr(exc))

    passed = sum(1 for _, ok, _ in RESULTS if ok)
    print(f"\n{passed}/{len(RESULTS)} checks passed.")
    return 0 if passed == len(RESULTS) else 1


if __name__ == "__main__":
    raise SystemExit(main())
