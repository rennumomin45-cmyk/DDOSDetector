"""REST and WebSocket routes implementing the frontend contract."""
from __future__ import annotations

import csv
import io
import json
import logging
import threading
import time
from datetime import datetime, timezone

import jwt
from fastapi import (
    APIRouter,
    Depends,
    File,
    HTTPException,
    Request,
    UploadFile,
    WebSocket,
    WebSocketDisconnect,
)
from fastapi.responses import Response
from sqlalchemy import or_
from sqlalchemy.orm import Session

from app.core import config
from app.core.database import get_db
from app.core.security import create_access_token, decode_access_token, hash_password, verify_password
from app.models.db_models import Alert, AuditLog, Detection, TrafficWindow, User
from app.schemas.schemas import ChangePasswordRequest, CreateUserRequest, LoginRequest, SettingsUpdate
from app.services.capture import list_interfaces
from app.services.engine import alert_to_dict, engine, window_to_dict
from app.services.features import FEATURE_COLUMNS, clip_features
from app.services.simulator import SCENARIOS

logger = logging.getLogger(__name__)
router = APIRouter()

# --------------------------------------------------------------------------
# Auth helpers
# --------------------------------------------------------------------------

_login_attempts: dict[str, list[float]] = {}
_login_lock = threading.Lock()


def _rate_limit_login(ip: str) -> None:
    now = time.time()
    with _login_lock:
        attempts = [t for t in _login_attempts.get(ip, []) if now - t < 60]
        if len(attempts) >= 10:
            logger.warning("Login rate limit hit for ip=%s", ip)
            raise HTTPException(status_code=429, detail="Too many login attempts. Try again in a minute.")
        attempts.append(now)
        _login_attempts[ip] = attempts


def _audit(db: Session, username: str | None, action: str, detail: str = "") -> None:
    db.add(AuditLog(username=username, action=action, detail=detail))
    db.commit()


def get_current_user(request: Request, db: Session = Depends(get_db)) -> User:
    header = request.headers.get("authorization", "")
    if not header.lower().startswith("bearer "):
        raise HTTPException(status_code=401, detail="Missing bearer token")
    try:
        payload = decode_access_token(header.split(" ", 1)[1].strip())
    except jwt.PyJWTError:
        raise HTTPException(status_code=401, detail="Invalid or expired token")
    user = db.query(User).filter(User.username == payload.get("sub")).first()
    if user is None:
        raise HTTPException(status_code=401, detail="User not found")
    return user


def require_admin(user: User = Depends(get_current_user)) -> User:
    if user.role != "admin":
        raise HTTPException(status_code=403, detail="Admin role required")
    return user


@router.post("/api/auth/login")
def login(payload: LoginRequest, request: Request, db: Session = Depends(get_db)):
    ip = request.client.host if request.client else "unknown"
    _rate_limit_login(ip)
    user = db.query(User).filter(User.username == payload.username).first()
    if user is None or not verify_password(payload.password, user.password_hash):
        logger.warning("Failed login attempt username=%s ip=%s", payload.username, ip)
        raise HTTPException(status_code=401, detail="Invalid username or password")
    logger.info("Login success username=%s role=%s ip=%s", user.username, user.role, ip)
    _audit(db, user.username, "login")
    return {
        "access_token": create_access_token(user.username, user.role),
        "token_type": "bearer",
        "username": user.username,
        "role": user.role,
        "must_change_password": bool(user.must_change_password),
    }


@router.get("/api/auth/me")
def me(user: User = Depends(get_current_user)):
    return {
        "username": user.username,
        "role": user.role,
        "must_change_password": bool(user.must_change_password),
    }


@router.post("/api/auth/change-password")
def change_password(payload: ChangePasswordRequest, user: User = Depends(get_current_user),
                    db: Session = Depends(get_db)):
    if not verify_password(payload.current_password, user.password_hash):
        raise HTTPException(status_code=400, detail="Current password is incorrect")
    user.password_hash = hash_password(payload.new_password)
    user.must_change_password = False
    db.commit()
    _audit(db, user.username, "change_password")
    return {"status": "ok", "must_change_password": False}


# --------------------------------------------------------------------------
# Status, windows, detections, alerts
# --------------------------------------------------------------------------

@router.get("/api/health")
def api_health():
    return {
        "status": "ok",
        "demo_mode": config.DEMO_MODE,
        "model_loaded": engine.detector.model_loaded,
        "mode": engine.mode,
    }


@router.get("/api/status")
def status():
    return engine.status_dict()


@router.get("/api/windows")
def windows(limit: int = 100, db: Session = Depends(get_db)):
    limit = min(max(limit, 1), 1000)
    rows = db.query(TrafficWindow).order_by(TrafficWindow.id.desc()).limit(limit).all()
    return [window_to_dict(row) for row in reversed(rows)]


@router.get("/api/detections")
def detections(limit: int = 100, db: Session = Depends(get_db)):
    limit = min(max(limit, 1), 1000)
    rows = db.query(Detection).order_by(Detection.id.desc()).limit(limit).all()
    return [
        {
            "id": row.id,
            "ts": row.ts.replace(tzinfo=timezone.utc).isoformat(),
            "window_id": row.window_id,
            "predicted_class": row.predicted_class,
            "confidence": row.confidence,
            "state": row.state,
            "streak": row.streak,
            "detection_delay_s": row.detection_delay_s,
            "top_features": row.top_features,
        }
        for row in reversed(rows)
    ]


@router.get("/api/alerts")
def alerts_list(status: str = "", severity: str = "", q: str = "", limit: int = 100,
                db: Session = Depends(get_db)):
    query = db.query(Alert)
    if status:
        query = query.filter(Alert.status == status)
    if severity:
        query = query.filter(Alert.severity == severity.upper())
    if q:
        like = f"%{q}%"
        query = query.filter(or_(Alert.attack_type.like(like), Alert.severity.like(like),
                                 Alert.status.like(like)))
    rows = query.order_by(Alert.id.desc()).limit(min(max(limit, 1), 1000)).all()
    return [alert_to_dict(row) for row in rows]


def _set_alert_status(alert_id: int, new_status: str, user: User, db: Session):
    alert = db.query(Alert).filter(Alert.id == alert_id).first()
    if alert is None:
        raise HTTPException(status_code=404, detail="Alert not found")
    alert.status = new_status
    db.commit()
    db.refresh(alert)
    _audit(db, user.username, f"alert_{new_status.lower()}", f"alert {alert_id}")
    return alert_to_dict(alert)


@router.post("/api/alerts/{alert_id}/ack")
def ack_alert(alert_id: int, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    return _set_alert_status(alert_id, "Acknowledged", user, db)


@router.post("/api/alerts/{alert_id}/resolve")
def resolve_alert(alert_id: int, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    return _set_alert_status(alert_id, "Resolved", user, db)


# --------------------------------------------------------------------------
# Model metrics and retraining
# --------------------------------------------------------------------------

_retrain_state = {"running": False, "message": "Idle", "last_result": None}
_retrain_lock = threading.Lock()


def _run_training() -> None:
    with _retrain_lock:
        _retrain_state.update({"running": True, "message": "Training in progress"})
    try:
        from ml.train import train

        result = train()
        engine.detector.load()
        with _retrain_lock:
            _retrain_state.update({
                "running": False,
                "message": "Training complete",
                "last_result": {
                    "selected_model": result.get("selected_model"),
                    "trained_at": result.get("trained_at"),
                },
            })
    except Exception as exc:
        logger.exception("Retraining failed")
        with _retrain_lock:
            _retrain_state.update({"running": False, "message": f"Training failed: {exc}"})


@router.get("/api/model/metrics")
def model_metrics():
    if engine.detector.metrics is None:
        return {"available": False}
    return engine.detector.metrics


@router.post("/api/model/retrain")
def retrain(user: User = Depends(require_admin)):
    with _retrain_lock:
        if _retrain_state["running"]:
            return {"status": "already_running"}
    threading.Thread(target=_run_training, daemon=True).start()
    return {"status": "started"}


@router.get("/api/model/retrain/status")
def retrain_status():
    with _retrain_lock:
        return dict(_retrain_state)


# --------------------------------------------------------------------------
# Settings, scenarios, demo, interfaces, replay
# --------------------------------------------------------------------------

@router.get("/api/settings")
def get_settings():
    return engine.settings_dict()


@router.put("/api/settings")
def put_settings(payload: SettingsUpdate, user: User = Depends(require_admin),
                 db: Session = Depends(get_db)):
    engine.apply_settings(
        window_seconds=payload.window_seconds,
        consecutive_n=payload.consecutive_n,
        mode=payload.mode,
        interface=payload.interface,
        replay_speed=payload.replay_speed,
    )
    _audit(db, user.username, "settings_update", json.dumps(payload.model_dump(exclude_none=True)))
    return engine.settings_dict()


@router.post("/api/scenario/{name}")
def set_scenario(name: str, user: User = Depends(require_admin), db: Session = Depends(get_db)):
    if name not in SCENARIOS:
        raise HTTPException(status_code=400, detail=f"Scenario must be one of {SCENARIOS}")
    scenario = engine.simulator.set_scenario(name)
    _audit(db, user.username, "scenario", scenario)
    return {"scenario": scenario}


@router.post("/api/demo/start")
async def demo_start(user: User = Depends(require_admin)):
    # Async so the demo task is scheduled on the event loop, not in a
    # threadpool thread (which has no running loop and raised a 500).
    engine.start_demo()
    return {"status": "started", "demo_running": engine.demo_running}


@router.post("/api/demo/stop")
async def demo_stop(user: User = Depends(require_admin)):
    engine.stop_demo()
    return {"status": "stopped", "demo_running": False}


@router.get("/api/interfaces")
def interfaces():
    found, available, notice = list_interfaces()
    return {"interfaces": found, "live_available": available, "notice": notice}


@router.post("/api/replay/upload")
async def replay_upload(file: UploadFile = File(...), user: User = Depends(require_admin)):
    content = await file.read()
    try:
        text = content.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise HTTPException(status_code=400, detail="CSV file must be UTF-8 encoded")
    reader = csv.DictReader(io.StringIO(text))
    if reader.fieldnames is None:
        raise HTTPException(status_code=400, detail="CSV file has no header row")
    missing = [col for col in FEATURE_COLUMNS if col not in reader.fieldnames]
    if missing:
        raise HTTPException(status_code=400, detail=f"CSV is missing columns: {', '.join(missing)}")
    rows = []
    for record in reader:
        try:
            rows.append(clip_features({col: float(record[col]) for col in FEATURE_COLUMNS}))
        except (TypeError, ValueError):
            continue
    if not rows:
        raise HTTPException(status_code=400, detail="No valid data rows found in CSV")
    engine.replay_rows = rows
    engine.replay_index = 0
    engine.apply_settings(mode="replay")
    return {"rows": len(rows)}


# --------------------------------------------------------------------------
# Users
# --------------------------------------------------------------------------

@router.get("/api/users")
def list_users(user: User = Depends(require_admin), db: Session = Depends(get_db)):
    rows = db.query(User).order_by(User.id).all()
    return [
        {"id": row.id, "username": row.username, "role": row.role,
         "must_change_password": bool(row.must_change_password)}
        for row in rows
    ]


@router.post("/api/users")
def create_user(payload: CreateUserRequest, user: User = Depends(require_admin),
                db: Session = Depends(get_db)):
    if db.query(User).filter(User.username == payload.username).first() is not None:
        raise HTTPException(status_code=409, detail="Username already exists")
    new_user = User(
        username=payload.username,
        password_hash=hash_password(payload.password),
        role=payload.role,
        must_change_password=True,
    )
    db.add(new_user)
    db.commit()
    db.refresh(new_user)
    _audit(db, user.username, "user_create", payload.username)
    return {"id": new_user.id, "username": new_user.username, "role": new_user.role,
            "must_change_password": True}


# --------------------------------------------------------------------------
# Exports
# --------------------------------------------------------------------------

def _csv_response(rows: list[dict], fieldnames: list[str], filename: str) -> Response:
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=fieldnames)
    writer.writeheader()
    for row in rows:
        writer.writerow({key: row.get(key, "") for key in fieldnames})
    return Response(
        content=buffer.getvalue(),
        media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.get("/api/export/alerts.csv")
def export_alerts(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    rows = db.query(Alert).order_by(Alert.id).all()
    data = [
        {**alert_to_dict(row), "top_src_ips": json.dumps(row.top_src_ips),
         "precautions": " | ".join(row.precautions)}
        for row in rows
    ]
    return _csv_response(
        data,
        ["id", "ts", "attack_type", "severity", "status", "confidence", "pps",
         "top_src_ips", "detection_delay_s", "precautions", "window_id"],
        "alerts.csv",
    )


@router.get("/api/export/detections.csv")
def export_detections(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    rows = db.query(Detection).order_by(Detection.id).all()
    data = [
        {
            "id": row.id,
            "ts": row.ts.replace(tzinfo=timezone.utc).isoformat(),
            "window_id": row.window_id,
            "predicted_class": row.predicted_class,
            "confidence": row.confidence,
            "state": row.state,
            "streak": row.streak,
            "detection_delay_s": row.detection_delay_s if row.detection_delay_s is not None else "",
            "top_features": json.dumps(row.top_features),
        }
        for row in rows
    ]
    return _csv_response(
        data,
        ["id", "ts", "window_id", "predicted_class", "confidence", "state",
         "streak", "detection_delay_s", "top_features"],
        "detections.csv",
    )


def _pdf_escape(text: str) -> str:
    return text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def _build_pdf(lines: list[str]) -> bytes:
    """Minimal hand-rolled PDF with one text line per row (no extra deps)."""
    content_lines = ["BT", "/F1 11 Tf", "50 800 Td", "14 TL"]
    for line in lines[:52]:
        content_lines.append(f"({_pdf_escape(line[:110])}) Tj")
        content_lines.append("T*")
    content_lines.append("ET")
    stream = "\n".join(content_lines).encode("utf-8", errors="replace")
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 842] "
        b"/Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>",
        b"<< /Length " + str(len(stream)).encode() + b" >>\nstream\n" + stream + b"\nendstream",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
    ]
    pdf = bytearray(b"%PDF-1.4\n")
    offsets = []
    for i, obj in enumerate(objects, start=1):
        offsets.append(len(pdf))
        pdf += f"{i} 0 obj\n".encode() + obj + b"\nendobj\n"
    xref_pos = len(pdf)
    pdf += f"xref\n0 {len(objects) + 1}\n".encode()
    pdf += b"0000000000 65535 f \n"
    for offset in offsets:
        pdf += f"{offset:010d} 00000 n \n".encode()
    pdf += (
        f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\n"
        f"startxref\n{xref_pos}\n%%EOF\n"
    ).encode()
    return bytes(pdf)


@router.get("/api/export/report.pdf")
def export_report(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    status_now = engine.status_dict()
    alert_rows = db.query(Alert).order_by(Alert.id.desc()).limit(30).all()
    lines = [
        "THREAT-PULSE - Incident Report",
        f"Generated: {datetime.now(timezone.utc).isoformat()}",
        f"Requested by: {user.username}",
        "",
        f"Current state: {status_now['current_state']}",
        f"Mode: {status_now['mode']}   Scenario: {status_now['scenario']}",
        f"Total packets observed: {status_now['total_packets']}",
        f"Detected attacks (alerts): {status_now['detected_attacks']}",
        f"Average detection delay (s): {status_now['avg_detection_delay_s']}",
        f"Model: {status_now['model_name']}",
        "",
        "Recent alerts:",
    ]
    if alert_rows:
        for row in alert_rows:
            lines.append(
                f"#{row.id} {row.ts.isoformat()} {row.severity} {row.attack_type} "
                f"conf={row.confidence:.2f} pps={row.pps:.0f} status={row.status}"
            )
    else:
        lines.append("No alerts recorded yet.")
    lines += ["", "Defensive decision-support prototype. Validate on your own network before production use."]
    return Response(
        content=_build_pdf(lines),
        media_type="application/pdf",
        headers={"Content-Disposition": 'attachment; filename="threat-pulse-report.pdf"'},
    )


# --------------------------------------------------------------------------
# WebSocket
# --------------------------------------------------------------------------

@router.websocket("/ws/live")
async def ws_live(websocket: WebSocket):
    await websocket.accept()
    engine.clients.add(websocket)
    try:
        await websocket.send_json({"type": "hello", "status": engine.status_dict()})
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        pass
    finally:
        engine.clients.discard(websocket)
