"""FastAPI application for the Minimon dashboard."""

from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from queue import Empty
from typing import TYPE_CHECKING

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, ValidationError

from minimon.ml_detect import FEATURE_NAMES
from minimon.message_detect import MessageAnalysis, analyze_message, analysis_to_dict
from minimon.web.simulation import SimulationEngine, list_scenarios
from minimon.web.stream import EventStream

if TYPE_CHECKING:
    from minimon.web.monitor import DashboardMonitor

_STATIC_DIR = Path(__file__).parent / "static"
_DASHBOARD = _STATIC_DIR / "minimon-dashboard.html"
_OVERVIEW_DASHBOARD = _STATIC_DIR / "dashboards" / "overview.html"
_DDOS_DASHBOARD = _STATIC_DIR / "dashboards" / "ddos.html"
_MESSAGE_DASHBOARD = _STATIC_DIR / "dashboards" / "message-analyzer.html"
_SIMULATION_DASHBOARD = _STATIC_DIR / "dashboards" / "attack-simulation.html"
_MAX_MESSAGE_LENGTH = 10000


class AnalyzeMessageRequest(BaseModel):
    """Request body for POST /api/analyze-message."""

    message: str = Field(
        ...,
        description="Email, SMS, WhatsApp, or other free-form message text.",
    )


class SimulationStartRequest(BaseModel):
    """Request body for POST /api/simulation/start."""

    scenario: str = Field(..., description="Simulation scenario name.")
    packets_per_second: int | None = Field(
        None, ge=1, le=10000, description="Packets per second (1-10000)."
    )
    duration_seconds: int | None = Field(
        None, ge=1, le=300, description="Attack duration in seconds (1-300)."
    )
    recovery_seconds: int | None = Field(
        None, ge=1, description="Recovery period in seconds (1+)."
    )
    cycles: int | None = Field(
        None, ge=1, le=20, description="Number of attack/recovery cycles (1-20)."
    )
    source_ip_count: int | None = Field(
        None, ge=1, description="Number of simulated source IPs (1+)."
    )


def create_app(
    monitor: DashboardMonitor | None = None,
    simulation_engine: SimulationEngine | None = None,
) -> FastAPI:
    """Create the dashboard app, optionally starting a configured monitor."""
    event_stream = (
        monitor.event_stream if monitor is not None else EventStream()
    )

    if simulation_engine is None:
        simulation_engine = SimulationEngine(event_stream=event_stream)

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        if monitor is not None:
            monitor.start()
        try:
            yield
        finally:
            simulation_engine.stop()
            if monitor is not None:
                monitor.stop()

    application = FastAPI(title="Minimon Dashboard", lifespan=lifespan)
    application.state.event_stream = event_stream
    application.state.simulation_engine = simulation_engine
    application.mount("/static", StaticFiles(directory=_STATIC_DIR), name="static")

    @application.get("/", include_in_schema=False)
    async def dashboard() -> FileResponse:
        return FileResponse(_OVERVIEW_DASHBOARD, media_type="text/html")

    @application.get("/overview", include_in_schema=False)
    async def overview() -> FileResponse:
        return FileResponse(_OVERVIEW_DASHBOARD, media_type="text/html")

    @application.get("/ddos", include_in_schema=False)
    async def ddos_dashboard() -> FileResponse:
        return FileResponse(_DDOS_DASHBOARD, media_type="text/html")

    @application.get("/message-analyzer", include_in_schema=False)
    async def message_analyzer() -> FileResponse:
        return FileResponse(_MESSAGE_DASHBOARD, media_type="text/html")

    @application.get("/attack-simulation", include_in_schema=False)
    async def attack_simulation() -> FileResponse:
        return FileResponse(_SIMULATION_DASHBOARD, media_type="text/html")

    # --- /dashboard/* routes (separate dashboard pages) ---
    @application.get("/dashboard", include_in_schema=False)
    async def dashboard_overview() -> FileResponse:
        return FileResponse(_OVERVIEW_DASHBOARD, media_type="text/html")

    @application.get("/dashboard/ddos", include_in_schema=False)
    async def dashboard_ddos() -> FileResponse:
        return FileResponse(_DDOS_DASHBOARD, media_type="text/html")

    @application.get("/dashboard/messages", include_in_schema=False)
    async def dashboard_messages() -> FileResponse:
        return FileResponse(_MESSAGE_DASHBOARD, media_type="text/html")

    @application.get("/dashboard/simulation", include_in_schema=False)
    async def dashboard_simulation() -> FileResponse:
        return FileResponse(_SIMULATION_DASHBOARD, media_type="text/html")

    @application.get("/api/config")
    async def get_config() -> dict[str, object]:
        if monitor is None:
            return {
                "configured": False,
                "config_path": None,
                "source": "none",
                "interface": None,
                "monitored_networks": [],
                "ban_duration_seconds": None,
                "thresholds": None,
                "actions": [],
                "ml_detector": {
                    "enabled": False,
                    "status": "not_configured",
                    "model_type": "IsolationForest",
                    "feature_names": list(FEATURE_NAMES),
                    "note": "No active monitor attached.",
                },
            }
        return monitor.get_config_snapshot()

    @application.put("/api/config/thresholds")
    async def update_thresholds(payload: dict[str, object]) -> dict[str, object]:
        if monitor is None:
            raise HTTPException(
                status_code=503,
                detail="No active monitor is attached to this dashboard instance.",
            )
        try:
            updated = monitor.update_thresholds(payload)
        except ValidationError as error:
            raise HTTPException(status_code=422, detail=error.errors()) from error
        return {"status": "updated", "thresholds": updated}

    @application.get("/api/stream")
    async def stream(request: Request) -> StreamingResponse:
        clients = application.state.event_stream

        async def events() -> AsyncIterator[str]:
            client = clients.subscribe()
            try:
                while True:
                    try:
                        if await request.is_disconnected():
                            break
                    except asyncio.CancelledError:
                        pass
                    try:
                        update = await asyncio.to_thread(client.get, True, 15)
                    except Empty:
                        yield ": keep-alive\n\n"
                        continue
                    yield f"data: {json.dumps(update, separators=(',', ':'))}\n\n"
            finally:
                clients.unsubscribe(client)

        return StreamingResponse(
            events(),
            media_type="text/event-stream",
            headers={
                "Cache-Control": "no-cache",
                "X-Accel-Buffering": "no",
            },
        )

    @application.post("/api/analyze-message")
    async def analyze_message_endpoint(payload: AnalyzeMessageRequest) -> dict[str, object]:
        message = payload.message
        if not isinstance(message, str) or not message.strip():
            raise HTTPException(status_code=400, detail="message must not be empty")
        if len(message) > _MAX_MESSAGE_LENGTH:
            raise HTTPException(
                status_code=400,
                detail=f"message exceeds maximum length of {_MAX_MESSAGE_LENGTH} characters",
            )
        try:
            analysis = analyze_message(message)
        except ValueError as error:
            raise HTTPException(status_code=400, detail=str(error)) from error
        return analysis_to_dict(analysis)

    # --- Simulation API routes ---
    @application.get("/api/simulation/scenarios")
    async def list_simulation_scenarios() -> dict[str, object]:
        return {"scenarios": list_scenarios()}

    @application.get("/api/simulation/status")
    async def get_simulation_status() -> dict[str, object]:
        status = application.state.simulation_engine.status
        return {
            "running": status.running,
            "scenario": status.scenario,
            "cycle": status.cycle,
            "total_cycles": status.total_cycles,
            "phase": status.phase,
            "elapsed_seconds": status.elapsed_seconds,
            "packets_sent": status.packets_sent,
            "attacks_detected": status.attacks_detected,
            "recoveries_detected": status.recoveries_detected,
        }

    @application.post("/api/simulation/start")
    async def start_simulation(payload: SimulationStartRequest) -> dict[str, object]:
        engine: SimulationEngine = application.state.simulation_engine
        return engine.start_scenario(
            payload.scenario,
            packets_per_second=payload.packets_per_second,
            duration_seconds=payload.duration_seconds,
            recovery_seconds=payload.recovery_seconds,
            cycles=payload.cycles,
            source_ip_count=payload.source_ip_count,
        )

    @application.post("/api/simulation/stop")
    async def stop_simulation() -> dict[str, object]:
        engine: SimulationEngine = application.state.simulation_engine
        return engine.stop()

    @application.post("/api/simulation/reset")
    async def reset_simulation() -> dict[str, object]:
        engine: SimulationEngine = application.state.simulation_engine
        return engine.reset()

    return application
