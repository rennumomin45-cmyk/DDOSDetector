"""FastAPI application for the Minimon dashboard."""

from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from queue import Empty
from typing import TYPE_CHECKING

from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, StreamingResponse

from minimon.web.stream import EventStream

if TYPE_CHECKING:
    from minimon.web.monitor import DashboardMonitor

_DASHBOARD = Path(__file__).parent / "static" / "minimon-dashboard.html"


def create_app(monitor: DashboardMonitor | None = None) -> FastAPI:
    """Create the dashboard app, optionally starting a configured monitor."""

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        if monitor is not None:
            monitor.start()
        try:
            yield
        finally:
            if monitor is not None:
                monitor.stop()

    application = FastAPI(title="Minimon Dashboard", lifespan=lifespan)
    application.state.event_stream = (
        monitor.event_stream if monitor is not None else EventStream()
    )

    @application.get("/", include_in_schema=False)
    async def dashboard() -> FileResponse:
        return FileResponse(_DASHBOARD, media_type="text/html")

    @application.get("/api/stream")
    async def stream(request: Request) -> StreamingResponse:
        clients = application.state.event_stream

        async def events() -> AsyncIterator[str]:
            client = clients.subscribe()
            try:
                while not await request.is_disconnected():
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

    return application
