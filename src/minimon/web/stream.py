"""Thread-safe fan-out of dashboard updates to SSE clients."""

from __future__ import annotations

from dataclasses import asdict
from queue import Empty, Full, Queue
from threading import Lock
from typing import Any

from minimon.aggregate import HostMetrics
from minimon.detect import AttackEvent, DetectionEvent

_CLIENT_QUEUE_SIZE = 16


def build_update(
    metrics: dict[str, HostMetrics],
    events: list[DetectionEvent],
    timestamp: float,
) -> dict[str, Any]:
    """Serialize one detector tick for the dashboard stream."""
    serialized_events = []
    for event in events:
        attack_type = (
            event.type
            if isinstance(event, AttackEvent)
            else event.recovered_attack_type
        )
        serialized_events.append(
            {
                "kind": "attack" if isinstance(event, AttackEvent) else "recovery",
                "ip": event.ip,
                "attack_type": attack_type,
                "timestamp": event.timestamp,
                "rates": asdict(event.rates),
            }
        )
    return {
        "type": "snapshot",
        "timestamp": timestamp,
        "hosts": [
            {"ip": host, **asdict(rates)} for host, rates in sorted(metrics.items())
        ],
        "events": serialized_events,
    }


class EventStream:
    """Store the latest update and fan it out to connected SSE clients."""

    def __init__(self) -> None:
        self._lock = Lock()
        self._clients: set[Queue[dict[str, Any]]] = set()
        self._latest: dict[str, Any] | None = None

    def publish(self, update: dict[str, Any]) -> None:
        with self._lock:
            self._latest = update
            clients = tuple(self._clients)

        for client in clients:
            try:
                client.put_nowait(update)
            except Full:
                queued_events: list[Any] = []
                while True:
                    try:
                        previous = client.get_nowait()
                    except Empty:
                        break
                    queued_events.extend(previous.get("events", []))
                latest = dict(update)
                latest["events"] = queued_events + update.get("events", [])
                client.put_nowait(latest)

    def subscribe(self) -> Queue[dict[str, Any]]:
        client: Queue[dict[str, Any]] = Queue(maxsize=_CLIENT_QUEUE_SIZE)
        with self._lock:
            latest = self._latest
            if latest is not None:
                client.put_nowait(latest)
            self._clients.add(client)
        return client

    def unsubscribe(self, client: Queue[dict[str, Any]]) -> None:
        with self._lock:
            self._clients.discard(client)
