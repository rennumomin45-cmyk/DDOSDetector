"""Thread-safe fan-out of dashboard updates to SSE clients."""

from __future__ import annotations

from collections import deque
from dataclasses import asdict
from queue import Empty, Full, Queue
from threading import Lock
from typing import Any

from minimon.aggregate import HostMetrics
from minimon.detect import AttackEvent, DetectionEvent

_CLIENT_QUEUE_SIZE = 16
_EVENT_HISTORY_SIZE = 20
_SAMPLE_HISTORY_SIZE = 50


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
        self._recent_events: deque[dict[str, Any]] = deque(maxlen=_EVENT_HISTORY_SIZE)
        self._samples: deque[dict[str, Any]] = deque(maxlen=_SAMPLE_HISTORY_SIZE)

    def publish(self, update: dict[str, Any]) -> None:
        with self._lock:
            self._latest = update
            for event in update.get("events", ()):
                self._recent_events.append(event)
            total_pps = sum(
                float(host.get("packets_per_second", 0) or 0)
                for host in update.get("hosts", [])
            )
            self._samples.append(
                {
                    "timestamp": update.get("timestamp"),
                    "pps": total_pps,
                }
            )
            samples_snapshot = list(self._samples)
            update["samples"] = samples_snapshot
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
                latest["samples"] = samples_snapshot
                client.put_nowait(latest)

    def subscribe(self) -> Queue[dict[str, Any]]:
        client: Queue[dict[str, Any]] = Queue(maxsize=_CLIENT_QUEUE_SIZE)
        with self._lock:
            latest = self._latest
            if latest is not None:
                initial = dict(latest)
                initial["events"] = list(self._recent_events)
                initial["samples"] = list(self._samples)
                client.put_nowait(initial)
            self._clients.add(client)
        return client

    def unsubscribe(self, client: Queue[dict[str, Any]]) -> None:
        with self._lock:
            self._clients.discard(client)
