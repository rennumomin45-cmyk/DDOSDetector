"""Prometheus metrics for host traffic rates and detector events."""

from __future__ import annotations

from http.server import HTTPServer
from threading import Thread

from prometheus_client import CollectorRegistry, Counter, Gauge, start_http_server

from minimon.aggregate import HostMetrics
from minimon.detect import AttackEvent, DetectionEvent, RecoveryEvent


class PrometheusExporter:
    """Expose top-host traffic rates and detector state."""

    MAX_HOSTS = 20

    def __init__(self) -> None:
        self.registry = CollectorRegistry()
        self.host_pps = Gauge(
            "minimon_host_pps",
            "Packets per second to the destination host over the current window.",
            ("ip",),
            registry=self.registry,
        )
        self.host_mbps = Gauge(
            "minimon_host_mbps",
            "Megabits per second to the destination host over the current window.",
            ("ip",),
            registry=self.registry,
        )
        self.attacks = Counter(
            "minimon_attacks",
            "Confirmed attacks by type.",
            ("type",),
            registry=self.registry,
        )
        self.active_attacks = Gauge(
            "minimon_active_attacks",
            "Number of currently active confirmed attacks.",
            registry=self.registry,
        )
        self.active_attacks.set(0)
        self._known_hosts: set[str] = set()
        self._active_attacks: set[tuple[str, str]] = set()
        self._server: HTTPServer | None = None
        self._server_thread: Thread | None = None

    def start(self, address: str = "127.0.0.1", port: int = 9100) -> None:
        """Start the scrape endpoint; raises if the requested bind fails."""
        if self._server is not None:
            raise RuntimeError("Prometheus exporter is already running")
        if not address.strip():
            raise ValueError("metrics address must not be blank")
        if not 0 <= port <= 65535:
            raise ValueError("metrics port must be between 0 and 65535")
        self._server, self._server_thread = start_http_server(
            port,
            addr=address,
            registry=self.registry,
        )

    @property
    def bound_port(self) -> int | None:
        """Return the actual bound TCP port, including for a port-zero bind."""
        if self._server is None:
            return None
        return int(self._server.server_port)

    def stop(self) -> None:
        """Stop the HTTP endpoint and release its socket."""
        if self._server is None:
            return
        server = self._server
        thread = self._server_thread
        self._server = None
        self._server_thread = None
        server.shutdown()
        server.server_close()
        if thread is not None:
            thread.join(timeout=2)

    def update_hosts(self, hosts: dict[str, HostMetrics]) -> None:
        """Replace current per-host gauge values with a metric snapshot."""
        top_hosts = dict(
            sorted(
                hosts.items(),
                key=lambda item: (
                    -item[1].packets_per_second,
                    -item[1].megabits_per_second,
                    item[0],
                ),
            )[: self.MAX_HOSTS]
        )
        current_hosts = set(top_hosts)
        for stale_host in self._known_hosts - current_hosts:
            self.host_pps.remove(stale_host)
            self.host_mbps.remove(stale_host)

        for host, metrics in top_hosts.items():
            self.host_pps.labels(host).set(metrics.packets_per_second)
            self.host_mbps.labels(host).set(metrics.megabits_per_second)

        self._known_hosts = current_hosts

    def record_event(self, event: DetectionEvent) -> None:
        """Update attack totals and the aggregate active-attack gauge."""
        if isinstance(event, AttackEvent):
            self.attacks.labels(event.type).inc()
            self._active_attacks.add((event.ip, event.type))
        elif isinstance(event, RecoveryEvent):
            self._active_attacks.discard((event.ip, event.recovered_attack_type))
        self.active_attacks.set(len(self._active_attacks))
