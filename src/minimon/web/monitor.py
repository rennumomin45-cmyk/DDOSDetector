"""Background capture and detection service for the dashboard."""

from __future__ import annotations

import logging
from pathlib import Path
from threading import Event, Thread

from minimon.actions import Action
from minimon.aggregate import HostMetrics, TrafficAggregator
from minimon.capture import LiveSource, PcapFileSource, SFlowSource
from minimon.cli import (
    UpdateCallback,
    _build_actions,
    _run_live,
    _run_netflow,
    _run_pcap,
)
from minimon.collectors.netflow import NetFlowV5Listener
from minimon.config import MinimonConfig, ThresholdConfig, load_config
from minimon.detect import AttackDetector, DetectionEvent
from minimon.ml_detect import FEATURE_NAMES
from minimon.web.stream import EventStream, build_update

logger = logging.getLogger(__name__)


class DashboardMonitor:
    """Run Minimon's capture and detector pipeline for the web dashboard."""

    def __init__(
        self,
        config_path: str | Path,
        event_stream: EventStream | None = None,
        *,
        pcap: Path | None = None,
        netflow_port: int | None = None,
        sflow_port: int | None = None,
        netflow_address: str = "127.0.0.1",
        sflow_address: str = "127.0.0.1",
    ) -> None:
        self.config_path = Path(config_path)
        self.event_stream = event_stream or EventStream()
        self.pcap = pcap
        self.netflow_port = netflow_port
        self.sflow_port = sflow_port
        self.netflow_address = netflow_address
        self.sflow_address = sflow_address
        self._stop_event = Event()
        self._thread: Thread | None = None
        self._source: LiveSource | SFlowSource | NetFlowV5Listener | None = None
        self._runtime: (
            tuple[MinimonConfig, TrafficAggregator, AttackDetector, list[Action]] | None
        ) = None

    def start(self) -> None:
        if self._thread is not None:
            return
        runtime_config = load_config(self.config_path)
        selected_sources = sum(
            value is not None
            for value in (self.pcap, self.netflow_port, self.sflow_port)
        )
        if selected_sources > 1:
            raise ValueError("--pcap, --netflow-port, and --sflow-port are exclusive")
        if (
            runtime_config.source == "pcap"
            and self.pcap is None
            and selected_sources == 0
        ):
            raise ValueError("--pcap is required when config source is 'pcap'")

        if self.netflow_port is not None or (
            selected_sources == 0 and runtime_config.source == "netflow"
        ):
            self._source = NetFlowV5Listener(
                self.netflow_address,
                self.netflow_port or NetFlowV5Listener.DEFAULT_PORT,
            )
        elif self.sflow_port is not None:
            self._source = SFlowSource(
                self.sflow_address,
                self.sflow_port,
            )
        elif self.pcap is None:
            self._source = LiveSource(runtime_config.interface)

        self._runtime = (
            runtime_config,
            TrafficAggregator(runtime_config.monitored_networks),
            AttackDetector(
                runtime_config.thresholds,
                consecutive_breaches=runtime_config.thresholds.consecutive_breaches,
            ),
            _build_actions(runtime_config, self.config_path.parent),
        )
        self._thread = Thread(
            target=self._run,
            name="minimon-dashboard-monitor",
            daemon=True,
        )
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        if isinstance(self._source, (LiveSource, SFlowSource)):
            self._source.stop()
        if self._thread is not None:
            self._thread.join(timeout=3)
            if self._thread.is_alive():
                raise RuntimeError("Minimon capture did not stop within three seconds")

    def _run(self) -> None:
        if self._runtime is None:
            return
        runtime_config, aggregator, detector, actions = self._runtime
        callback: UpdateCallback = self._publish
        try:
            if self.pcap is not None:
                _run_pcap(
                    PcapFileSource(self.pcap),
                    aggregator,
                    detector,
                    actions,
                    on_update=callback,
                    stop_event=self._stop_event,
                    playback_speed=2.0,
                )
            elif isinstance(self._source, NetFlowV5Listener):
                _run_netflow(
                    self._source,
                    aggregator,
                    detector,
                    actions,
                    on_update=callback,
                    stop_event=self._stop_event,
                )
            elif self._source is not None:
                _run_live(
                    self._source,
                    aggregator,
                    detector,
                    actions,
                    on_update=callback,
                )
            else:
                raise RuntimeError(
                    f"no capture source available for {runtime_config.source!r}"
                )
        except Exception as error:
            logger.exception("Minimon dashboard monitor stopped")
            self.event_stream.publish({"type": "error", "error": str(error)})

    def _publish(
        self,
        metrics: dict[str, HostMetrics],
        events: list[DetectionEvent],
        timestamp: float,
    ) -> None:
        self.event_stream.publish(build_update(metrics, events, timestamp))

    def get_config_snapshot(self) -> dict[str, object]:
        """Return active runtime configuration and detector status for the UI."""
        if self._runtime is None:
            runtime_config = (
                load_config(self.config_path) if self.config_path.exists() else None
            )
            thresholds = (
                runtime_config.thresholds.model_dump()
                if runtime_config is not None
                else None
            )
        else:
            runtime_config, _, detector, _ = self._runtime
            thresholds = detector.thresholds.model_dump()

        source_mode = (
            "pcap"
            if self.pcap is not None
            else (
                "netflow"
                if self.netflow_port is not None
                else (
                    "sflow"
                    if self.sflow_port is not None
                    else (
                        runtime_config.source
                        if runtime_config is not None
                        else "unknown"
                    )
                )
            )
        )
        return {
            "configured": runtime_config is not None,
            "config_path": str(self.config_path),
            "source": source_mode,
            "interface": runtime_config.interface if runtime_config else None,
            "monitored_networks": (
                [str(net) for net in runtime_config.monitored_networks]
                if runtime_config is not None
                else []
            ),
            "ban_duration_seconds": (
                runtime_config.ban_duration_seconds if runtime_config else None
            ),
            "thresholds": thresholds,
            "actions": (
                [
                    {"name": action.name, "enabled": action.enabled}
                    for action in runtime_config.actions
                ]
                if runtime_config is not None
                else []
            ),
            "ml_detector": {
                "enabled": False,
                "status": "not_configured",
                "model_type": "IsolationForest",
                "feature_names": list(FEATURE_NAMES),
                "note": (
                    "Dashboard monitor runs threshold-based detection; pass "
                    "--ml-baseline-pcap or --ml-model with `minimon run` for "
                    "IsolationForest scoring."
                ),
            },
        }

    def update_thresholds(self, payload: dict[str, object]) -> dict[str, object]:
        """Validate and apply updated thresholds to the active detector."""
        validated = ThresholdConfig.model_validate(payload)
        if self._runtime is not None:
            _, _, detector, _ = self._runtime
            detector.thresholds = validated
            detector.consecutive_breaches = validated.consecutive_breaches
        return validated.model_dump()
