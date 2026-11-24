"""IsolationForest anomaly detection for per-host traffic windows."""

from __future__ import annotations

import math
import time
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Literal

from minimon.aggregate import HostMetrics, TrafficAggregator
from minimon.capture import PcapFileSource
from minimon.detect import (
    AttackEvent,
    AttackType,
    DetectionEvent,
    RecoveryEvent,
    classify_attack,
)

if TYPE_CHECKING:
    from sklearn.ensemble import IsolationForest

FEATURE_NAMES = (
    "packets_per_second",
    "megabits_per_second",
    "syn_ratio",
    "unique_source_ips",
    "average_packet_size_bytes",
    "protocol_entropy",
)
_MODEL_FORMAT_VERSION = 1


@dataclass(slots=True)
class _HostState:
    consecutive_anomalies: int = 0
    attack_type: AttackType | None = None


def extract_features(metrics: HostMetrics) -> tuple[float, ...]:
    """Return the six model features in ``FEATURE_NAMES`` order."""
    protocol_counts = metrics.protocol_counts
    if any(count < 0 for count in protocol_counts.values()):
        raise ValueError("protocol counts must be non-negative")
    total_protocol_packets = sum(protocol_counts.values())
    protocol_entropy = 0.0
    if total_protocol_packets:
        protocol_entropy = -sum(
            (count / total_protocol_packets) * math.log2(count / total_protocol_packets)
            for count in protocol_counts.values()
            if count > 0
        )

    packet_rate = metrics.packets_per_second
    if metrics.syn_count < 0 or metrics.syn_count > packet_rate:
        raise ValueError("SYN count cannot exceed packet rate")
    syn_ratio = metrics.syn_count / packet_rate if packet_rate else 0.0
    values = (
        packet_rate,
        metrics.megabits_per_second,
        syn_ratio,
        float(metrics.unique_source_ips),
        metrics.average_packet_size_bytes,
        protocol_entropy,
    )
    if any(not math.isfinite(value) or value < 0 for value in values):
        raise ValueError("ML features must be finite and non-negative")
    return (
        math.log1p(packet_rate),
        math.log1p(metrics.megabits_per_second),
        syn_ratio,
        math.log1p(metrics.unique_source_ips),
        math.log1p(metrics.average_packet_size_bytes),
        protocol_entropy,
    )


def load_pcap_windows(
    pcap_path: str | Path,
    monitored_networks: Iterable[str],
) -> list[dict[str, HostMetrics]]:
    """Aggregate a baseline pcap into one-second host metric snapshots."""
    aggregator = TrafficAggregator(monitored_networks)
    snapshots: list[dict[str, HostMetrics]] = []
    next_tick: float | None = None
    last_timestamp: float | None = None

    for record in PcapFileSource(pcap_path):
        if not math.isfinite(record.timestamp):
            raise ValueError("pcap packet timestamps must be finite")
        if next_tick is None:
            next_tick = math.floor(record.timestamp) + 1
        while next_tick < record.timestamp:
            snapshot = aggregator.get_metrics(now=next_tick)
            if snapshot:
                snapshots.append(snapshot)
            next_tick += 1
            if not snapshot and next_tick < record.timestamp:
                next_tick = math.floor(record.timestamp)
        aggregator.add_packet(record)
        last_timestamp = record.timestamp
        while next_tick <= record.timestamp:
            snapshot = aggregator.get_metrics(now=next_tick)
            if snapshot:
                snapshots.append(snapshot)
            next_tick += 1

    if last_timestamp is not None and next_tick is not None:
        snapshots.append(aggregator.get_metrics(now=next_tick))
    return snapshots


class MLAnomalyDetector:
    """Train and score host windows using a benign-baseline IsolationForest."""

    def __init__(
        self,
        contamination: float | Literal["auto"] = "auto",
        random_state: int = 42,
        n_estimators: int = 100,
        consecutive_anomalies: int = 2,
    ) -> None:
        if contamination != "auto" and (
            not isinstance(contamination, (int, float))
            or isinstance(contamination, bool)
            or not 0 < contamination <= 0.5
        ):
            raise ValueError("contamination must be 'auto' or in the range (0, 0.5]")
        if n_estimators < 1:
            raise ValueError("n_estimators must be at least one")
        if consecutive_anomalies < 1:
            raise ValueError("consecutive_anomalies must be at least one")

        try:
            from sklearn.ensemble import IsolationForest
        except ImportError as error:
            raise ImportError(
                "MLAnomalyDetector requires the optional ML dependencies; "
                'install minimon with the "ml" extra'
            ) from error

        self.contamination = contamination
        self.random_state = random_state
        self.n_estimators = n_estimators
        self.consecutive_anomalies = consecutive_anomalies
        self._model: IsolationForest = IsolationForest(
            contamination=contamination,
            random_state=random_state,
            n_estimators=n_estimators,
        )
        self._is_fitted = False
        self._states: dict[str, _HostState] = {}

    def fit(
        self,
        benign_snapshots: Iterable[Mapping[str, HostMetrics]],
    ) -> MLAnomalyDetector:
        """Fit the model from per-host samples containing benign traffic only."""
        features = [
            extract_features(metrics)
            for snapshot in benign_snapshots
            for metrics in snapshot.values()
        ]
        if len(features) < 2:
            raise ValueError("at least two benign host samples are required")
        self._model.fit(features)
        self._is_fitted = True
        self._states.clear()
        return self

    def fit_pcap(
        self,
        pcap_path: str | Path,
        monitored_networks: Iterable[str],
    ) -> MLAnomalyDetector:
        """Train on one-second windows extracted from a benign baseline pcap."""
        return self.fit(load_pcap_windows(pcap_path, monitored_networks))

    def score(self, host_metrics: Mapping[str, HostMetrics]) -> dict[str, float]:
        """Return IsolationForest decision scores; lower values are more anomalous."""
        self._ensure_fitted()
        if not host_metrics:
            return {}
        hosts = list(host_metrics)
        features = [extract_features(host_metrics[host]) for host in hosts]
        scores = self._model.decision_function(features)
        return {host: float(score) for host, score in zip(hosts, scores, strict=True)}

    def predict_anomalies(
        self, host_metrics: Mapping[str, HostMetrics]
    ) -> dict[str, bool]:
        """Return one IsolationForest outlier flag per host."""
        self._ensure_fitted()
        if not host_metrics:
            return {}
        hosts = list(host_metrics)
        features = [extract_features(host_metrics[host]) for host in hosts]
        predictions = self._model.predict(features)
        return {
            host: bool(prediction == -1)
            for host, prediction in zip(hosts, predictions, strict=True)
        }

    def evaluate(
        self,
        host_metrics: Mapping[str, HostMetrics],
        timestamp: float | None = None,
    ) -> list[DetectionEvent]:
        """Emit confirmed anomaly and recovery events for a one-second snapshot."""
        event_time = time.time() if timestamp is None else timestamp
        if not math.isfinite(event_time):
            raise ValueError("event timestamp must be finite")
        anomalies = self.predict_anomalies(host_metrics)
        events: list[DetectionEvent] = []
        hosts = set(anomalies) | set(self._states)

        for host in sorted(hosts):
            state = self._states.get(host)
            metrics = host_metrics.get(host, _ZERO_RATES)
            if anomalies.get(host, False):
                if state is None:
                    state = _HostState()
                    self._states[host] = state
                state.consecutive_anomalies += 1
                if (
                    state.attack_type is None
                    and state.consecutive_anomalies >= self.consecutive_anomalies
                ):
                    state.attack_type = classify_attack(metrics)
                    events.append(
                        AttackEvent(host, state.attack_type, metrics, event_time)
                    )
                continue

            if state is not None:
                if state.attack_type is not None:
                    events.append(
                        RecoveryEvent(host, metrics, event_time, state.attack_type)
                    )
                del self._states[host]
        return events

    def save(self, path: str | Path) -> Path:
        """Persist the fitted model with joblib; only load files you trust."""
        self._ensure_fitted()
        try:
            import joblib
        except ImportError as error:
            raise ImportError(
                "saving ML models requires the optional ML dependencies"
            ) from error

        model_path = Path(path)
        model_path.parent.mkdir(parents=True, exist_ok=True)
        joblib.dump(
            {
                "format_version": _MODEL_FORMAT_VERSION,
                "feature_names": FEATURE_NAMES,
                "contamination": self.contamination,
                "random_state": self.random_state,
                "n_estimators": self.n_estimators,
                "consecutive_anomalies": self.consecutive_anomalies,
                "model": self._model,
            },
            model_path,
        )
        return model_path

    @classmethod
    def load(cls, path: str | Path) -> MLAnomalyDetector:
        """Load a joblib model artifact; never load one from an untrusted source."""
        try:
            import joblib
            from sklearn.ensemble import IsolationForest
        except ImportError as error:
            raise ImportError(
                "loading ML models requires the optional ML dependencies"
            ) from error

        payload = joblib.load(path)
        if (
            not isinstance(payload, dict)
            or payload.get("format_version") != _MODEL_FORMAT_VERSION
            or payload.get("feature_names") != FEATURE_NAMES
            or not isinstance(payload.get("model"), IsolationForest)
        ):
            raise ValueError("model file is not a compatible minimon ML artifact")

        detector = cls(
            contamination=payload["contamination"],
            random_state=payload["random_state"],
            n_estimators=payload["n_estimators"],
            consecutive_anomalies=payload["consecutive_anomalies"],
        )
        detector._model = payload["model"]
        detector._is_fitted = True
        return detector

    def _ensure_fitted(self) -> None:
        if not self._is_fitted:
            raise RuntimeError("fit the MLAnomalyDetector on benign data first")


_ZERO_RATES = HostMetrics(
    packets_per_second=0.0,
    megabits_per_second=0.0,
    flows_per_second=0.0,
    syn_count=0,
)
