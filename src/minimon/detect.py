"""Threshold-based attack detection with consecutive-breach confirmation."""

from __future__ import annotations

import math
import time
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import TYPE_CHECKING, Literal

from minimon.aggregate import HostMetrics
from minimon.config import ThresholdConfig

if TYPE_CHECKING:
    from sklearn.ensemble import IsolationForest

AttackType = Literal["syn_flood", "udp_flood", "icmp_flood", "unknown"]


@dataclass(frozen=True, slots=True)
class AttackEvent:
    """A confirmed threshold breach for one destination host."""

    ip: str
    type: AttackType
    rates: HostMetrics
    timestamp: float


@dataclass(frozen=True, slots=True)
class RecoveryEvent:
    """Indicates that a previously detected host has returned to normal."""

    ip: str
    rates: HostMetrics
    timestamp: float
    recovered_attack_type: AttackType


DetectionEvent = AttackEvent | RecoveryEvent


@dataclass(slots=True)
class _HostState:
    consecutive_breaches: int = 0
    attack_type: AttackType | None = None


_ZERO_RATES = HostMetrics(
    packets_per_second=0.0,
    megabits_per_second=0.0,
    flows_per_second=0.0,
    syn_count=0,
)


class AttackDetector:
    """Detect per-host rate breaches from once-per-second metric snapshots."""

    def __init__(
        self,
        thresholds: ThresholdConfig,
        consecutive_breaches: int = 3,
    ) -> None:
        if consecutive_breaches < 1:
            raise ValueError("consecutive_breaches must be at least one")
        self.thresholds = thresholds
        self.consecutive_breaches = consecutive_breaches
        self._states: dict[str, _HostState] = {}

    def evaluate(
        self,
        host_metrics: Mapping[str, HostMetrics],
        timestamp: float | None = None,
    ) -> list[DetectionEvent]:
        """Evaluate one metric snapshot and emit newly confirmed events.

        Call this once per second with the current output of
        :meth:`TrafficAggregator.get_metrics`.
        """
        event_time = time.time() if timestamp is None else timestamp
        if not math.isfinite(event_time):
            raise ValueError("event timestamp must be finite")

        events: list[DetectionEvent] = []
        hosts = set(host_metrics) | set(self._states)
        for host in sorted(hosts):
            rates = host_metrics.get(host, _ZERO_RATES)
            state = self._states.get(host)
            if self._is_breach(rates):
                if state is None:
                    state = _HostState()
                    self._states[host] = state
                state.consecutive_breaches += 1
                if (
                    state.attack_type is None
                    and state.consecutive_breaches >= self.consecutive_breaches
                ):
                    state.attack_type = classify_attack(rates)
                    events.append(
                        AttackEvent(
                            ip=host,
                            type=state.attack_type,
                            rates=rates,
                            timestamp=event_time,
                        )
                    )
                continue

            if state is None:
                continue
            if state.attack_type is not None:
                events.append(
                    RecoveryEvent(
                        ip=host,
                        rates=rates,
                        timestamp=event_time,
                        recovered_attack_type=state.attack_type,
                    )
                )
            del self._states[host]

        return events

    def _is_breach(self, rates: HostMetrics) -> bool:
        syn_ratio_threshold = self.thresholds.syn_ratio_threshold_per_host
        syn_ratio_breach = (
            syn_ratio_threshold is not None
            and rates.packets_per_second > 0
            and rates.syn_count / rates.packets_per_second > syn_ratio_threshold
        )
        return (
            rates.packets_per_second > self.thresholds.packets_per_second_per_host
            or rates.megabits_per_second > self.thresholds.megabits_per_second_per_host
            or rates.flows_per_second > self.thresholds.flows_per_second_per_host
            or syn_ratio_breach
        )


@dataclass(slots=True)
class _MLHostState:
    consecutive_anomalies: int = 0
    attack_type: AttackType | None = None


class IsolationForestDetector:
    """Unsupervised detector trained on benign per-host rate snapshots.

    The model uses log-transformed packet, Mbps, flow, and SYN rates. Train it
    only on a representative benign baseline before calling ``evaluate``.
    """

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
                "IsolationForestDetector requires the optional ML dependencies; "
                "install minimon with the [ml] extra"
            ) from error

        self._model: IsolationForest = IsolationForest(
            contamination=contamination,
            random_state=random_state,
            n_estimators=n_estimators,
        )
        self.consecutive_anomalies = consecutive_anomalies
        self._is_fitted = False
        self._states: dict[str, _MLHostState] = {}

    def fit(
        self,
        benign_snapshots: Iterable[Mapping[str, HostMetrics]],
    ) -> IsolationForestDetector:
        """Fit using one or more snapshots that contain benign traffic only."""
        features = [
            _rate_features(rates)
            for snapshot in benign_snapshots
            for rates in snapshot.values()
        ]
        if len(features) < 2:
            raise ValueError("at least two benign host samples are required")
        self._model.fit(features)
        self._is_fitted = True
        self._states.clear()
        return self

    def predict_anomalies(
        self, host_metrics: Mapping[str, HostMetrics]
    ) -> dict[str, bool]:
        """Return outlier flags for each host in one metric snapshot."""
        self._ensure_fitted()
        if not host_metrics:
            return {}
        hosts = list(host_metrics)
        features = [_rate_features(host_metrics[host]) for host in hosts]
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
        """Emit confirmed anomaly and recovery events from a rate snapshot."""
        event_time = time.time() if timestamp is None else timestamp
        if not math.isfinite(event_time):
            raise ValueError("event timestamp must be finite")
        anomalies = self.predict_anomalies(host_metrics)
        events: list[DetectionEvent] = []
        hosts = set(anomalies) | set(self._states)

        for host in sorted(hosts):
            state = self._states.get(host)
            rates = host_metrics.get(host, _ZERO_RATES)
            if anomalies.get(host, False):
                if state is None:
                    state = _MLHostState()
                    self._states[host] = state
                state.consecutive_anomalies += 1
                if (
                    state.attack_type is None
                    and state.consecutive_anomalies >= self.consecutive_anomalies
                ):
                    state.attack_type = classify_attack(rates)
                    events.append(
                        AttackEvent(host, state.attack_type, rates, event_time)
                    )
                continue

            if state is not None:
                if state.attack_type is not None:
                    events.append(
                        RecoveryEvent(
                            host,
                            rates,
                            event_time,
                            state.attack_type,
                        )
                    )
                del self._states[host]
        return events

    def _ensure_fitted(self) -> None:
        if not self._is_fitted:
            raise RuntimeError("fit the IsolationForestDetector on benign data first")


def _rate_features(rates: HostMetrics) -> list[float]:
    values = (
        rates.packets_per_second,
        rates.megabits_per_second,
        rates.flows_per_second,
        rates.syn_count,
    )
    if any(not math.isfinite(value) or value < 0 for value in values):
        raise ValueError("rate features must be finite and non-negative")
    return [math.log1p(value) for value in values]


def classify_attack(rates: HostMetrics) -> AttackType:
    """Choose the dominant recognized traffic pattern in the metric window."""
    protocol_counts = rates.protocol_counts
    syn_packets = rates.syn_count
    udp_packets = protocol_counts.get("UDP", 0)
    icmp_packets = protocol_counts.get("ICMP", 0) + protocol_counts.get("ICMPV6", 0)
    total_packets = max(
        math.ceil(rates.packets_per_second),
        sum(protocol_counts.values()),
    )
    other_packets = max(0, total_packets - syn_packets - udp_packets - icmp_packets)
    candidates: tuple[tuple[AttackType, int], ...] = (
        ("syn_flood", syn_packets),
        ("udp_flood", udp_packets),
        ("icmp_flood", icmp_packets),
        ("unknown", other_packets),
    )
    attack_type, packet_count = max(candidates, key=lambda candidate: candidate[1])
    return attack_type if packet_count else "unknown"
