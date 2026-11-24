from __future__ import annotations

import pytest

from minimon.aggregate import HostMetrics
from minimon.detect import AttackEvent, IsolationForestDetector, RecoveryEvent


def _rates(
    packets: float,
    megabits: float,
    flows: float,
    syn: int,
    protocol: str = "TCP",
) -> HostMetrics:
    return HostMetrics(
        packets_per_second=packets,
        megabits_per_second=megabits,
        flows_per_second=flows,
        syn_count=syn,
        protocol_counts={protocol: max(0, round(packets))},
    )


def _benign_snapshots() -> list[dict[str, HostMetrics]]:
    return [
        {
            f"192.0.2.{index % 254 + 1}": _rates(
                packets=20 + index % 8,
                megabits=0.2 + (index % 5) * 0.02,
                flows=2 + index % 3,
                syn=1,
            )
        }
        for index in range(100)
    ]


def test_isolation_forest_detects_outlier_and_emits_recovery() -> None:
    pytest.importorskip("sklearn")
    detector = IsolationForestDetector(
        contamination=0.02,
        random_state=7,
        consecutive_anomalies=2,
    ).fit(_benign_snapshots())
    benign = {"203.0.113.1": _rates(22, 0.24, 3, 1)}
    anomaly = {"203.0.113.10": _rates(5000, 100, 800, 4900)}

    assert detector.predict_anomalies(benign) == {"203.0.113.1": False}
    assert detector.predict_anomalies(anomaly) == {"203.0.113.10": True}
    assert detector.evaluate(anomaly, timestamp=1.0) == []

    events = detector.evaluate(anomaly, timestamp=2.0)
    assert len(events) == 1
    assert isinstance(events[0], AttackEvent)
    assert events[0].ip == "203.0.113.10"
    assert events[0].type == "syn_flood"

    recovery = detector.evaluate(benign, timestamp=3.0)
    assert len(recovery) == 1
    assert isinstance(recovery[0], RecoveryEvent)
    assert recovery[0].ip == "203.0.113.10"


def test_isolation_forest_requires_benign_fit_data() -> None:
    pytest.importorskip("sklearn")
    detector = IsolationForestDetector()
    with pytest.raises(RuntimeError, match="fit"):
        detector.predict_anomalies({})
    with pytest.raises(ValueError, match="at least two"):
        detector.fit([{"192.0.2.1": _rates(10, 0.1, 1, 0)}])


@pytest.mark.parametrize(
    "kwargs",
    [
        {"contamination": 0},
        {"contamination": 0.6},
        {"n_estimators": 0},
        {"consecutive_anomalies": 0},
    ],
)
def test_isolation_forest_rejects_invalid_settings(kwargs: dict[str, object]) -> None:
    with pytest.raises(ValueError):
        IsolationForestDetector(**kwargs)
