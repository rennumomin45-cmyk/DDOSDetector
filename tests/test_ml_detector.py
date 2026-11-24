from __future__ import annotations

import math
from pathlib import Path

import pytest
from scapy.all import wrpcap
from scapy.layers.inet import IP, TCP
from scapy.layers.l2 import Ether

from minimon.aggregate import HostMetrics
from minimon.ml_detect import (
    FEATURE_NAMES,
    MLAnomalyDetector,
    extract_features,
    load_pcap_windows,
)


def _metrics(
    *,
    packets: int,
    megabits: float,
    syn_ratio: float,
    sources: int,
    average_size: float,
    protocol_counts: dict[str, int] | None = None,
) -> HostMetrics:
    return HostMetrics(
        packets_per_second=float(packets),
        megabits_per_second=megabits,
        flows_per_second=float(sources),
        syn_count=round(packets * syn_ratio),
        protocol_counts=protocol_counts or {"TCP": packets},
        unique_source_ips=sources,
        average_packet_size_bytes=average_size,
    )


def _benign_snapshots() -> list[dict[str, HostMetrics]]:
    return [
        {
            f"192.0.2.{index % 254 + 1}": _metrics(
                packets=40 + index % 8,
                megabits=2.0 + (index % 5) * 0.2,
                syn_ratio=0.02 + (index % 3) * 0.01,
                sources=1 + index % 3,
                average_size=400 + index % 10 * 5,
                protocol_counts={"TCP": 35 + index % 8, "UDP": 5},
            )
        }
        for index in range(120)
    ]


def test_extract_features_computes_requested_window_features() -> None:
    metrics = HostMetrics(
        packets_per_second=40,
        megabits_per_second=2.5,
        flows_per_second=3,
        syn_count=10,
        protocol_counts={"TCP": 75, "UDP": 25},
        unique_source_ips=3,
        average_packet_size_bytes=500,
    )

    features = extract_features(metrics)

    assert FEATURE_NAMES == (
        "packets_per_second",
        "megabits_per_second",
        "syn_ratio",
        "unique_source_ips",
        "average_packet_size_bytes",
        "protocol_entropy",
    )
    assert features[:5] == pytest.approx(
        (math.log1p(40), math.log1p(2.5), 0.25, math.log1p(3), math.log1p(500))
    )
    assert features[5] == pytest.approx(0.8112781244591328)


def test_extract_features_rejects_invalid_metrics() -> None:
    invalid = HostMetrics(
        packets_per_second=10,
        megabits_per_second=-1,
        flows_per_second=1,
        syn_count=0,
    )

    with pytest.raises(ValueError, match="finite and non-negative"):
        extract_features(invalid)

    with pytest.raises(ValueError, match="SYN count"):
        extract_features(
            HostMetrics(
                packets_per_second=2,
                megabits_per_second=0,
                flows_per_second=1,
                syn_count=3,
            )
        )
    with pytest.raises(ValueError, match="SYN count"):
        extract_features(
            HostMetrics(
                packets_per_second=0,
                megabits_per_second=0,
                flows_per_second=0,
                syn_count=1,
            )
        )


def test_ml_detector_scores_anomalies_and_round_trips_joblib_model(
    tmp_path: Path,
) -> None:
    pytest.importorskip("sklearn")
    pytest.importorskip("joblib")
    detector = MLAnomalyDetector(
        contamination=0.05,
        random_state=17,
        n_estimators=100,
        consecutive_anomalies=2,
    ).fit(_benign_snapshots())
    benign = {
        "203.0.113.1": _metrics(
            packets=43,
            megabits=2.4,
            syn_ratio=0.03,
            sources=2,
            average_size=420,
            protocol_counts={"TCP": 38, "UDP": 5},
        )
    }
    anomalous = {
        "203.0.113.10": _metrics(
            packets=8000,
            megabits=400,
            syn_ratio=0.9,
            sources=3000,
            average_size=1200,
            protocol_counts={"TCP": 7000, "UDP": 1000},
        )
    }

    assert detector.predict_anomalies(benign) == {"203.0.113.1": False}
    assert detector.predict_anomalies(anomalous) == {"203.0.113.10": True}
    assert (
        detector.score(anomalous)["203.0.113.10"]
        < detector.score(benign)["203.0.113.1"]
    )
    assert detector.evaluate(anomalous, timestamp=1.0) == []
    events = detector.evaluate(anomalous, timestamp=2.0)
    assert len(events) == 1
    assert events[0].ip == "203.0.113.10"
    assert events[0].type == "syn_flood"

    model_path = detector.save(tmp_path / "models" / "baseline.joblib")
    loaded = MLAnomalyDetector.load(model_path)
    assert loaded.score(anomalous) == pytest.approx(detector.score(anomalous))
    assert loaded.predict_anomalies(anomalous) == {"203.0.113.10": True}


def test_load_pcap_windows_aggregates_monitored_hosts(tmp_path: Path) -> None:
    pcap_path = tmp_path / "normal.pcap"
    packets = []
    for timestamp, source in (
        (100.1, "192.0.2.1"),
        (100.2, "192.0.2.2"),
        (101.1, "192.0.2.1"),
        (101.2, "192.0.2.3"),
    ):
        packet = (
            Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
            / IP(src=source, dst="203.0.113.10")
            / TCP(sport=12345, dport=443, flags="A")
        )
        packet.time = timestamp
        packets.append(packet)
    wrpcap(str(pcap_path), packets)

    snapshots = load_pcap_windows(pcap_path, ["203.0.113.0/24"])

    assert len(snapshots) == 2
    assert snapshots[0]["203.0.113.10"].unique_source_ips == 2
    assert snapshots[0]["203.0.113.10"].average_packet_size_bytes > 0
    assert snapshots[1]["203.0.113.10"].unique_source_ips == 2


def test_load_pcap_windows_skips_empty_windows_across_large_gaps(
    tmp_path: Path,
) -> None:
    pcap_path = tmp_path / "sparse.pcap"
    packets = []
    for timestamp, source in (
        (100.1, "192.0.2.1"),
        (100_000_000.1, "192.0.2.2"),
    ):
        packet = (
            Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
            / IP(src=source, dst="203.0.113.10")
            / TCP(sport=12345, dport=443, flags="A")
        )
        packet.time = timestamp
        packets.append(packet)
    wrpcap(str(pcap_path), packets)

    snapshots = load_pcap_windows(pcap_path, ["203.0.113.0/24"])

    assert 2 <= len(snapshots) <= 3
    assert all("203.0.113.10" in snapshot for snapshot in snapshots)
