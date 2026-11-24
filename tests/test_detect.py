import subprocess
import sys
from pathlib import Path

import pytest

from minimon.aggregate import HostMetrics, TrafficAggregator
from minimon.capture import PcapFileSource
from minimon.config import ThresholdConfig
from minimon.detect import AttackDetector, AttackEvent, RecoveryEvent

ROOT = Path(__file__).resolve().parents[1]
GENERATOR = ROOT / "scripts" / "generate_synthetic_pcap.py"
BASE_TIMESTAMP = 1_700_000_000.0


def _thresholds() -> ThresholdConfig:
    return ThresholdConfig(
        packets_per_second_per_host=10,
        megabits_per_second_per_host=100,
        flows_per_second_per_host=100,
    )


def test_synthetic_pcap_confirms_syn_flood(tmp_path: Path) -> None:
    pcap_path = tmp_path / "synthetic.pcap"
    subprocess.run(
        [
            sys.executable,
            str(GENERATOR),
            "--output",
            str(pcap_path),
            "--syn-count",
            "20",
        ],
        check=True,
        cwd=ROOT,
        capture_output=True,
        text=True,
    )
    aggregator = TrafficAggregator(["203.0.113.0/24"])
    for record in PcapFileSource(pcap_path):
        aggregator.add_packet(record)
    metrics = aggregator.get_metrics(now=BASE_TIMESTAMP + 0.6)

    detector = AttackDetector(_thresholds(), consecutive_breaches=1)
    events = detector.evaluate(metrics, timestamp=BASE_TIMESTAMP + 0.6)

    assert len(events) == 1
    assert isinstance(events[0], AttackEvent)
    assert events[0].ip == "203.0.113.10"
    assert events[0].type == "syn_flood"
    assert events[0].rates.syn_count == 21


def test_attack_requires_consecutive_breaches_and_emits_recovery() -> None:
    detector = AttackDetector(_thresholds(), consecutive_breaches=2)
    rates = HostMetrics(
        packets_per_second=20,
        megabits_per_second=0.01,
        flows_per_second=5,
        syn_count=20,
        protocol_counts={"TCP": 20},
    )

    assert detector.evaluate({"203.0.113.10": rates}, timestamp=1.0) == []
    assert detector.evaluate({}, timestamp=2.0) == []
    assert detector.evaluate({"203.0.113.10": rates}, timestamp=3.0) == []
    events = detector.evaluate({"203.0.113.10": rates}, timestamp=4.0)
    assert len(events) == 1
    assert isinstance(events[0], AttackEvent)
    assert detector.evaluate({"203.0.113.10": rates}, timestamp=5.0) == []

    recovery = detector.evaluate({}, timestamp=6.0)
    assert len(recovery) == 1
    assert isinstance(recovery[0], RecoveryEvent)
    assert recovery[0].ip == "203.0.113.10"
    assert recovery[0].recovered_attack_type == "syn_flood"
    assert recovery[0].rates.packets_per_second == 0


# Fixed rate limits cannot flag SYN-heavy traffic when all measured rates remain low.
@pytest.mark.xfail(
    reason="the default detector has no enabled SYN-share rule",
    strict=True,
)
def test_low_and_slow_syn_flood_should_be_detected_by_default_thresholds() -> None:
    detector = AttackDetector(_thresholds(), consecutive_breaches=1)
    rates = HostMetrics(
        packets_per_second=5,
        megabits_per_second=0.01,
        flows_per_second=5,
        syn_count=4,
        protocol_counts={"TCP": 5},
    )

    events = detector.evaluate({"203.0.113.10": rates}, timestamp=12.0)

    assert any(isinstance(event, AttackEvent) for event in events)


def test_syn_ratio_rule_detects_low_and_slow_syn_flood() -> None:
    thresholds = ThresholdConfig(
        packets_per_second_per_host=10,
        megabits_per_second_per_host=100,
        flows_per_second_per_host=100,
        syn_ratio_threshold_per_host=0.7,
    )
    detector = AttackDetector(thresholds, consecutive_breaches=2)
    rates = HostMetrics(
        packets_per_second=5,
        megabits_per_second=0.01,
        flows_per_second=5,
        syn_count=4,
        protocol_counts={"TCP": 5},
    )

    assert detector.evaluate({"203.0.113.10": rates}, timestamp=11.0) == []
    events = detector.evaluate({"203.0.113.10": rates}, timestamp=12.0)

    assert len(events) == 1
    assert isinstance(events[0], AttackEvent)
    assert events[0].ip == "203.0.113.10"
    assert events[0].type == "syn_flood"


@pytest.mark.parametrize(
    ("protocol_counts", "syn_count", "expected_type"),
    [
        ({"TCP": 50}, 50, "syn_flood"),
        ({"UDP": 50}, 0, "udp_flood"),
        ({"ICMP": 50}, 0, "icmp_flood"),
        ({"ICMPV6": 50}, 0, "icmp_flood"),
    ],
)
def test_detector_classifies_dominant_protocol(
    protocol_counts: dict[str, int],
    syn_count: int,
    expected_type: str,
) -> None:
    detector = AttackDetector(_thresholds(), consecutive_breaches=1)
    metrics = HostMetrics(
        packets_per_second=50,
        megabits_per_second=1,
        flows_per_second=1,
        syn_count=syn_count,
        protocol_counts=protocol_counts,
    )

    event = detector.evaluate({"203.0.113.10": metrics}, timestamp=10.0)[0]

    assert isinstance(event, AttackEvent)
    assert event.type == expected_type


def test_detector_rejects_non_positive_breach_count() -> None:
    with pytest.raises(ValueError, match="at least one"):
        AttackDetector(_thresholds(), consecutive_breaches=0)
