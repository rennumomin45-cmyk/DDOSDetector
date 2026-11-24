"""Compare threshold and IsolationForest detection on synthetic SYN floods."""

from __future__ import annotations

import argparse
import math
import platform
import random
import sys
from importlib.metadata import version
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from minimon.aggregate import HostMetrics  # noqa: E402
from minimon.config import ThresholdConfig  # noqa: E402
from minimon.detect import AttackDetector, AttackEvent  # noqa: E402
from minimon.ml_detect import MLAnomalyDetector  # noqa: E402

ATTACK_INTENSITIES = (10, 50, 100, 200)
PACKET_THRESHOLD = 1000
EPISODE_COUNT = 40


def _metrics(
    packets_per_second: int,
    *,
    syn_ratio: float,
    unique_sources: int,
    flows_per_second: float,
    average_packet_size: float,
    udp_ratio: float,
) -> HostMetrics:
    packet_count = max(1, packets_per_second)
    udp_packets = round(packet_count * udp_ratio)
    protocol_counts = {"TCP": packet_count - udp_packets}
    if udp_packets:
        protocol_counts["UDP"] = udp_packets
    return HostMetrics(
        packets_per_second=float(packet_count),
        megabits_per_second=(packet_count * average_packet_size * 8 / 1_000_000),
        flows_per_second=flows_per_second,
        syn_count=round(packet_count * syn_ratio),
        protocol_counts=protocol_counts,
        unique_source_ips=unique_sources,
        average_packet_size_bytes=average_packet_size,
    )


def _baseline(seed: int, sample_count: int = 500) -> list[dict[str, HostMetrics]]:
    generator = random.Random(seed)
    snapshots = []
    for index in range(sample_count):
        packet_rate = generator.randint(100, 250)
        metrics = _metrics(
            packet_rate,
            syn_ratio=generator.uniform(0.01, 0.08),
            unique_sources=generator.randint(1, 8),
            flows_per_second=generator.uniform(5, 80),
            average_packet_size=generator.uniform(400, 1100),
            udp_ratio=generator.uniform(0.05, 0.3),
        )
        snapshots.append({f"192.0.2.{index % 254 + 1}": metrics})
    return snapshots


def _episode_result(
    detector: AttackDetector | MLAnomalyDetector,
    host: str,
    metrics: HostMetrics,
    start_time: float,
) -> tuple[bool, float | None]:
    detection_time: float | None = None
    for offset in range(3):
        timestamp = start_time + offset
        events = detector.evaluate({host: metrics}, timestamp=timestamp)
        if detection_time is None and any(
            isinstance(event, AttackEvent) and event.ip == host for event in events
        ):
            detection_time = timestamp
    detector.evaluate({}, timestamp=start_time + 3)
    if detection_time is None:
        return False, None
    return True, detection_time - start_time


def _score_intensity(
    intensity: int,
    benign_metrics: list[HostMetrics],
    baseline: list[dict[str, HostMetrics]],
    seed: int,
    episode_count: int,
) -> dict[str, dict[str, float | int]]:
    threshold_config = ThresholdConfig(
        packets_per_second_per_host=PACKET_THRESHOLD,
        megabits_per_second_per_host=100,
        flows_per_second_per_host=800,
    )
    threshold_detector = AttackDetector(
        threshold_config,
        consecutive_breaches=2,
    )
    ml_detector = MLAnomalyDetector(
        contamination=0.05,
        random_state=seed,
        n_estimators=150,
        consecutive_anomalies=2,
    ).fit(baseline)
    detectors: tuple[tuple[str, AttackDetector | MLAnomalyDetector], ...] = (
        ("Threshold", threshold_detector),
        ("IsolationForest", ml_detector),
    )

    packet_rate = round(PACKET_THRESHOLD * intensity / 100)
    attack_metrics = _metrics(
        packet_rate,
        syn_ratio=0.9,
        unique_sources=max(20, round(250 * intensity / 100)),
        flows_per_second=packet_rate * 0.4,
        average_packet_size=600,
        udp_ratio=0,
    )
    episodes = [(True, attack_metrics) for _ in range(episode_count)]
    episodes.extend((False, metrics) for metrics in benign_metrics)
    random.Random(seed + intensity).shuffle(episodes)

    result: dict[str, dict[str, float | int]] = {}
    for detector_name, detector in detectors:
        true_positive = false_positive = false_negative = 0
        delays: list[float] = []
        for index, (is_attack, metrics) in enumerate(episodes):
            detected, delay = _episode_result(
                detector,
                f"198.51.{(index // 254) % 256}.{index % 254 + 1}",
                metrics,
                float(index * 4),
            )
            if is_attack:
                if detected:
                    true_positive += 1
                    assert delay is not None
                    delays.append(delay)
                else:
                    false_negative += 1
            elif detected:
                false_positive += 1

        precision = (
            true_positive / (true_positive + false_positive)
            if true_positive + false_positive
            else 0.0
        )
        recall = (
            true_positive / (true_positive + false_negative)
            if true_positive + false_negative
            else 0.0
        )
        result[detector_name] = {
            "precision": precision,
            "recall": recall,
            "delay": sum(delays) / len(delays) if delays else float("nan"),
            "true_positive": true_positive,
            "false_positive": false_positive,
        }
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--episodes",
        type=int,
        default=EPISODE_COUNT,
        help="attack and benign episodes per intensity (default: 40)",
    )
    arguments = parser.parse_args()
    if arguments.episodes < 1:
        parser.error("--episodes must be a positive integer")

    try:
        from matplotlib import pyplot as plt
    except ImportError as error:
        raise SystemExit(
            'Install optional dependencies with: python -m pip install -e ".[ml,bench]"'
        ) from error

    seed = 2026
    episode_count = arguments.episodes
    generator = random.Random(seed)
    benign_metrics = [
        _metrics(
            generator.randint(100, 250),
            syn_ratio=generator.uniform(0.01, 0.08),
            unique_sources=generator.randint(1, 8),
            flows_per_second=generator.uniform(5, 80),
            average_packet_size=generator.uniform(400, 1100),
            udp_ratio=generator.uniform(0.05, 0.3),
        )
        for _ in range(episode_count)
    ]
    baseline = _baseline(seed)
    results = {
        intensity: _score_intensity(
            intensity,
            benign_metrics,
            baseline,
            seed,
            episode_count,
        )
        for intensity in ATTACK_INTENSITIES
    }

    docs_directory = ROOT / "docs"
    docs_directory.mkdir(parents=True, exist_ok=True)
    report_path = docs_directory / "detector-comparison.md"
    table_rows = []
    table_header = (
        "| Intensity | Detector | Precision | Recall | Mean delay (s) | "
        "Detected attacks | False positives |"
    )
    for intensity, detector_results in results.items():
        for name, result in detector_results.items():
            delay = result["delay"]
            delay_text = (
                f"{delay:.2f}"
                if isinstance(delay, float) and math.isfinite(delay)
                else "n/a"
            )
            table_rows.append(
                f"| {intensity}% | {name} | {result['precision']:.3f} | "
                f"{result['recall']:.3f} | {delay_text} | "
                f"{result['true_positive']} | {result['false_positive']} |"
            )
    report_path.write_text(
        f"""\
# Synthetic detector comparison

Run environment: Python {platform.python_version()}, scikit-learn
{version("scikit-learn")}, {platform.platform()}. Seed: {seed}; attack and
benign episodes per intensity: {episode_count}.

Deterministic synthetic evaluation using a benign-only IsolationForest baseline.
The threshold detector is configured for 1,000 packets/s, 100 Mbps, and 800
flows/s; both detectors confirm after two consecutive one-second windows.
Attacks are SYN floods at the specified fraction of the packet-rate threshold.
Threshold comparisons are strict (`>`), so exactly 100% of the packet-rate
threshold does not trigger a threshold breach. Precision is 0 when a detector
emits no positive attack predictions.
Each intensity is tested against an equal number of held-out synthetic benign
episodes. Precision and recall are episode-level; mean delay is reported only
for detected attack episodes, from the first attack window to the confirmed
event (seconds). This is a repeatable comparison fixture, not a production
accuracy claim.

{table_header}
| ---: | --- | ---: | ---: | ---: | ---: | ---: |
"""
        + "\n".join(table_rows)
        + "\n",
        encoding="utf-8",
    )

    intensities = list(ATTACK_INTENSITIES)
    positions = list(range(len(intensities)))
    width = 0.36
    figure, axes = plt.subplots(1, 2, figsize=(10, 4), sharey=True)
    colors = {"Threshold": "#3b82f6", "IsolationForest": "#f97316"}
    for axis, metric, title in (
        (axes[0], "precision", "Precision"),
        (axes[1], "recall", "Recall"),
    ):
        for detector_index, detector_name in enumerate(
            ("Threshold", "IsolationForest")
        ):
            values = [
                results[intensity][detector_name][metric] for intensity in intensities
            ]
            offset = (detector_index - 0.5) * width
            axis.bar(
                [position + offset for position in positions],
                values,
                width,
                label=detector_name,
                color=colors[detector_name],
            )
        axis.set_title(title)
        axis.set_xticks(positions, [f"{value}%" for value in intensities])
        axis.set_ylim(0, 1.05)
        axis.grid(axis="y", alpha=0.25)
        axis.set_xlabel("Flood intensity (% of packet-rate threshold)")
    axes[0].set_ylabel("Episode-level score")
    handles, labels = axes[1].get_legend_handles_labels()
    figure.legend(
        handles,
        labels,
        loc="lower center",
        ncol=2,
        bbox_to_anchor=(0.5, 0),
        frameon=False,
    )
    figure.suptitle("Threshold vs. IsolationForest on synthetic SYN floods")
    figure.tight_layout(rect=(0, 0.08, 1, 0.95))
    chart_path = docs_directory / "detector-comparison.png"
    figure.savefig(chart_path, dpi=160)
    plt.close(figure)

    print(f"Saved {report_path.relative_to(ROOT)}")
    print(f"Saved {chart_path.relative_to(ROOT)}")
    print(report_path.read_text(encoding="utf-8"))


if __name__ == "__main__":
    main()
