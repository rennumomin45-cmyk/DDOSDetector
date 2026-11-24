"""Benchmark one million synthetic records through the traffic aggregator."""

from __future__ import annotations

import argparse
import gc
import platform
import sys
import time
import tracemalloc
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from minimon.aggregate import TrafficAggregator  # noqa: E402
from minimon.capture import PacketRecord  # noqa: E402


def _record(index: int) -> PacketRecord:
    return PacketRecord(
        timestamp=index * 0.0001,
        src_ip=f"198.18.{(index // 256) % 256}.{index % 256}",
        dst_ip=f"203.0.113.{index % 254 + 1}",
        protocol="TCP",
        src_port=index % 65536,
        dst_port=443,
        size=128,
        tcp_flags="S" if index % 20 == 0 else "A",
    )


def _aggregate(packet_count: int) -> TrafficAggregator:
    aggregator = TrafficAggregator(["203.0.113.0/24"])
    for index in range(packet_count):
        aggregator.add_packet(_record(index))
    return aggregator


def benchmark(packet_count: int) -> tuple[float, float, float, int]:
    """Return throughput, retained/peak traced MiB, and active host count."""
    started = time.perf_counter()
    aggregator = _aggregate(packet_count)
    elapsed_seconds = time.perf_counter() - started
    active_hosts = len(aggregator.get_metrics(now=max(0.0, packet_count * 0.0001)))
    packets_per_second = packet_count / elapsed_seconds
    del aggregator

    gc.collect()
    tracemalloc.start()
    try:
        measured_aggregator = _aggregate(packet_count)
        measured_aggregator.get_metrics(now=max(0.0, packet_count * 0.0001))
        current_bytes, peak_bytes = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()

    return (
        packets_per_second,
        current_bytes / (1024 * 1024),
        peak_bytes / (1024 * 1024),
        active_hosts,
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--packets",
        type=int,
        default=1_000_000,
        help="number of synthetic packet records (default: 1,000,000)",
    )
    arguments = parser.parse_args()
    if arguments.packets < 1:
        parser.error("--packets must be a positive integer")

    throughput, retained_mib, peak_mib, active_hosts = benchmark(arguments.packets)
    report_path = ROOT / "docs" / "aggregation-benchmark.md"
    report_path.parent.mkdir(parents=True, exist_ok=True)
    header = (
        "| Python | Platform | Packets | Hosts | Throughput (pps) | "
        "Retained (MiB) | Peak (MiB) |"
    )
    row = (
        f"| {platform.python_version()} | {platform.platform()} | "
        f"{arguments.packets:,} | {active_hosts} | {throughput:,.0f} | "
        f"{retained_mib:.2f} | {peak_mib:.2f} |"
    )
    report_path.write_text(
        f"""\
# Aggregation throughput benchmark

Run: `{arguments.packets:,}` synthetic `PacketRecord`s through
`TrafficAggregator.add_packet` in one process. Records span
`{arguments.packets * 0.0001:.1f}` simulated seconds and target 254 monitored
IPv4 hosts. Throughput includes record construction. Memory is measured in a
separate pass with Python `tracemalloc`; it excludes native allocations and is
not process RSS. Results vary by machine and Python build.

{header}
| --- | --- | ---: | ---: | ---: | ---: | ---: |
{row}
""",
        encoding="utf-8",
    )
    print(
        f"{arguments.packets:,} packets: {throughput:,.0f} packets/s; "
        f"retained={retained_mib:.2f} MiB, peak={peak_mib:.2f} MiB"
    )
    print(f"Saved {report_path.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
