"""Generate a local pcap fixture with normal traffic and synthetic SYN traffic."""

from __future__ import annotations

import argparse
from pathlib import Path

from scapy.all import wrpcap
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.l2 import Ether

TEST_TARGET = "203.0.113.10"
BASE_TIMESTAMP = 1_700_000_000.0


def generate_synthetic_pcap(
    output_path: str | Path,
    syn_count: int = 1000,
    *,
    include_recovery: bool = False,
) -> Path:
    """Write deterministic, non-transmitted example traffic to *output_path*."""
    if syn_count <= 0:
        raise ValueError("syn_count must be greater than zero")

    if not isinstance(include_recovery, bool):
        raise ValueError("include_recovery must be a boolean")

    packets = [
        Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
        / IP(src="192.0.2.10", dst=TEST_TARGET)
        / TCP(sport=54000, dport=443, flags="S"),
        Ether(src="02:00:00:00:00:02", dst="02:00:00:00:00:01")
        / IP(src=TEST_TARGET, dst="192.0.2.10")
        / TCP(sport=443, dport=54000, flags="SA"),
        Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
        / IP(src="192.0.2.10", dst=TEST_TARGET)
        / TCP(sport=54000, dport=443, flags="A"),
        Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
        / IP(src="192.0.2.10", dst="203.0.113.53")
        / UDP(sport=53000, dport=53),
        Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
        / IP(src="192.0.2.10", dst="192.0.2.1")
        / ICMP(),
    ]

    for index, packet in enumerate(packets):
        packet.time = BASE_TIMESTAMP + index * 0.1

    flood_start = len(packets)
    for index in range(syn_count):
        source_ip = f"198.51.100.{index % 254 + 1}"
        packet = (
            Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
            / IP(src=source_ip, dst=TEST_TARGET)
            / TCP(sport=1024 + index % 64511, dport=80, flags="S")
        )
        packet.time = BASE_TIMESTAMP + flood_start * 0.1 + index * 0.001
        packets.append(packet)

    if include_recovery:
        packet = (
            Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
            / IP(src="192.0.2.10", dst=TEST_TARGET)
            / TCP(sport=54000, dport=443, flags="A")
        )
        packet.time = BASE_TIMESTAMP + flood_start * 0.1 + syn_count * 0.001 + 2.0
        packets.append(packet)

    output = Path(output_path)
    output.parent.mkdir(parents=True, exist_ok=True)
    wrpcap(str(output), packets)
    return output


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("synthetic_traffic.pcap"),
        help="pcap file to create (default: synthetic_traffic.pcap)",
    )
    parser.add_argument(
        "--syn-count",
        type=int,
        default=1000,
        help="number of synthetic SYN packets to include (default: 1000)",
    )
    parser.add_argument(
        "--include-recovery",
        action="store_true",
        help="append benign traffic after the SYN flood for recovery demos",
    )
    arguments = parser.parse_args()
    output = generate_synthetic_pcap(
        arguments.output,
        arguments.syn_count,
        include_recovery=arguments.include_recovery,
    )
    print(f"Wrote synthetic capture to {output}")


if __name__ == "__main__":
    main()
