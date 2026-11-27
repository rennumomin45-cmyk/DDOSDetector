"""Generate a local 30-second pcap with a synthetic SYN-flood interval."""

from __future__ import annotations

import argparse
from pathlib import Path

from scapy.all import wrpcap
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.l2 import Ether
from scapy.packet import Packet

TARGET = "203.0.113.10"
BASE_TIMESTAMP = 0.5
NORMAL_PACKETS_PER_SECOND = 20
SYN_FLOOD_PACKETS_PER_SECOND = 2000
SAMPLE_BASE_TIMESTAMP = 1_700_000_000.0


def generate_pcap(
    output_path: str | Path,
    syn_count: int | None = None,
    *,
    include_recovery: bool = False,
) -> Path:
    """Write a 30-second demo capture or a compact deterministic sample."""
    if syn_count is not None and syn_count <= 0:
        raise ValueError("syn_count must be greater than zero")
    if not isinstance(include_recovery, bool):
        raise ValueError("include_recovery must be a boolean")
    if include_recovery and syn_count is None:
        raise ValueError("include_recovery requires syn_count")

    if syn_count is not None:
        packets = _sample_packets(syn_count, include_recovery)
    else:
        packets = _demo_packets()

    output = Path(output_path)
    output.parent.mkdir(parents=True, exist_ok=True)
    wrpcap(str(output), packets)
    return output


def _demo_packets() -> list[Packet]:
    packets: list[Packet] = []
    for second in range(30):
        is_flood = 10 <= second < 20
        packet_count = (
            SYN_FLOOD_PACKETS_PER_SECOND if is_flood else NORMAL_PACKETS_PER_SECOND
        )
        for packet_index in range(packet_count):
            source_ip = (
                f"198.51.100.{packet_index % 254 + 1}" if is_flood else "192.0.2.10"
            )
            source_port = (
                1024 + packet_index % 64511 if is_flood else 20_000 + packet_index
            )
            packet = (
                Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
                / IP(src=source_ip, dst=TARGET)
                / TCP(
                    sport=source_port,
                    dport=80,
                    flags="S" if is_flood else "A",
                )
            )
            packet.time = (
                BASE_TIMESTAMP + second + (packet_index + 1) / (packet_count + 1)
            )
            packets.append(packet)
    return packets


def _sample_packets(syn_count: int, include_recovery: bool) -> list[Packet]:
    packets = [
        Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
        / IP(src="192.0.2.10", dst=TARGET)
        / TCP(sport=54000, dport=443, flags="S"),
        Ether(src="02:00:00:00:00:02", dst="02:00:00:00:00:01")
        / IP(src=TARGET, dst="192.0.2.10")
        / TCP(sport=443, dport=54000, flags="SA"),
        Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
        / IP(src="192.0.2.10", dst=TARGET)
        / TCP(sport=54000, dport=443, flags="A"),
        Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
        / IP(src="192.0.2.10", dst="203.0.113.53")
        / UDP(sport=53000, dport=53),
        Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
        / IP(src="192.0.2.10", dst="192.0.2.1")
        / ICMP(),
    ]

    for index, packet in enumerate(packets):
        packet.time = SAMPLE_BASE_TIMESTAMP + index * 0.1

    flood_start = len(packets)
    for index in range(syn_count):
        source_ip = f"198.51.100.{index % 254 + 1}"
        packet = (
            Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
            / IP(src=source_ip, dst=TARGET)
            / TCP(sport=1024 + index % 64511, dport=80, flags="S")
        )
        packet.time = SAMPLE_BASE_TIMESTAMP + flood_start * 0.1 + index * 0.001
        packets.append(packet)

    if include_recovery:
        packet = (
            Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
            / IP(src="192.0.2.10", dst=TARGET)
            / TCP(sport=54000, dport=443, flags="A")
        )
        packet.time = (
            SAMPLE_BASE_TIMESTAMP + flood_start * 0.1 + syn_count * 0.001 + 2.0
        )
        packets.append(packet)

    return packets


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("synthetic_flood.pcap"),
        help="pcap file to create (default: synthetic_flood.pcap)",
    )
    parser.add_argument(
        "--syn-count",
        type=int,
        help=(
            "write a compact sample with this many SYN packets instead of "
            "the 30-second demo"
        ),
    )
    parser.add_argument(
        "--include-recovery",
        action="store_true",
        help="append benign traffic after a compact sample's SYN flood",
    )
    arguments = parser.parse_args()
    try:
        output = generate_pcap(
            arguments.output,
            arguments.syn_count,
            include_recovery=arguments.include_recovery,
        )
    except ValueError as error:
        parser.error(str(error))
    description = (
        "compact synthetic capture"
        if arguments.syn_count is not None
        else "30-second synthetic capture"
    )
    print(f"Wrote {description} to {output}")


if __name__ == "__main__":
    main()
