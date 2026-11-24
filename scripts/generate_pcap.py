"""Generate a local 30-second pcap with a synthetic SYN-flood interval."""

from __future__ import annotations

import argparse
from pathlib import Path

from scapy.all import wrpcap
from scapy.layers.inet import IP, TCP
from scapy.layers.l2 import Ether

TARGET = "203.0.113.10"
BASE_TIMESTAMP = 0.5
NORMAL_PACKETS_PER_SECOND = 20
SYN_FLOOD_PACKETS_PER_SECOND = 2000


def generate_pcap(output_path: str | Path) -> Path:
    """Write 10 seconds normal, 10 seconds SYN flood, then 10 seconds normal."""
    packets = []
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

    output = Path(output_path)
    output.parent.mkdir(parents=True, exist_ok=True)
    wrpcap(str(output), packets)
    return output


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("synthetic_flood.pcap"),
        help="pcap file to create (default: synthetic_flood.pcap)",
    )
    arguments = parser.parse_args()
    output = generate_pcap(arguments.output)
    print(f"Wrote 30-second synthetic capture to {output}")


if __name__ == "__main__":
    main()
