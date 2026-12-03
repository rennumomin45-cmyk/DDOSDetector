"""Optional passive live capture with Scapy.

Sniffing only: this module never sends packets. When Scapy, Npcap, or
administrator privileges are unavailable it reports a notice and the engine
falls back to simulation instead of crashing.
"""
from __future__ import annotations

import logging
import threading

logger = logging.getLogger(__name__)


def list_interfaces() -> tuple[list[str], bool, str | None]:
    try:
        from scapy.all import get_if_list

        interfaces = [str(name) for name in get_if_list()]
        return interfaces, True, None
    except Exception as exc:
        return [], False, f"Live capture unavailable: {exc}. Install Scapy and Npcap (Windows) and run as administrator, or keep using simulation mode."


class LiveCapture:
    def __init__(self) -> None:
        self._sniffer = None
        self._records: list[dict] = []
        self._lock = threading.Lock()
        self.notice: str | None = None
        self.running = False

    def start(self, interface: str | None) -> bool:
        if self.running:
            return True
        try:
            from scapy.all import AsyncSniffer

            self._sniffer = AsyncSniffer(iface=interface or None, prn=self._on_packet, store=False)
            self._sniffer.start()
            self.running = True
            self.notice = None
            return True
        except Exception as exc:
            self.notice = f"Live capture could not start ({exc}). Falling back to simulation. On Windows, install Npcap and run as administrator."
            logger.warning(self.notice)
            self.running = False
            return False

    def stop(self) -> None:
        if self._sniffer is not None:
            try:
                self._sniffer.stop()
            except Exception as exc:
                logger.warning("Error stopping sniffer: %s", exc)
            self._sniffer = None
        self.running = False

    def _on_packet(self, packet) -> None:
        try:
            from scapy.all import ICMP, IP, TCP, UDP

            record = {"size": len(packet), "protocol": "other", "syn": False,
                      "src_ip": "unknown", "dst_port": 0, "is_http": False}
            if packet.haslayer(IP):
                record["src_ip"] = str(packet[IP].src)
            if packet.haslayer(TCP):
                record["protocol"] = "tcp"
                record["dst_port"] = int(packet[TCP].dport)
                record["syn"] = bool(packet[TCP].flags & 0x02) and not bool(packet[TCP].flags & 0x10)
                record["is_http"] = record["dst_port"] in (80, 443, 8080)
            elif packet.haslayer(UDP):
                record["protocol"] = "udp"
                record["dst_port"] = int(packet[UDP].dport)
            elif packet.haslayer(ICMP):
                record["protocol"] = "icmp"
            with self._lock:
                self._records.append(record)
        except Exception:
            logger.debug("Skipping unparsable packet", exc_info=True)

    def drain(self) -> list[dict]:
        with self._lock:
            records, self._records = self._records, []
        return records
