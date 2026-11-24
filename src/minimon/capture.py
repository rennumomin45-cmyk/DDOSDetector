"""Packet capture sources for offline files and live network interfaces."""

from __future__ import annotations

import socket
import struct
import time
from abc import ABC, abstractmethod
from collections.abc import Iterator
from dataclasses import dataclass
from logging import getLogger
from pathlib import Path
from queue import Empty, Full, Queue
from threading import Event

from scapy.all import AsyncSniffer, PcapReader
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import IPv6, IPv6ExtHdrFragment
from scapy.layers.l2 import Ether
from scapy.packet import Packet

logger = getLogger(__name__)
_MAX_CAPTURE_QUEUE_SIZE = 8192


@dataclass(frozen=True, slots=True)
class PacketRecord:
    """A normalized packet or sampled/aggregated flow record."""

    timestamp: float
    src_ip: str
    dst_ip: str
    protocol: str
    src_port: int | None
    dst_port: int | None
    size: int
    tcp_flags: str | None
    packet_count: int = 1
    byte_count: int | None = None
    syn_count: int | None = None
    fragment_id: int | None = None


class PacketSource(ABC):
    """Iterable source of normalized packet records."""

    @abstractmethod
    def __iter__(self) -> Iterator[PacketRecord]:
        """Yield packet records from the source."""
        raise NotImplementedError


class PcapFileSource(PacketSource):
    """Read packet records from a pcap file."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)

    def __iter__(self) -> Iterator[PacketRecord]:
        reader = PcapReader(str(self.path))
        try:
            for packet in reader:
                record = _packet_to_record(packet)
                if record is not None:
                    yield record
        finally:
            reader.close()


class LiveSource(PacketSource):
    """Yield packet records captured from a live network interface."""

    def __init__(self, interface: str) -> None:
        if not interface.strip():
            raise ValueError("interface must not be blank")
        self.interface = interface
        self._stop_requested = Event()

    def stop(self) -> None:
        """Stop an active live capture iterator."""
        self._stop_requested.set()

    def __iter__(self) -> Iterator[PacketRecord]:
        records: Queue[PacketRecord] = Queue(maxsize=_MAX_CAPTURE_QUEUE_SIZE)
        dropped_packets = 0

        def enqueue(packet: Packet) -> None:
            nonlocal dropped_packets
            record = _packet_to_record(packet)
            if record is not None:
                try:
                    records.put_nowait(record)
                except Full:
                    try:
                        records.get_nowait()
                    except Empty:
                        pass
                    else:
                        dropped_packets += 1
                    try:
                        records.put_nowait(record)
                    except Full:
                        dropped_packets += 1

        sniffer = AsyncSniffer(
            iface=self.interface,
            store=False,
            prn=enqueue,
        )
        sniffer.start()
        try:
            while sniffer.running and not self._stop_requested.is_set():
                try:
                    yield records.get(timeout=0.1)
                except Empty:
                    continue
        finally:
            if sniffer.running:
                sniffer.stop()
            sniffer.join()
            if sniffer.exception is not None:
                raise sniffer.exception
        if dropped_packets:
            logger.warning(
                "Dropped %d live packets because the capture queue was full",
                dropped_packets,
            )
        while True:
            try:
                yield records.get_nowait()
            except Empty:
                break


class _UDPCollectorSource(PacketSource, ABC):
    """Base class for UDP-exported flow and sampled-packet collectors."""

    def __init__(self, listen_address: str, port: int) -> None:
        if not listen_address.strip():
            raise ValueError("listen_address must not be blank")
        if not 0 <= port <= 65535:
            raise ValueError("UDP port must be between 0 and 65535")
        self.listen_address = listen_address
        self.port = port
        self._stop_requested = Event()
        self._local_address: tuple[object, ...] | None = None

    @property
    def local_address(self) -> tuple[object, ...] | None:
        """Address bound by the listener, available after iteration starts."""
        return self._local_address

    def stop(self) -> None:
        """Stop the UDP listener after its receive timeout."""
        self._stop_requested.set()

    def __iter__(self) -> Iterator[PacketRecord]:
        socket_info = socket.getaddrinfo(
            self.listen_address,
            self.port,
            type=socket.SOCK_DGRAM,
            flags=socket.AI_PASSIVE,
        )[0]
        family, socket_type, protocol, _, address = socket_info
        with socket.socket(family, socket_type, protocol) as listener:
            listener.settimeout(0.2)
            listener.bind(address)
            self._local_address = listener.getsockname()
            while not self._stop_requested.is_set():
                try:
                    payload, sender = listener.recvfrom(65535)
                except TimeoutError:
                    continue
                try:
                    yield from self._parse_datagram(payload, time.time())
                except ValueError as error:
                    logger.warning(
                        "Ignoring malformed %s datagram from %s: %s",
                        type(self).__name__,
                        sender,
                        error,
                    )

    @abstractmethod
    def _parse_datagram(
        self, payload: bytes, received_at: float
    ) -> Iterator[PacketRecord]:
        """Parse one exporter datagram into packet records."""
        raise NotImplementedError


class NetFlowV5Source(_UDPCollectorSource):
    """Collect and decode NetFlow v5 datagrams over UDP (port 2055 by default)."""

    DEFAULT_PORT = 2055

    def __init__(self, listen_address: str = "127.0.0.1", port: int = DEFAULT_PORT):
        super().__init__(listen_address, port)

    def _parse_datagram(
        self, payload: bytes, received_at: float
    ) -> Iterator[PacketRecord]:
        del received_at
        from minimon.collectors.netflow import parse_netflow_v5_datagram

        yield from parse_netflow_v5_datagram(payload)


class SFlowSource(_UDPCollectorSource):
    """Collect sFlow v5 sampled packet records over UDP (port 6343 by default)."""

    DEFAULT_PORT = 6343

    def __init__(self, listen_address: str = "127.0.0.1", port: int = DEFAULT_PORT):
        super().__init__(listen_address, port)

    def _parse_datagram(
        self, payload: bytes, received_at: float
    ) -> Iterator[PacketRecord]:
        reader = _XDRReader(payload)
        version = reader.read_u32()
        if version != 5:
            raise ValueError(f"unsupported sFlow version {version}")
        address_type = reader.read_u32()
        if address_type == 1:
            reader.read(4)
        elif address_type == 2:
            reader.read(16)
        else:
            raise ValueError(f"unsupported sFlow agent address type {address_type}")
        reader.read_u32()  # sub-agent id
        reader.read_u32()  # datagram sequence
        reader.read_u32()  # uptime
        sample_count = reader.read_u32()

        for _ in range(sample_count):
            sample_tag = reader.read_u32()
            sample_length = reader.read_u32()
            sample = reader.read_subreader(sample_length)
            enterprise = sample_tag >> 12
            sample_format = sample_tag & 0xFFF
            if enterprise != 0 or sample_format not in {1, 3}:
                continue

            if sample_format == 1:
                sample.read_u32()  # sequence
                sample.read_u32()  # source id
                sampling_rate = sample.read_u32()
                sample.read_u32()  # sample pool
                sample.read_u32()  # drops
                sample.read_u32()  # input
                sample.read_u32()  # output
            else:
                sample.read_u32()  # sequence
                sample.read_u32()  # source id type
                sample.read_u32()  # source id index
                sampling_rate = sample.read_u32()
                sample.read_u32()  # sample pool
                sample.read_u32()  # drops
                sample.read_u32()  # input format
                sample.read_u32()  # input value
                sample.read_u32()  # output format
                sample.read_u32()  # output value
            record_count = sample.read_u32()
            if sampling_rate == 0:
                raise ValueError("sFlow sampling rate must be greater than zero")

            for _ in range(record_count):
                record_tag = sample.read_u32()
                record_length = sample.read_u32()
                record_data = sample.read_subreader(record_length)
                record_enterprise = record_tag >> 12
                record_format = record_tag & 0xFFF
                if record_enterprise != 0 or record_format != 1:
                    continue
                header_protocol = record_data.read_u32()
                frame_length = record_data.read_u32()
                record_data.read_u32()  # stripped bytes
                header_length = record_data.read_u32()
                header = record_data.read(header_length)
                packet = _decode_sflow_packet(header_protocol, header)
                if packet is None:
                    continue
                packet.time = received_at
                record = _packet_to_record(packet)
                if record is None:
                    continue
                is_syn = (
                    record.tcp_flags is not None
                    and "S" in record.tcp_flags
                    and "A" not in record.tcp_flags
                )
                yield PacketRecord(
                    timestamp=received_at,
                    src_ip=record.src_ip,
                    dst_ip=record.dst_ip,
                    protocol=record.protocol,
                    src_port=record.src_port,
                    dst_port=record.dst_port,
                    size=frame_length,
                    tcp_flags=record.tcp_flags,
                    packet_count=sampling_rate,
                    byte_count=frame_length * sampling_rate,
                    syn_count=sampling_rate if is_syn else 0,
                )


class _XDRReader:
    """Bounds-checked reader for the XDR values used by sFlow v5."""

    def __init__(self, data: bytes) -> None:
        self.data = data
        self.offset = 0

    def read(self, length: int) -> bytes:
        if length < 0 or self.offset + length > len(self.data):
            raise ValueError("truncated sFlow XDR value")
        value = self.data[self.offset : self.offset + length]
        self.offset += length
        return value

    def read_u32(self) -> int:
        return struct.unpack("!I", self.read(4))[0]

    def read_subreader(self, length: int) -> _XDRReader:
        value = self.read(length)
        padding = (-length) % 4
        if padding:
            self.read(padding)
        return _XDRReader(value)


def _decode_sflow_packet(header_protocol: int, header: bytes) -> Packet | None:
    if header_protocol == 1:
        return Ether(header)
    if header_protocol == 11:
        return IP(header)
    if header_protocol == 12:
        return IPv6(header)
    return None


def _packet_to_record(packet: Packet) -> PacketRecord | None:
    """Extract the supported network and transport fields from a Scapy packet."""
    fragment_id: int | None = None
    if packet.haslayer(IP):
        network_layer = packet[IP]
        protocol_number = int(network_layer.proto)
        if int(network_layer.frag) or int(network_layer.flags) & 0x1:
            fragment_id = int(network_layer.id)
    elif packet.haslayer(IPv6):
        network_layer = packet[IPv6]
        protocol_number = int(network_layer.nh)
        fragment_header = packet.getlayer(IPv6ExtHdrFragment)
        if fragment_header is not None:
            protocol_number = int(fragment_header.nh)
            fragment_id = int(fragment_header.id)
    else:
        return None

    src_port: int | None = None
    dst_port: int | None = None
    tcp_flags: str | None = None
    if packet.haslayer(TCP):
        transport_layer = packet[TCP]
        protocol = "TCP"
        src_port = int(transport_layer.sport)
        dst_port = int(transport_layer.dport)
        tcp_flags = str(transport_layer.flags)
    elif packet.haslayer(UDP):
        transport_layer = packet[UDP]
        protocol = "UDP"
        src_port = int(transport_layer.sport)
        dst_port = int(transport_layer.dport)
    elif packet.haslayer(ICMP):
        protocol = "ICMP"
    elif any(layer.__name__.startswith("ICMPv6") for layer in packet.layers()):
        protocol = "ICMPv6"
    else:
        protocol = _protocol_name(protocol_number)

    return PacketRecord(
        timestamp=float(packet.time),
        src_ip=str(network_layer.src),
        dst_ip=str(network_layer.dst),
        protocol=protocol,
        src_port=src_port,
        dst_port=dst_port,
        size=len(packet),
        tcp_flags=tcp_flags,
        fragment_id=fragment_id,
    )


def _protocol_name(protocol_number: int) -> str:
    return {
        1: "ICMP",
        6: "TCP",
        17: "UDP",
        58: "ICMPv6",
    }.get(protocol_number, str(protocol_number))
