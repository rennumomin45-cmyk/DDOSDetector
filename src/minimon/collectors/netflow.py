"""Async UDP collector and parser for NetFlow v5."""

from __future__ import annotations

import asyncio
import ipaddress
import logging
import math
import struct
from collections.abc import AsyncIterator

from minimon.capture import PacketRecord

logger = logging.getLogger(__name__)

_HEADER = struct.Struct("!HHIIIIBBH")
_FLOW_RECORD = struct.Struct("!4s4s4sHHIIIIHHBBBBHHBBH")
_MAX_RECORDS = 30
_QUEUE_SIZE = 8192


def parse_netflow_v5_datagram(payload: bytes) -> list[PacketRecord]:
    """Parse one complete NetFlow v5 datagram into weighted packet records."""
    if len(payload) < _HEADER.size:
        raise ValueError("NetFlow v5 datagram is shorter than its header")

    (
        version,
        record_count,
        system_uptime,
        export_seconds,
        export_nanoseconds,
        _,
        _,
        _,
        _,
    ) = _HEADER.unpack_from(payload)
    if version != 5:
        raise ValueError(f"unsupported NetFlow version {version}")
    if record_count > _MAX_RECORDS:
        raise ValueError(f"invalid NetFlow v5 record count {record_count}")
    if export_nanoseconds >= 1_000_000_000:
        raise ValueError("invalid NetFlow v5 export nanoseconds")

    expected_length = _HEADER.size + record_count * _FLOW_RECORD.size
    if len(payload) != expected_length:
        raise ValueError(
            f"NetFlow v5 datagram length {len(payload)} does not match "
            f"record count {record_count}"
        )

    export_time = export_seconds + export_nanoseconds / 1_000_000_000
    records: list[PacketRecord] = []
    offset = _HEADER.size
    for _ in range(record_count):
        (
            source,
            destination,
            _,
            _,
            _,
            packets,
            octets,
            _,
            last_seen,
            source_port,
            destination_port,
            tcp_flags,
            protocol_number,
            _,
            _,
            _,
            _,
            _,
            _,
            _,
        ) = _FLOW_RECORD.unpack_from(payload, offset)
        offset += _FLOW_RECORD.size
        if packets == 0:
            raise ValueError("NetFlow v5 flow record has zero packets")

        end_delta_ms = (last_seen - system_uptime) & 0xFFFFFFFF
        if end_delta_ms >= 0x80000000:
            end_delta_ms -= 0x1_0000_0000
        timestamp = export_time + end_delta_ms / 1000
        if not math.isfinite(timestamp):
            raise ValueError("NetFlow v5 flow timestamp is not finite")

        protocol = _protocol_name(protocol_number)
        flags = _tcp_flags(tcp_flags) if protocol_number == 6 else None
        syn_count = (
            packets if flags is not None and "S" in flags and "A" not in flags else 0
        )
        has_ports = protocol_number in {6, 17}
        records.append(
            PacketRecord(
                timestamp=timestamp,
                src_ip=str(ipaddress.ip_address(source)),
                dst_ip=str(ipaddress.ip_address(destination)),
                protocol=protocol,
                src_port=source_port if has_ports else None,
                dst_port=destination_port if has_ports else None,
                size=octets // packets,
                tcp_flags=flags,
                packet_count=packets,
                byte_count=octets,
                syn_count=syn_count,
            )
        )
    return records


def _protocol_name(protocol_number: int) -> str:
    return {
        1: "ICMP",
        6: "TCP",
        17: "UDP",
        58: "ICMPv6",
    }.get(protocol_number, str(protocol_number))


def _tcp_flags(flags: int) -> str:
    flag_names = "FSRPAUEC"
    return "".join(name for bit, name in enumerate(flag_names) if flags & (1 << bit))


class _NetFlowV5Protocol(asyncio.DatagramProtocol):
    def __init__(self, packets: asyncio.Queue[PacketRecord]) -> None:
        self._packets = packets

    def datagram_received(self, data: bytes, address: tuple[object, ...]) -> None:
        try:
            records = parse_netflow_v5_datagram(data)
        except ValueError as error:
            logger.warning(
                "Ignoring malformed NetFlow v5 datagram from %s: %s", address, error
            )
            return

        dropped_records = 0
        for record in records:
            try:
                self._packets.put_nowait(record)
            except asyncio.QueueFull:
                dropped_records += 1
        if dropped_records:
            logger.warning(
                "Dropped %d NetFlow v5 records from %s because the queue is full",
                dropped_records,
                address,
            )

    def error_received(self, error: Exception) -> None:
        logger.error("NetFlow v5 UDP listener error: %s", error)


class NetFlowV5Listener:
    """Async iterator over NetFlow v5 records received on a UDP port."""

    DEFAULT_PORT = 2055

    def __init__(
        self,
        listen_address: str = "127.0.0.1",
        port: int = DEFAULT_PORT,
    ) -> None:
        if not listen_address.strip():
            raise ValueError("listen_address must not be blank")
        if not 0 <= port <= 65535:
            raise ValueError("UDP port must be between 0 and 65535")
        self.listen_address = listen_address
        self.port = port
        self.local_address: tuple[object, ...] | None = None

    async def listen(self) -> AsyncIterator[PacketRecord]:
        """Bind the UDP socket and yield records until the iterator is closed."""
        packets: asyncio.Queue[PacketRecord] = asyncio.Queue(maxsize=_QUEUE_SIZE)
        loop = asyncio.get_running_loop()
        transport, _ = await loop.create_datagram_endpoint(
            lambda: _NetFlowV5Protocol(packets),
            local_addr=(self.listen_address, self.port),
        )
        self.local_address = transport.get_extra_info("sockname")
        try:
            while True:
                yield await packets.get()
        finally:
            transport.close()
