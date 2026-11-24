from __future__ import annotations

import asyncio
import socket
import struct

import pytest

from minimon.capture import PacketRecord
from minimon.collectors.netflow import (
    NetFlowV5Listener,
    _NetFlowV5Protocol,
    parse_netflow_v5_datagram,
)


def _netflow_v5_datagram() -> bytes:
    header = struct.pack(
        "!HHIIIIBBH",
        5,
        1,
        10_000,
        1_700_000_010,
        0,
        1,
        0,
        0,
        0,
    )
    flow_record = struct.pack(
        "!4s4s4sHHIIIIHHBBBBHHBBH",
        bytes((192, 0, 2, 10)),
        bytes((203, 0, 113, 10)),
        bytes(4),
        1,
        2,
        9,
        900,
        9_000,
        10_000,
        53_000,
        80,
        2,
        6,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
    )
    return header + flow_record


def test_parse_netflow_v5_datagram_returns_weighted_record() -> None:
    records = parse_netflow_v5_datagram(_netflow_v5_datagram())

    assert records == [
        PacketRecord(
            timestamp=1_700_000_010.0,
            src_ip="192.0.2.10",
            dst_ip="203.0.113.10",
            protocol="TCP",
            src_port=53_000,
            dst_port=80,
            size=100,
            tcp_flags="S",
            packet_count=9,
            byte_count=900,
            syn_count=9,
        )
    ]


@pytest.mark.parametrize(
    "payload",
    [
        b"short",
        struct.pack("!HHIIIIBBH", 4, 0, 0, 0, 0, 0, 0, 0, 0),
        struct.pack("!HHIIIIBBH", 5, 1, 0, 0, 0, 0, 0, 0, 0),
    ],
)
def test_parser_rejects_malformed_datagrams(payload: bytes) -> None:
    with pytest.raises(ValueError):
        parse_netflow_v5_datagram(payload)


def test_full_netflow_queue_logs_once_per_datagram(
    caplog: pytest.LogCaptureFixture,
) -> None:
    datagram = _netflow_v5_datagram()
    header = bytearray(datagram[:24])
    header[2:4] = struct.pack("!H", 2)
    two_record_datagram = bytes(header) + datagram[24:] * 2
    protocol = _NetFlowV5Protocol(asyncio.Queue(maxsize=1))

    protocol.datagram_received(two_record_datagram, ("127.0.0.1", 2055))

    warnings = [
        record
        for record in caplog.records
        if "NetFlow v5 records" in record.getMessage()
    ]
    assert len(warnings) == 1
    assert "Dropped 1" in warnings[0].getMessage()


def test_async_listener_skips_malformed_datagram_and_continues(
    caplog: pytest.LogCaptureFixture,
) -> None:
    async def receive_record() -> PacketRecord:
        listener = NetFlowV5Listener("127.0.0.1", 0)
        records = listener.listen()
        pending = asyncio.create_task(anext(records))
        try:
            for _ in range(100):
                if listener.local_address is not None:
                    break
                await asyncio.sleep(0.01)
            assert listener.local_address is not None
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
                sender.sendto(b"malformed", listener.local_address)
                sender.sendto(_netflow_v5_datagram(), listener.local_address)
            return await asyncio.wait_for(pending, timeout=2)
        finally:
            if not pending.done():
                pending.cancel()
                try:
                    await pending
                except asyncio.CancelledError:
                    pass
            await records.aclose()

    result = asyncio.run(receive_record())

    assert result.dst_ip == "203.0.113.10"
    assert "Ignoring malformed NetFlow v5 datagram" in caplog.text
