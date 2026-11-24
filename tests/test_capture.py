import struct
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path

import pytest
from scapy.layers.inet import IP, TCP
from scapy.layers.inet6 import IPv6, IPv6ExtHdrFragment
from scapy.layers.l2 import Ether
from scapy.packet import Packet, Raw

import minimon.capture as capture
from minimon.capture import (
    LiveSource,
    NetFlowV5Source,
    PacketRecord,
    PcapFileSource,
    SFlowSource,
)

ROOT = Path(__file__).resolve().parents[1]
GENERATOR = ROOT / "scripts" / "generate_synthetic_pcap.py"


def test_pcap_source_reads_synthetic_traffic(tmp_path: Path) -> None:
    pcap_path = tmp_path / "synthetic.pcap"
    subprocess.run(
        [
            sys.executable,
            str(GENERATOR),
            "--output",
            str(pcap_path),
            "--syn-count",
            "12",
        ],
        check=True,
        cwd=ROOT,
        capture_output=True,
        text=True,
    )

    records = list(PcapFileSource(pcap_path))
    flood_records = [
        record
        for record in records
        if record.protocol == "TCP"
        and record.dst_port == 80
        and record.tcp_flags == "S"
    ]

    assert len(records) == 17
    assert len(flood_records) == 12
    assert all(record.dst_ip == "203.0.113.10" for record in flood_records)
    assert records[0] == PacketRecord(
        timestamp=1_700_000_000.0,
        src_ip="192.0.2.10",
        dst_ip="203.0.113.10",
        protocol="TCP",
        src_port=54000,
        dst_port=443,
        size=54,
        tcp_flags="S",
    )
    assert any(record.protocol == "UDP" for record in records)
    assert any(record.protocol == "ICMP" for record in records)


def test_live_source_normalizes_sniffed_packets(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    packet = (
        Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
        / IPv6(src="2001:db8::1", dst="2001:db8::2")
        / TCP(sport=1234, dport=80, flags="SA")
    )
    packet.time = 123.5

    class FakeAsyncSniffer:
        def __init__(
            self, *, iface: str, store: bool, prn: Callable[[Packet], None]
        ) -> None:
            assert iface == "test0"
            assert store is False
            self.prn = prn
            self.running = False
            self.exception: Exception | None = None

        def start(self) -> None:
            self.running = True
            self.prn(packet)
            self.running = False

        def join(self) -> None:
            pass

    monkeypatch.setattr(capture, "AsyncSniffer", FakeAsyncSniffer)

    records = list(LiveSource("test0"))

    assert records == [
        PacketRecord(
            timestamp=123.5,
            src_ip="2001:db8::1",
            dst_ip="2001:db8::2",
            protocol="TCP",
            src_port=1234,
            dst_port=80,
            size=len(packet),
            tcp_flags="SA",
        )
    ]


def test_packet_to_record_normalizes_ipv4_fragments() -> None:
    first_fragment = IP(
        src="192.0.2.1",
        dst="203.0.113.10",
        id=123,
        flags="MF",
        proto=6,
    ) / TCP(sport=1234, dport=443, flags="S")
    later_fragment = IP(
        src="192.0.2.1",
        dst="203.0.113.10",
        id=123,
        flags=0,
        frag=1,
        proto=6,
    ) / Raw(load=b"fragment")

    first = capture._packet_to_record(first_fragment)
    later = capture._packet_to_record(later_fragment)

    assert first is not None
    assert later is not None
    assert first.protocol == later.protocol == "TCP"
    assert first.fragment_id == later.fragment_id == 123
    assert later.src_port is None


def test_packet_to_record_reads_ipv6_fragment_protocol() -> None:
    packet = (
        Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
        / IPv6(src="2001:db8::1", dst="2001:db8::2", nh=44)
        / IPv6ExtHdrFragment(nh=6, id=0x1234, offset=1, m=1)
        / Raw(load=b"fragment")
    )

    record = capture._packet_to_record(packet)

    assert record is not None
    assert record.protocol == "TCP"
    assert record.fragment_id == 0x1234


def test_live_source_rejects_blank_interface() -> None:
    with pytest.raises(ValueError, match="interface must not be blank"):
        LiveSource(" ")


def test_live_source_drops_oldest_packet_when_its_queue_is_full(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    packets = []
    for timestamp in (1.0, 2.0):
        packet = (
            Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
            / IP(src="192.0.2.1", dst="203.0.113.10")
            / TCP(sport=1234, dport=443, flags="A")
        )
        packet.time = timestamp
        packets.append(packet)

    class FakeAsyncSniffer:
        running = False
        exception: Exception | None = None

        def __init__(
            self, *, iface: str, store: bool, prn: Callable[[Packet], None]
        ) -> None:
            del iface, store
            self.prn = prn

        def start(self) -> None:
            self.running = True
            for packet in packets:
                self.prn(packet)
            self.running = False

        def stop(self) -> None:
            self.running = False

        def join(self) -> None:
            pass

    monkeypatch.setattr(capture, "_MAX_CAPTURE_QUEUE_SIZE", 1)
    monkeypatch.setattr(capture, "AsyncSniffer", FakeAsyncSniffer)

    with caplog.at_level("WARNING", logger="minimon.capture"):
        records = list(LiveSource("test0"))

    assert len(records) == 1
    assert records[0].timestamp == 2.0
    assert "Dropped 1 live packets" in caplog.text


@pytest.mark.parametrize(
    "source",
    [NetFlowV5Source(), SFlowSource()],
)
def test_udp_collectors_default_to_loopback(
    source: NetFlowV5Source | SFlowSource,
) -> None:
    assert source.listen_address == "127.0.0.1"


def _netflow_v5_datagram() -> bytes:
    header = struct.pack(
        "!HHIIIIBBH",
        5,
        1,
        10000,
        1700000010,
        0,
        1,
        0,
        0,
        0,
    )
    record = struct.pack(
        "!4s4s4sHHIIIIHHBBBBHHBBH",
        bytes([192, 0, 2, 10]),
        bytes([203, 0, 113, 10]),
        bytes(4),
        1,
        2,
        9,
        900,
        9000,
        10000,
        53000,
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
    return header + record


def test_netflow_v5_decodes_flow_record() -> None:
    records = list(NetFlowV5Source()._parse_datagram(_netflow_v5_datagram(), 0.0))

    assert records == [
        PacketRecord(
            timestamp=1700000010.0,
            src_ip="192.0.2.10",
            dst_ip="203.0.113.10",
            protocol="TCP",
            src_port=53000,
            dst_port=80,
            size=100,
            tcp_flags="S",
            packet_count=9,
            byte_count=900,
            syn_count=9,
        )
    ]


def _xdr_u32(value: int) -> bytes:
    return struct.pack("!I", value)


def _xdr_opaque(data: bytes) -> bytes:
    return _xdr_u32(len(data)) + data + bytes((-len(data)) % 4)


def _sflow_v5_datagram() -> bytes:
    packet = (
        Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
        / IP(src="192.0.2.10", dst="203.0.113.10")
        / TCP(sport=53000, dport=80, flags="S")
    )
    packet_bytes = bytes(packet)
    sample_data = b"".join(_xdr_u32(value) for value in (1, 2, 10, 100, 0, 1, 2, 1))
    record_data = (
        b"".join(
            _xdr_u32(value) for value in (1, len(packet_bytes), 0, len(packet_bytes))
        )
        + packet_bytes
        + bytes((-len(packet_bytes)) % 4)
    )
    sample_data += _xdr_u32(1) + _xdr_u32(len(record_data)) + record_data
    header = b"".join(_xdr_u32(value) for value in (5, 1))
    header += bytes([127, 0, 0, 1])
    header += b"".join(_xdr_u32(value) for value in (0, 1, 1000, 1))
    return header + _xdr_u32(1) + _xdr_u32(len(sample_data)) + sample_data


@pytest.mark.parametrize(
    ("source", "payload"),
    [
        (NetFlowV5Source("127.0.0.1", 0), _netflow_v5_datagram()),
        (SFlowSource("127.0.0.1", 0), _sflow_v5_datagram()),
    ],
)
def test_udp_sources_skip_malformed_datagrams_and_continue(
    source: NetFlowV5Source | SFlowSource,
    payload: bytes,
    caplog: pytest.LogCaptureFixture,
) -> None:
    from queue import Queue
    from threading import Thread
    from time import sleep

    received: Queue[PacketRecord | Exception] = Queue()

    def collect() -> None:
        try:
            received.put(next(iter(source)))
        except Exception as error:
            received.put(error)

    worker = Thread(target=collect, daemon=True)
    worker.start()
    try:
        for _ in range(100):
            if source.local_address is not None:
                break
            sleep(0.01)
        assert source.local_address is not None
        sender = capture.socket.socket(
            capture.socket.AF_INET, capture.socket.SOCK_DGRAM
        )
        with sender:
            sender.sendto(b"malformed", ("127.0.0.1", source.local_address[1]))
            sender.sendto(payload, ("127.0.0.1", source.local_address[1]))
        result = received.get(timeout=2)
        if isinstance(result, Exception):
            raise result
        assert result.dst_ip == "203.0.113.10"
    finally:
        source.stop()
        worker.join(timeout=2)

    assert "Ignoring malformed" in caplog.text


def test_sflow_v5_decodes_sampled_packet() -> None:
    records = list(SFlowSource()._parse_datagram(_sflow_v5_datagram(), 123.0))

    assert records == [
        PacketRecord(
            timestamp=123.0,
            src_ip="192.0.2.10",
            dst_ip="203.0.113.10",
            protocol="TCP",
            src_port=53000,
            dst_port=80,
            size=54,
            tcp_flags="S",
            packet_count=10,
            byte_count=540,
            syn_count=10,
        )
    ]


@pytest.mark.parametrize(
    ("source", "payload"),
    [
        (NetFlowV5Source("127.0.0.1", 0), _netflow_v5_datagram()),
        (SFlowSource("127.0.0.1", 0), _sflow_v5_datagram()),
    ],
)
def test_udp_collectors_receive_datagrams(
    source: NetFlowV5Source | SFlowSource,
    payload: bytes,
) -> None:
    from queue import Queue
    from threading import Thread
    from time import sleep

    received: Queue[PacketRecord | Exception] = Queue()

    def collect() -> None:
        try:
            received.put(next(iter(source)))
        except Exception as error:
            received.put(error)

    worker = Thread(target=collect, daemon=True)
    worker.start()
    try:
        for _ in range(100):
            if source.local_address is not None:
                break
            sleep(0.01)
        assert source.local_address is not None
        sender = capture.socket.socket(
            capture.socket.AF_INET, capture.socket.SOCK_DGRAM
        )
        with sender:
            sender.sendto(payload, ("127.0.0.1", source.local_address[1]))
        result = received.get(timeout=2)
        if isinstance(result, Exception):
            raise result
        assert result.dst_ip == "203.0.113.10"
    finally:
        source.stop()
        worker.join(timeout=2)
