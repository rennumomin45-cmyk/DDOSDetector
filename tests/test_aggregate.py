import ipaddress

import pytest

from minimon.aggregate import HostMetrics, TrafficAggregator
from minimon.capture import PacketRecord


def _record(
    timestamp: float,
    src_ip: str,
    dst_ip: str,
    *,
    src_port: int | None = 12345,
    dst_port: int | None = 443,
    protocol: str = "TCP",
    size: int = 100,
    tcp_flags: str | None = None,
    fragment_id: int | None = None,
) -> PacketRecord:
    return PacketRecord(
        timestamp=timestamp,
        src_ip=src_ip,
        dst_ip=dst_ip,
        protocol=protocol,
        src_port=src_port,
        dst_port=dst_port,
        size=size,
        tcp_flags=tcp_flags,
        fragment_id=fragment_id,
    )


def test_aggregator_calculates_monitored_host_rates_and_unique_flows() -> None:
    aggregator = TrafficAggregator(["203.0.113.0/24"])
    destination = "203.0.113.10"
    aggregator.add_packet(_record(100.01, "192.0.2.1", destination, tcp_flags="S"))
    aggregator.add_packet(
        _record(100.12, "192.0.2.1", destination, tcp_flags="SA", size=150)
    )
    aggregator.add_packet(
        _record(
            100.14,
            "192.0.2.2",
            destination,
            src_port=23456,
            tcp_flags="S",
            size=50,
        )
    )
    aggregator.add_packet(_record(100.16, "192.0.2.1", "198.51.100.10"))

    assert aggregator.get_metrics(now=100.2) == {
        destination: HostMetrics(
            packets_per_second=3.0,
            megabits_per_second=0.0024,
            flows_per_second=2.0,
            syn_count=2,
            protocol_counts={"TCP": 3},
            unique_source_ips=2,
            average_packet_size_bytes=100.0,
            source_ips=("192.0.2.1", "192.0.2.2"),
        )
    }


def test_aggregator_expires_data_outside_the_window() -> None:
    aggregator = TrafficAggregator(["203.0.113.0/24"])
    aggregator.add_packet(_record(20.0, "192.0.2.1", "203.0.113.10"))

    assert "203.0.113.10" in aggregator.get_metrics(now=20.9)
    assert aggregator.get_metrics(now=21.25) == {}


def test_aggregator_accepts_ipv6_network_objects() -> None:
    aggregator = TrafficAggregator([ipaddress.ip_network("2001:db8::/32")])
    aggregator.add_packet(
        _record(
            5.0,
            "2001:db8::2",
            "2001:db8:1::10",
            protocol="UDP",
            src_port=5000,
            dst_port=53,
            tcp_flags=None,
        )
    )

    assert aggregator.get_metrics(now=5.1)["2001:db8:1::10"].packets_per_second == 1


def test_aggregator_counts_fragments_as_one_flow() -> None:
    aggregator = TrafficAggregator(["203.0.113.0/24"])
    aggregator.add_packet(
        _record(
            10.01,
            "192.0.2.1",
            "203.0.113.10",
            src_port=1234,
            dst_port=443,
            fragment_id=42,
        )
    )
    aggregator.add_packet(
        _record(
            10.02,
            "192.0.2.1",
            "203.0.113.10",
            src_port=None,
            dst_port=None,
            fragment_id=42,
        )
    )

    metrics = aggregator.get_metrics(now=10.1)["203.0.113.10"]

    assert metrics.packets_per_second == 2
    assert metrics.flows_per_second == 1


def test_aggregator_bounds_active_host_tracking(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    monkeypatch.setattr(TrafficAggregator, "MAX_TRACKED_HOSTS", 1)
    aggregator = TrafficAggregator(["203.0.113.0/24"])
    aggregator.add_packet(_record(10.01, "192.0.2.1", "203.0.113.10"))

    with caplog.at_level("WARNING", logger="minimon.aggregate"):
        aggregator.add_packet(_record(10.02, "192.0.2.2", "203.0.113.11"))

    assert set(aggregator.get_metrics(now=10.1)) == {"203.0.113.10"}
    assert "tracking limit of 1" in caplog.text


def test_aggregator_bounds_unique_flow_tracking(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    monkeypatch.setattr(TrafficAggregator, "MAX_TRACKED_FLOWS", 1)
    aggregator = TrafficAggregator(["203.0.113.0/24"])
    aggregator.add_packet(_record(10.01, "192.0.2.1", "203.0.113.10", src_port=1000))

    with caplog.at_level("WARNING", logger="minimon.aggregate"):
        aggregator.add_packet(
            _record(10.02, "192.0.2.2", "203.0.113.10", src_port=2000)
        )

    metrics = aggregator.get_metrics(now=10.1)["203.0.113.10"]
    assert metrics.packets_per_second == 2
    assert metrics.flows_per_second == 1
    assert "tracking limit of 1" in caplog.text


def test_aggregator_rejects_backwards_metric_queries() -> None:
    aggregator = TrafficAggregator(["203.0.113.0/24"])
    aggregator.add_packet(_record(10.01, "192.0.2.1", "203.0.113.10"))
    aggregator.get_metrics(now=10.2)

    with pytest.raises(ValueError, match="must not move backwards"):
        aggregator.get_metrics(now=10.1)


def test_aggregator_uses_exported_packet_and_byte_counts() -> None:
    aggregator = TrafficAggregator(["203.0.113.0/24"])
    aggregator.add_packet(
        PacketRecord(
            timestamp=50.0,
            src_ip="192.0.2.1",
            dst_ip="203.0.113.10",
            protocol="UDP",
            src_port=5000,
            dst_port=53,
            size=100,
            tcp_flags=None,
            packet_count=10,
            byte_count=900,
            syn_count=0,
        )
    )

    metrics = aggregator.get_metrics(now=50.1)["203.0.113.10"]

    assert metrics.packets_per_second == 10
    assert metrics.megabits_per_second == 0.0072
    assert metrics.protocol_counts == {"UDP": 10}
    assert metrics.unique_source_ips == 1
    assert metrics.average_packet_size_bytes == 90
    assert metrics.source_ips == ("192.0.2.1",)


@pytest.mark.parametrize(
    "invalid_record",
    [
        PacketRecord(
            timestamp=50.1,
            src_ip="192.0.2.2",
            dst_ip="203.0.113.10",
            protocol="TCP",
            src_port=5000,
            dst_port=443,
            size=100,
            tcp_flags="S",
            syn_count=2,
        ),
        PacketRecord(
            timestamp=50.1,
            src_ip="not-an-ip",
            dst_ip="203.0.113.10",
            protocol="TCP",
            src_port=5000,
            dst_port=443,
            size=100,
            tcp_flags="S",
        ),
    ],
)
def test_invalid_packet_does_not_partially_update_metrics(
    invalid_record: PacketRecord,
) -> None:
    aggregator = TrafficAggregator(["203.0.113.0/24"])
    aggregator.add_packet(
        PacketRecord(
            timestamp=50.0,
            src_ip="192.0.2.1",
            dst_ip="203.0.113.10",
            protocol="TCP",
            src_port=4000,
            dst_port=443,
            size=100,
            tcp_flags="A",
        )
    )
    before = aggregator.get_metrics(now=50.1)

    with pytest.raises(ValueError):
        aggregator.add_packet(invalid_record)

    assert aggregator.get_metrics(now=50.1) == before
