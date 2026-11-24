from __future__ import annotations

from urllib.request import urlopen

from minimon.aggregate import HostMetrics
from minimon.detect import AttackEvent, RecoveryEvent
from minimon.metrics import PrometheusExporter


def _rates(packets: float = 25) -> HostMetrics:
    return HostMetrics(
        packets_per_second=packets,
        megabits_per_second=2.5,
        flows_per_second=4,
        syn_count=10,
        protocol_counts={"TCP": 20, "UDP": 5},
    )


def test_exporter_updates_and_removes_host_gauges() -> None:
    exporter = PrometheusExporter()
    exporter.update_hosts({"203.0.113.10": _rates()})

    output = exporter.registry.collect()
    sample_values = {
        sample.name: (sample.labels, sample.value)
        for metric in output
        for sample in metric.samples
    }

    assert sample_values["minimon_host_pps"] == (
        {"ip": "203.0.113.10"},
        25,
    )
    assert sample_values["minimon_host_mbps"] == (
        {"ip": "203.0.113.10"},
        2.5,
    )

    exporter.update_hosts({})
    remaining_samples = [
        sample
        for metric in exporter.registry.collect()
        for sample in metric.samples
        if sample.labels.get("ip") == "203.0.113.10"
    ]
    assert remaining_samples == []


def test_exporter_limits_host_labels_to_top_twenty() -> None:
    exporter = PrometheusExporter()
    hosts = {f"203.0.113.{host}": _rates(packets=float(host)) for host in range(1, 26)}

    exporter.update_hosts(hosts)

    host_samples = [
        sample
        for metric in exporter.registry.collect()
        for sample in metric.samples
        if sample.name == "minimon_host_pps"
    ]
    assert len(host_samples) == 20
    assert {sample.labels["ip"] for sample in host_samples} == {
        f"203.0.113.{host}" for host in range(6, 26)
    }

    exporter.update_hosts({"192.0.2.1": _rates(packets=100)})
    current_host_samples = [
        sample
        for metric in exporter.registry.collect()
        for sample in metric.samples
        if sample.name == "minimon_host_pps"
    ]
    assert len(current_host_samples) == 1
    assert current_host_samples[0].labels == {"ip": "192.0.2.1"}


def test_exporter_tracks_attack_and_recovery() -> None:
    exporter = PrometheusExporter()
    attack = AttackEvent("203.0.113.10", "syn_flood", _rates(), 100.0)
    recovery = RecoveryEvent("203.0.113.10", _rates(0), 110.0, "syn_flood")

    exporter.record_event(attack)
    exporter.record_event(recovery)

    samples = {
        (sample.name, tuple(sorted(sample.labels.items()))): sample.value
        for metric in exporter.registry.collect()
        for sample in metric.samples
    }
    assert samples[("minimon_attacks_total", (("type", "syn_flood"),))] == 1
    assert samples[("minimon_active_attacks", ())] == 0


def test_exporter_serves_prometheus_scrape() -> None:
    exporter = PrometheusExporter()
    exporter.update_hosts({"203.0.113.10": _rates()})
    exporter.start(port=0)
    try:
        assert exporter.bound_port is not None
        with urlopen(
            f"http://127.0.0.1:{exporter.bound_port}/metrics", timeout=2
        ) as response:
            scrape = response.read().decode("utf-8")
        assert 'minimon_host_pps{ip="203.0.113.10"} 25.0' in scrape
        assert 'minimon_host_mbps{ip="203.0.113.10"} 2.5' in scrape
    finally:
        exporter.stop()
