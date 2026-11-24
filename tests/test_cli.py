from __future__ import annotations

import asyncio
import logging
import subprocess
import sys
import time
from collections.abc import AsyncIterator
from pathlib import Path
from queue import Queue

import pytest
from rich.console import Console
from scapy.all import wrpcap
from scapy.layers.inet import IP, TCP
from scapy.layers.l2 import Ether
from typer.testing import CliRunner

import minimon.cli as cli
from minimon.actions import NftablesAction
from minimon.aggregate import HostMetrics, TrafficAggregator
from minimon.capture import PacketRecord
from minimon.cli import _build_actions, _render_table, app
from minimon.config import MinimonConfig

runner = CliRunner()


def test_demo_prints_per_second_table_and_exactly_one_attack_event() -> None:
    result = runner.invoke(app, ["demo"])

    assert result.exit_code == 0, result.output
    assert "Second" in result.output
    assert (
        len([line for line in result.output.splitlines() if line.startswith("ATTACK ")])
        == 1
    )
    assert "RECOVERED " in result.output
    assert "SYN FLOOD" in result.output


def test_run_replays_pcap_and_dispatches_configured_action(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    config_path = tmp_path / "config.yaml"
    config_path.write_text(
        """\
interface: test0
monitored_networks:
  - 203.0.113.0/24
thresholds:
  packets_per_second_per_host: 1
  megabits_per_second_per_host: 100
  flows_per_second_per_host: 100
ban_duration_seconds: 30
actions:
  - name: log
    settings:
      level: warning
""",
        encoding="utf-8",
    )

    pcap_path = tmp_path / "traffic.pcap"
    packets = []
    for second in range(4):
        for packet_index in range(3):
            packet = (
                Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
                / IP(src=f"192.0.2.{packet_index + 1}", dst="203.0.113.10")
                / TCP(sport=20000 + second * 3 + packet_index, dport=80, flags="S")
            )
            packet.time = 1_700_000_000 + second + 0.2 + packet_index * 0.1
            packets.append(packet)
    wrpcap(str(pcap_path), packets)

    with caplog.at_level(logging.WARNING, logger="minimon.actions"):
        result = runner.invoke(
            app,
            ["run", "--config", str(config_path), "--pcap", str(pcap_path)],
        )

    assert result.exit_code == 0, result.output
    assert any("syn_flood" in record.message for record in caplog.records)


def test_run_generated_pcap_prints_attack_recovery_and_summary(
    tmp_path: Path,
) -> None:
    pcap_path = tmp_path / "synthetic-flood.pcap"
    generated = subprocess.run(
        [
            sys.executable,
            "scripts/generate_pcap.py",
            "--output",
            str(pcap_path),
        ],
        cwd=Path(__file__).resolve().parents[1],
        check=True,
        capture_output=True,
        text=True,
        encoding="utf-8",
    )
    assert "30-second synthetic capture" in generated.stdout

    config_path = tmp_path / "config.yaml"
    config_path.write_text(
        """\
interface: test0
monitored_networks:
  - 203.0.113.0/24
thresholds:
  packets_per_second_per_host: 300
  megabits_per_second_per_host: 100
  flows_per_second_per_host: 10000
  consecutive_breaches: 2
ban_duration_seconds: 30
actions: []
""",
        encoding="utf-8",
    )
    result = runner.invoke(
        app,
        ["run", "--config", str(config_path), "--pcap", str(pcap_path)],
    )

    assert result.exit_code == 0, result.output
    attack_lines = [
        line for line in result.output.splitlines() if line.startswith("ATTACK ")
    ]
    recovery_lines = [
        line for line in result.output.splitlines() if line.startswith("RECOVERED ")
    ]
    assert attack_lines == ["ATTACK t=12.0s host=203.0.113.10 type=syn_flood"]
    assert recovery_lines == ["RECOVERED t=22.0s host=203.0.113.10 type=syn_flood"]
    assert "1 attack detected" in result.output


def test_configured_pcap_source_requires_a_pcap_path(tmp_path: Path) -> None:
    config_path = tmp_path / "config.yaml"
    config_path.write_text(
        """\
interface: test0
source: pcap
monitored_networks: []
thresholds:
  packets_per_second_per_host: 100
  megabits_per_second_per_host: 100
  flows_per_second_per_host: 100
ban_duration_seconds: 30
actions: []
""",
        encoding="utf-8",
    )

    result = runner.invoke(app, ["run", "--config", str(config_path)])

    assert result.exit_code == 2
    assert "--pcap is required" in result.output


def test_configured_netflow_source_uses_default_port(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    config_path = tmp_path / "config.yaml"
    config_path.write_text(
        """\
interface: test0
source: netflow
monitored_networks: []
thresholds:
  packets_per_second_per_host: 100
  megabits_per_second_per_host: 100
  flows_per_second_per_host: 100
ban_duration_seconds: 30
actions: []
""",
        encoding="utf-8",
    )
    listeners: list[tuple[str, int]] = []
    monkeypatch.setattr(
        "minimon.cli._run_netflow",
        lambda source, *args: listeners.append((source.listen_address, source.port)),
    )

    result = runner.invoke(app, ["run", "--config", str(config_path)])

    assert result.exit_code == 0, result.output
    assert listeners == [("127.0.0.1", 2055)]


def test_netflow_bind_address_can_be_explicitly_configured(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    config_path = tmp_path / "config.yaml"
    config_path.write_text(
        """\
interface: test0
source: netflow
monitored_networks: []
thresholds:
  packets_per_second_per_host: 100
  megabits_per_second_per_host: 100
  flows_per_second_per_host: 100
ban_duration_seconds: 30
actions: []
""",
        encoding="utf-8",
    )
    listeners: list[tuple[str, int]] = []
    monkeypatch.setattr(
        "minimon.cli._run_netflow",
        lambda source, *args: listeners.append((source.listen_address, source.port)),
    )

    result = runner.invoke(
        app,
        [
            "run",
            "--config",
            str(config_path),
            "--netflow-address",
            "0.0.0.0",
        ],
    )

    assert result.exit_code == 0, result.output
    assert listeners == [("0.0.0.0", 2055)]


def test_live_capture_processing_queue_is_bounded(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    records = [
        PacketRecord(
            timestamp=float(index),
            src_ip="192.0.2.1",
            dst_ip="203.0.113.10",
            protocol="TCP",
            src_port=1234,
            dst_port=443,
            size=100,
            tcp_flags="A",
        )
        for index in range(4)
    ]
    monkeypatch.setattr(cli, "_CAPTURE_QUEUE_SIZE", 2)

    with caplog.at_level(logging.WARNING, logger="minimon.cli"):
        messages, worker = cli._start_live_capture(records)
        worker.join(timeout=2)

    assert not worker.is_alive()
    assert messages.maxsize == 2
    assert cli._END_OF_CAPTURE in list(messages.queue)
    assert "Dropped" in caplog.text


def test_live_capture_drops_far_future_timestamps(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    messages: Queue[object] = Queue()
    messages.put(
        PacketRecord(
            timestamp=time.time() + 3600,
            src_ip="192.0.2.1",
            dst_ip="203.0.113.10",
            protocol="TCP",
            src_port=1234,
            dst_port=443,
            size=100,
            tcp_flags="S",
        )
    )
    messages.put(cli._END_OF_CAPTURE)

    class FakeWorker:
        joined = False

        def join(self) -> None:
            self.joined = True

    worker = FakeWorker()
    monkeypatch.setattr(
        cli,
        "_start_live_capture",
        lambda _source: (messages, worker),
    )
    evaluations: list[object] = []
    monkeypatch.setattr(cli, "_evaluate", lambda *args: evaluations.append(args))

    with caplog.at_level(logging.WARNING, logger="minimon.cli"):
        cli._run_live(object(), TrafficAggregator(["203.0.113.0/24"]), object(), [])

    assert worker.joined
    assert evaluations == []
    assert "ahead of the local clock" in caplog.text


def test_netflow_drops_far_future_timestamps(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    record = PacketRecord(
        timestamp=time.time() + 3600,
        src_ip="192.0.2.1",
        dst_ip="203.0.113.10",
        protocol="TCP",
        src_port=1234,
        dst_port=443,
        size=100,
        tcp_flags="S",
    )

    class FakeNetFlowSource:
        async def listen(self) -> AsyncIterator[PacketRecord]:
            yield record

    evaluations: list[object] = []
    monkeypatch.setattr(cli, "_evaluate", lambda *args: evaluations.append(args))

    with caplog.at_level(logging.WARNING, logger="minimon.cli"):
        asyncio.run(
            cli._run_netflow_async(
                FakeNetFlowSource(),
                TrafficAggregator(["203.0.113.0/24"]),
                object(),
                [],
                None,
                None,
            )
        )

    assert evaluations == []
    assert "ahead of the local clock" in caplog.text


def test_pcap_replay_skips_long_empty_gaps(monkeypatch: pytest.MonkeyPatch) -> None:
    timestamps: list[float] = []
    records = [
        PacketRecord(
            timestamp=timestamp,
            src_ip="192.0.2.1",
            dst_ip="203.0.113.10",
            protocol="TCP",
            src_port=1234,
            dst_port=443,
            size=100,
            tcp_flags="A",
        )
        for timestamp in (0.1, 10_000_000.1)
    ]
    monkeypatch.setattr(
        cli,
        "_evaluate",
        lambda _aggregator, _detector, _actions, timestamp, *_args: timestamps.append(
            timestamp
        ),
    )

    cli._run_pcap(records, TrafficAggregator(["203.0.113.0/24"]), object(), [])

    assert len(timestamps) <= 5
    assert timestamps[-1] == 10_000_000


def test_nftables_action_receives_configured_ban_duration(tmp_path: Path) -> None:
    config = MinimonConfig.model_validate(
        {
            "interface": "test0",
            "monitored_networks": [],
            "thresholds": {
                "packets_per_second_per_host": 100,
                "megabits_per_second_per_host": 100,
                "flows_per_second_per_host": 100,
            },
            "ban_duration_seconds": 77,
            "actions": [
                {
                    "name": "nftables",
                    "settings": {
                        "enforce": True,
                        "allowlist": ["192.0.2.0/24"],
                        "max_rules": 12,
                    },
                }
            ],
        }
    )

    actions = _build_actions(config, tmp_path)

    assert len(actions) == 1
    action = actions[0]
    assert isinstance(action, NftablesAction)
    assert action.ban_duration_seconds == 77
    assert str(action.allowlist[0]) == "192.0.2.0/24"
    assert action.max_rules == 12
    assert action.enforce is True


def test_top_table_shows_only_top_ten_hosts() -> None:
    metrics = {
        f"203.0.113.{host}": HostMetrics(
            packets_per_second=float(host),
            megabits_per_second=float(host) / 10,
            flows_per_second=float(host),
            syn_count=0,
        )
        for host in range(1, 12)
    }

    table = _render_table(metrics)
    console = Console(record=True, width=100)
    console.print(table)
    rows = [
        line.split("│")[1].strip()
        for line in console.export_text().splitlines()
        if "203.0.113." in line
    ]

    assert len(table.rows) == 10
    assert rows[0] == "203.0.113.11"
    assert rows[-1] == "203.0.113.2"


def test_run_trains_saves_and_loads_ml_model(tmp_path: Path) -> None:
    pytest.importorskip("sklearn")
    pytest.importorskip("joblib")
    config_path = tmp_path / "config.yaml"
    config_path.write_text(
        """\
interface: test0
monitored_networks:
  - 203.0.113.0/24
thresholds:
  packets_per_second_per_host: 10000
  megabits_per_second_per_host: 10000
  flows_per_second_per_host: 10000
ban_duration_seconds: 30
actions: []
""",
        encoding="utf-8",
    )
    baseline_path = tmp_path / "baseline.pcap"
    packets = []
    for timestamp, source in (
        (100.1, "192.0.2.1"),
        (100.2, "192.0.2.2"),
        (101.1, "192.0.2.1"),
        (101.2, "192.0.2.3"),
    ):
        packet = (
            Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
            / IP(src=source, dst="203.0.113.10")
            / TCP(sport=12345, dport=443, flags="A")
        )
        packet.time = timestamp
        packets.append(packet)
    wrpcap(str(baseline_path), packets)
    model_path = tmp_path / "models" / "baseline.joblib"

    trained = runner.invoke(
        app,
        [
            "run",
            "--config",
            str(config_path),
            "--pcap",
            str(baseline_path),
            "--ml-baseline-pcap",
            str(baseline_path),
            "--ml-model",
            str(model_path),
        ],
    )
    assert trained.exit_code == 0, trained.output
    assert model_path.is_file()

    loaded = runner.invoke(
        app,
        [
            "run",
            "--config",
            str(config_path),
            "--pcap",
            str(baseline_path),
            "--ml-model",
            str(model_path),
        ],
    )
    assert loaded.exit_code == 0, loaded.output
