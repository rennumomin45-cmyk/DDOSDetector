from __future__ import annotations

import json
import logging
import subprocess
import sys
from pathlib import Path

import pytest
from typer.testing import CliRunner

from minimon.cli import app

ROOT = Path(__file__).resolve().parents[1]
GENERATOR = ROOT / "scripts" / "generate_synthetic_pcap.py"


def test_synthetic_syn_flood_replay_emits_exactly_one_attack(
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
  packets_per_second_per_host: 10
  megabits_per_second_per_host: 1000
  flows_per_second_per_host: 10000
ban_duration_seconds: 30
actions:
  - name: log
    settings:
      level: warning
""",
        encoding="utf-8",
    )
    pcap_path = tmp_path / "synthetic-syn-flood.pcap"
    subprocess.run(
        [
            sys.executable,
            str(GENERATOR),
            "--output",
            str(pcap_path),
            "--syn-count",
            "4000",
        ],
        check=True,
        cwd=ROOT,
        capture_output=True,
        text=True,
    )

    with caplog.at_level(logging.WARNING, logger="minimon.actions"):
        result = CliRunner().invoke(
            app,
            ["run", "--config", str(config_path), "--pcap", str(pcap_path)],
        )

    assert result.exit_code == 0, result.output
    emitted_events = []
    for record in caplog.records:
        try:
            payload = json.loads(record.getMessage())
        except json.JSONDecodeError:
            continue
        if payload.get("action") == "log":
            emitted_events.append(payload["event"])

    attack_events = [
        event
        for event in emitted_events
        if event.get("type") == "syn_flood" and event.get("ip") == "203.0.113.10"
    ]
    assert len(attack_events) == 1
