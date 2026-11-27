"""Generate and replay a synthetic flood with a concise event timeline."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import tempfile
from contextlib import nullcontext
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
GENERATOR = ROOT / "scripts" / "generate_pcap.py"
TARGET = "203.0.113.10"
BASE_TIMESTAMP = 1_700_000_000.0
SYN_COUNT = 4000


def _logged_events(output: str) -> list[dict[str, object]]:
    events: list[dict[str, object]] = []
    for line in output.splitlines():
        marker = "minimon.actions:"
        if marker not in line:
            continue
        message = line.split(marker, 1)[1]
        try:
            payload = json.loads(message)
        except json.JSONDecodeError:
            continue
        event = payload.get("event")
        if isinstance(event, dict):
            events.append(event)
    return events


def _format_elapsed(seconds: float) -> str:
    minutes = int(seconds) // 60
    remaining_seconds = seconds % 60
    return f"{minutes:02d}:{remaining_seconds:04.1f}"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--output-dir",
        type=Path,
        help="directory for generated demo files (defaults to a temporary directory)",
    )
    arguments = parser.parse_args()
    directory = (
        nullcontext(arguments.output_dir)
        if arguments.output_dir is not None
        else tempfile.TemporaryDirectory(prefix="minimon-demo-")
    )
    with directory as output_directory:
        workdir = Path(output_directory)
        workdir.mkdir(parents=True, exist_ok=True)
        pcap_path = workdir / "synthetic-flood.pcap"
        config_path = workdir / "demo.yaml"
        config_path.write_text(
            """\
interface: demo
source: pcap
monitored_networks:
  - 203.0.113.0/24
thresholds:
  packets_per_second_per_host: 100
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

        generated = subprocess.run(
            [
                sys.executable,
                str(GENERATOR),
                "--output",
                str(pcap_path),
                "--syn-count",
                str(SYN_COUNT),
                "--include-recovery",
            ],
            cwd=ROOT,
            check=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        if generated.returncode:
            sys.stderr.write(generated.stdout)
            sys.stderr.write(generated.stderr)
            return generated.returncode

        replay = subprocess.run(
            [
                sys.executable,
                "-m",
                "minimon.cli",
                "run",
                "--config",
                str(config_path),
                "--pcap",
                str(pcap_path),
            ],
            cwd=ROOT,
            check=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        if replay.returncode:
            sys.stderr.write(replay.stdout)
            sys.stderr.write(replay.stderr)
            return replay.returncode

        events = _logged_events(replay.stdout + replay.stderr)
        attacks = [
            event
            for event in events
            if event.get("ip") == TARGET and event.get("type") == "syn_flood"
        ]
        recoveries = [
            event
            for event in events
            if event.get("ip") == TARGET
            and event.get("recovered_attack_type") == "syn_flood"
        ]
        if not attacks or not recoveries:
            sys.stderr.write(replay.stdout)
            sys.stderr.write(replay.stderr)
            sys.stderr.write(
                "Demo replay did not emit both the expected attack and recovery.\n"
            )
            return 1

        attack = attacks[0]
        recovery = recoveries[0]
        attack_time = float(attack["timestamp"]) - BASE_TIMESTAMP
        recovery_time = float(recovery["timestamp"]) - BASE_TIMESTAMP
        rates = attack.get("rates")
        packets_per_second = (
            rates.get("packets_per_second", 0) if isinstance(rates, dict) else 0
        )
        print("Minimon synthetic SYN-flood replay")
        print(f"{_format_elapsed(0)}  NORMAL TRAFFIC    baseline packets in capture")
        print(f"{_format_elapsed(attack_time)}  ATTACK DETECTED   host={TARGET}")
        print(
            f"       ATTACK TYPE      SYN flood (syn_flood) - "
            f"{packets_per_second:.0f} packets/s"
        )
        print(f"{_format_elapsed(recovery_time)}  RECOVERY         host={TARGET}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
