from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_demo_prints_attack_and_recovery_timeline(tmp_path: Path) -> None:
    result = subprocess.run(
        [sys.executable, "scripts/demo.py", "--output-dir", str(tmp_path)],
        cwd=ROOT,
        check=True,
        capture_output=True,
        text=True,
        encoding="utf-8",
    )

    output = result.stdout
    expected_lines = (
        "NORMAL TRAFFIC",
        "ATTACK DETECTED",
        "ATTACK TYPE      SYN flood (syn_flood)",
        "RECOVERY",
    )
    positions = [output.index(line) for line in expected_lines]

    assert positions == sorted(positions)
    assert "host=203.0.113.10" in output
    assert "packets/s" in output
