from __future__ import annotations

import json
import logging
import subprocess
from pathlib import Path

import pytest

from minimon.actions import (
    ActionResult,
    FirewallAction,
    LogAction,
    NftablesAction,
    ScriptAction,
    WebhookAction,
)
from minimon.aggregate import HostMetrics
from minimon.detect import AttackEvent


def _event() -> AttackEvent:
    return AttackEvent(
        ip="203.0.113.10",
        type="syn_flood",
        rates=HostMetrics(
            packets_per_second=100,
            megabits_per_second=0.5,
            flows_per_second=20,
            syn_count=90,
            protocol_counts={"TCP": 100},
            unique_source_ips=3,
            source_ips=("192.0.2.10", "192.0.2.11", "198.51.100.20"),
        ),
        timestamp=123.5,
    )


def test_log_action_writes_structured_json(caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.INFO, logger="minimon.actions"):
        result = LogAction().execute(_event())

    record = json.loads(caplog.records[-1].message)
    assert result == ActionResult(dry_run=True, executed=True)
    assert record["action"] == "log"
    assert record["dry_run"] is True
    assert record["event"]["ip"] == "203.0.113.10"
    assert record["event"]["rates"]["packets_per_second"] == 100


def test_script_action_defaults_to_dry_run(tmp_path: Path) -> None:
    action = ScriptAction(tmp_path / "not-created.py")

    result = action.execute(_event())

    assert result == ActionResult(dry_run=True, executed=False)
    assert not (tmp_path / "not-created.py").exists()


def test_script_action_passes_json_argument_without_a_shell(tmp_path: Path) -> None:
    script = tmp_path / "capture_event.py"
    script.write_text(
        "import sys\n"
        "from pathlib import Path\n"
        "Path(__file__).with_suffix('.json').write_text(sys.argv[2], "
        "encoding='utf-8')\n",
        encoding="utf-8",
    )

    result = ScriptAction(script, dry_run=False).execute(_event())

    assert result == ActionResult(dry_run=False, executed=True)
    assert json.loads(script.with_suffix(".json").read_text(encoding="utf-8")) == {
        "ip": "203.0.113.10",
        "type": "syn_flood",
        "rates": {
            "packets_per_second": 100,
            "megabits_per_second": 0.5,
            "flows_per_second": 20,
            "syn_count": 90,
            "protocol_counts": {"TCP": 100},
        },
        "timestamp": 123.5,
    }


def test_webhook_action_posts_json(monkeypatch: pytest.MonkeyPatch) -> None:
    received: dict[str, object] = {}

    class FakeResponse:
        status = 202

        def __enter__(self) -> FakeResponse:
            return self

        def __exit__(self, *args: object) -> None:
            return None

    class FakeOpener:
        def open(self, request: object, timeout: float) -> FakeResponse:
            received["request"] = request
            received["timeout"] = timeout
            return FakeResponse()

    def fake_build_opener(handler: object) -> FakeOpener:
        received["handler"] = handler
        return FakeOpener()

    monkeypatch.setattr(
        "minimon.actions.urllib.request.build_opener",
        fake_build_opener,
    )

    result = WebhookAction("https://example.test/events", dry_run=False).execute(
        _event()
    )

    request = received["request"]
    assert result == ActionResult(dry_run=False, executed=True)
    assert request.method == "POST"
    assert request.get_header("Content-type") == "application/json"
    assert json.loads(request.data)["ip"] == "203.0.113.10"
    assert received["timeout"] == 5.0
    handler = received["handler"]
    assert (
        handler.redirect_request(
            request,
            None,
            302,
            "Found",
            {},
            "https://redirected.example.test/",
        )
        is None
    )


def test_webhook_action_defaults_to_dry_run(monkeypatch: pytest.MonkeyPatch) -> None:
    def unexpected_request(*args: object, **kwargs: object) -> None:
        raise AssertionError("dry-run must not send a webhook")

    monkeypatch.setattr("minimon.actions.urllib.request.urlopen", unexpected_request)

    result = WebhookAction("https://example.test/events").execute(_event())

    assert result == ActionResult(dry_run=True, executed=False)


@pytest.mark.parametrize(
    "url",
    ["ftp://example.test/events", "https:///events", "https://user:pass@example.test"],
)
def test_webhook_action_rejects_invalid_urls(url: str) -> None:
    with pytest.raises(ValueError, match="HTTP\\(S\\) URL"):
        WebhookAction(url)


def test_firewall_action_is_disabled_without_enforce(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def unexpected_command(*args: object, **kwargs: object) -> None:
        raise AssertionError("nftables must not run without enforce=true")

    monkeypatch.setattr("minimon.actions.subprocess.run", unexpected_command)

    result = FirewallAction(ban_duration_seconds=30).execute(_event())

    assert result == ActionResult(dry_run=True, executed=False)


def test_nftables_action_never_blocks_allowlisted_source(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    event = _event()
    event = AttackEvent(
        event.ip,
        event.type,
        HostMetrics(
            packets_per_second=100,
            megabits_per_second=0.5,
            flows_per_second=20,
            syn_count=90,
            source_ips=(
                "192.0.2.10",
                "192.0.2.11",
                "192.0.2.99",
                "198.51.100.20",
            ),
        ),
        event.timestamp,
    )

    def unexpected_command(*args: object, **kwargs: object) -> None:
        raise AssertionError("all source addresses should be allowlisted")

    monkeypatch.setattr("minimon.actions.subprocess.run", unexpected_command)
    action = NftablesAction(
        30,
        enforce=True,
        allowlist=["192.0.2.0/24", "198.51.100.20"],
    )

    result = action.execute(event)

    assert result == ActionResult(dry_run=False, executed=False)


def test_nftables_action_adds_only_non_allowlisted_sources(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    calls: list[tuple[list[str], dict[str, object]]] = []

    def fake_run(args: list[str], **kwargs: object):
        calls.append((args, kwargs))
        if args == ["nft", "list", "table", "inet", "minimon"]:
            return subprocess.CompletedProcess(args, 1, "", "No such file")
        if args == ["nft", "-j", "list", "table", "inet", "minimon"]:
            return subprocess.CompletedProcess(
                args,
                0,
                json.dumps(
                    {
                        "nftables": [
                            {"set": {"name": "blocked4", "elem": []}},
                            {"set": {"name": "blocked6", "elem": []}},
                        ]
                    }
                ),
                "",
            )
        return subprocess.CompletedProcess(args, 0, "", "")

    monkeypatch.setattr("minimon.actions.subprocess.run", fake_run)
    action = NftablesAction(
        45,
        enforce=True,
        allowlist=["192.0.2.0/24", "192.0.2.99"],
        max_rules=2,
    )

    with caplog.at_level(logging.INFO, logger="minimon.actions"):
        result = action.execute(_event())

    assert result == ActionResult(dry_run=False, executed=True)
    commands = [args for args, _ in calls]
    add_command = next(
        args for args in commands if args[:3] == ["nft", "add", "element"]
    )
    assert "198.51.100.20" in add_command
    assert "192.0.2.10" not in add_command
    assert "192.0.2.11" not in add_command
    assert "192.0.2.99" not in add_command
    assert "timeout" in add_command
    assert "45s" in add_command
    assert all(isinstance(args, list) for args in commands)
    assert all(kwargs["shell"] is False for _, kwargs in calls)
    ruleset_script = next(
        kwargs["input"] for args, kwargs in calls if args == ["nft", "-f", "-"]
    )
    assert "192.0.2.0/24" in ruleset_script
    assert "192.0.2.99" in ruleset_script
    assert "ip saddr @allow4 return" in ruleset_script
    assert '"outcome":"allowlisted"' in caplog.text
    assert '"outcome":"rule_added"' in caplog.text
    assert "198.51.100.20" in caplog.text


def test_nftables_action_enforces_total_rule_limit(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    calls: list[list[str]] = []

    def fake_run(args: list[str], **kwargs: object):
        calls.append(args)
        if args == ["nft", "list", "table", "inet", "minimon"]:
            return subprocess.CompletedProcess(args, 1, "", "No such file")
        if args == ["nft", "-j", "list", "table", "inet", "minimon"]:
            return subprocess.CompletedProcess(
                args,
                0,
                json.dumps(
                    {
                        "nftables": [
                            {"set": {"name": "blocked4", "elem": []}},
                            {"set": {"name": "blocked6", "elem": []}},
                        ]
                    }
                ),
                "",
            )
        return subprocess.CompletedProcess(args, 0, "", "")

    monkeypatch.setattr("minimon.actions.subprocess.run", fake_run)
    event = _event()
    event = AttackEvent(
        event.ip,
        event.type,
        HostMetrics(
            packets_per_second=100,
            megabits_per_second=0.5,
            flows_per_second=20,
            syn_count=90,
            source_ips=("198.51.100.20", "198.51.100.21"),
        ),
        event.timestamp,
    )
    action = NftablesAction(30, enforce=True, max_rules=1)

    with caplog.at_level(logging.INFO, logger="minimon.actions"):
        result = action.execute(event)

    add_commands = [args for args in calls if args[:3] == ["nft", "add", "element"]]
    assert result == ActionResult(dry_run=False, executed=True)
    assert len(add_commands) == 1
    assert '"outcome":"rule_limit_reached"' in caplog.text


def test_nftables_action_counts_existing_kernel_rules(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    def fake_run(args: list[str], **kwargs: object):
        if args == ["nft", "list", "table", "inet", "minimon"]:
            return subprocess.CompletedProcess(
                args,
                0,
                "\n".join(
                    (
                        "set allow4",
                        "set allow6",
                        "set blocked4",
                        "set blocked6",
                        "ip saddr @allow4 return",
                        "ip6 saddr @allow6 return",
                        "@blocked4 drop",
                        "@blocked6 drop",
                    )
                ),
                "",
            )
        if args == ["nft", "-j", "list", "table", "inet", "minimon"]:
            return subprocess.CompletedProcess(
                args,
                0,
                json.dumps(
                    {
                        "nftables": [
                            {"set": {"name": "blocked4", "elem": [{}]}},
                            {"set": {"name": "blocked6", "elem": []}},
                        ]
                    }
                ),
                "",
            )
        return subprocess.CompletedProcess(args, 0, "", "")

    monkeypatch.setattr("minimon.actions.subprocess.run", fake_run)
    action = NftablesAction(30, enforce=True, max_rules=1)

    with caplog.at_level(logging.INFO, logger="minimon.actions"):
        result = action.execute(_event())

    assert result == ActionResult(dry_run=False, executed=False)
    assert '"outcome":"rule_limit_reached"' in caplog.text
