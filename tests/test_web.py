import asyncio
import json

from fastapi.testclient import TestClient

from minimon.aggregate import TrafficAggregator
from minimon.capture import PacketRecord
from minimon.cli import _evaluate
from minimon.cli import app as cli_app
from minimon.config import ThresholdConfig
from minimon.detect import AttackDetector
from minimon.web.app import create_app
from minimon.web.monitor import DashboardMonitor


class _ConnectedRequest:
    async def is_disconnected(self) -> bool:
        return False


def test_serve_command_is_registered() -> None:
    from typer.testing import CliRunner

    result = CliRunner().invoke(cli_app, ["serve", "--help"])

    assert result.exit_code == 0
    assert "--config" in result.output
    assert "--host" in result.output


def test_sse_endpoint_streams_host_metrics_and_attack_events() -> None:
    app = create_app()
    aggregator = TrafficAggregator(["203.0.113.0/24"])
    for index in range(3):
        aggregator.add_packet(
            PacketRecord(
                timestamp=123.1 + index * 0.1,
                src_ip=f"192.0.2.{index + 1}",
                dst_ip="203.0.113.10",
                protocol="TCP",
                src_port=10000 + index,
                dst_port=443,
                size=100,
                tcp_flags="S",
            )
        )
    detector = AttackDetector(
        ThresholdConfig(
            packets_per_second_per_host=1,
            megabits_per_second_per_host=100,
            flows_per_second_per_host=100,
        ),
        consecutive_breaches=1,
    )

    monitor = DashboardMonitor("unused.yaml", app.state.event_stream)

    _evaluate(aggregator, detector, [], 124.0, on_update=monitor._publish)

    endpoint = next(
        route.endpoint
        for route in app.routes
        if getattr(route, "path", None) == "/api/stream"
    )

    async def read_first_event():
        response = await endpoint(_ConnectedRequest())
        try:
            data_line = await response.body_iterator.__anext__()
        finally:
            await response.body_iterator.aclose()
        return response, data_line

    response, data_line = asyncio.run(read_first_event())

    assert response.headers["content-type"].startswith("text/event-stream")
    update = json.loads(data_line.removeprefix("data: ").strip())
    assert update["type"] == "snapshot"
    assert update["hosts"][0]["ip"] == "203.0.113.10"
    assert update["hosts"][0]["packets_per_second"] == 3.0
    assert update["events"][0]["kind"] == "attack"
    assert update["events"][0]["attack_type"] == "syn_flood"


def test_dashboard_route_serves_static_page() -> None:
    response = TestClient(create_app()).get("/")

    assert response.status_code == 200
    assert 'EventSource("/api/stream")' in response.text


def test_sse_endpoint_replays_recent_events_for_late_subscribers() -> None:
    app = create_app()
    aggregator = TrafficAggregator(["203.0.113.0/24"])
    for index in range(3):
        aggregator.add_packet(
            PacketRecord(
                timestamp=200.1 + index * 0.1,
                src_ip=f"192.0.2.{index + 1}",
                dst_ip="203.0.113.10",
                protocol="TCP",
                src_port=10000 + index,
                dst_port=443,
                size=100,
                tcp_flags="S",
            )
        )
    detector = AttackDetector(
        ThresholdConfig(
            packets_per_second_per_host=1,
            megabits_per_second_per_host=100,
            flows_per_second_per_host=100,
        ),
        consecutive_breaches=1,
    )
    monitor = DashboardMonitor("unused.yaml", app.state.event_stream)

    # Tick 1: triggers attack
    _evaluate(aggregator, detector, [], 201.0, on_update=monitor._publish)
    # Tick 2: traffic expires, triggers recovery
    _evaluate(aggregator, detector, [], 202.5, on_update=monitor._publish)
    # Tick 3: quiet window with no new events
    _evaluate(aggregator, detector, [], 203.5, on_update=monitor._publish)

    endpoint = next(
        route.endpoint
        for route in app.routes
        if getattr(route, "path", None) == "/api/stream"
    )

    async def read_first_event():
        response = await endpoint(_ConnectedRequest())
        try:
            data_line = await response.body_iterator.__anext__()
        finally:
            await response.body_iterator.aclose()
        return data_line

    data_line = asyncio.run(read_first_event())
    update = json.loads(data_line.removeprefix("data: ").strip())
    assert [event["kind"] for event in update["events"]] == ["attack", "recovery"]
    assert all(event["attack_type"] == "syn_flood" for event in update["events"])


def test_sse_endpoint_includes_traffic_sample_history() -> None:
    app = create_app()
    aggregator = TrafficAggregator(["203.0.113.0/24"])
    detector = AttackDetector(
        ThresholdConfig(
            packets_per_second_per_host=10000,
            megabits_per_second_per_host=100,
            flows_per_second_per_host=300,
        ),
        consecutive_breaches=1,
    )
    monitor = DashboardMonitor("unused.yaml", app.state.event_stream)

    # Snapshot 1: one packet in window
    aggregator.add_packet(
        PacketRecord(
            timestamp=300.1,
            src_ip="192.0.2.1",
            dst_ip="203.0.113.10",
            protocol="TCP",
            src_port=10000,
            dst_port=443,
            size=100,
            tcp_flags="S",
        )
    )
    _evaluate(aggregator, detector, [], 301.0, on_update=monitor._publish)

    # Snapshot 2: three packets in window
    aggregator.add_packet(
        PacketRecord(
            timestamp=301.2,
            src_ip="192.0.2.2",
            dst_ip="203.0.113.10",
            protocol="TCP",
            src_port=10001,
            dst_port=443,
            size=100,
            tcp_flags="S",
        )
    )
    aggregator.add_packet(
        PacketRecord(
            timestamp=301.3,
            src_ip="192.0.2.3",
            dst_ip="203.0.113.10",
            protocol="TCP",
            src_port=10002,
            dst_port=443,
            size=100,
            tcp_flags="S",
        )
    )
    _evaluate(aggregator, detector, [], 302.0, on_update=monitor._publish)

    # Snapshot 3: quiet window (traffic expired)
    _evaluate(aggregator, detector, [], 303.0, on_update=monitor._publish)

    endpoint = next(
        route.endpoint
        for route in app.routes
        if getattr(route, "path", None) == "/api/stream"
    )

    async def read_first_event():
        response = await endpoint(_ConnectedRequest())
        try:
            data_line = await response.body_iterator.__anext__()
        finally:
            await response.body_iterator.aclose()
        return data_line

    data_line = asyncio.run(read_first_event())
    update = json.loads(data_line.removeprefix("data: ").strip())

    assert update["type"] == "snapshot"
    assert "samples" in update
    samples = update["samples"]
    assert len(samples) == 3
    assert samples[0]["timestamp"] == 301.0
    assert samples[1]["timestamp"] == 302.0
    assert samples[2]["timestamp"] == 303.0
    assert isinstance(samples[0]["pps"], (int, float))
    assert isinstance(samples[1]["pps"], (int, float))
    assert isinstance(samples[2]["pps"], (int, float))
    assert samples[0]["pps"] > 0
    assert samples[2]["pps"] == 0
    assert len({s["pps"] for s in samples}) >= 2

    # Hosts and attack/recovery events still work as before
    assert isinstance(update["hosts"], list)
    assert isinstance(update["events"], list)


def test_config_and_static_assets_routes(tmp_path) -> None:
    config_file = tmp_path / "test.yaml"
    config_file.write_text(
        """\
interface: demo
source: pcap
monitored_networks:
  - 203.0.113.0/24
thresholds:
  packets_per_second_per_host: 100
  megabits_per_second_per_host: 1000
  flows_per_second_per_host: 10000
  consecutive_breaches: 3
ban_duration_seconds: 30
actions: []
""",
        encoding="utf-8",
    )
    monitor = DashboardMonitor(config_file)
    client = TestClient(create_app(monitor))

    cfg_res = client.get("/api/config")
    assert cfg_res.status_code == 200
    cfg = cfg_res.json()
    assert cfg["configured"] is True
    assert cfg["thresholds"]["packets_per_second_per_host"] == 100
    assert cfg["ml_detector"]["enabled"] is False

    upd_res = client.put(
        "/api/config/thresholds",
        json={
            "packets_per_second_per_host": 250,
            "megabits_per_second_per_host": 500.0,
            "flows_per_second_per_host": 2000,
            "consecutive_breaches": 2,
            "syn_ratio_threshold_per_host": 0.8,
        },
    )
    assert upd_res.status_code == 200
    assert upd_res.json()["thresholds"]["packets_per_second_per_host"] == 250

    bad_res = client.put(
        "/api/config/thresholds",
        json={
            "packets_per_second_per_host": -1,
            "megabits_per_second_per_host": 500.0,
            "flows_per_second_per_host": 2000,
            "consecutive_breaches": 2,
        },
    )
    assert bad_res.status_code == 422

    assert client.get("/static/css/dashboard.css").status_code == 200
    assert client.get("/static/js/app.js").status_code == 200


def test_analyze_message_safe() -> None:
    client = TestClient(create_app())
    response = client.post(
        "/api/analyze-message",
        json={"message": "Hello, are we still on for lunch tomorrow at noon?"},
    )
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "SAFE"
    assert 0 <= data["risk_score"] < 30
    assert data["category"] == "No Threat"
    assert isinstance(data["reasons"], list)
    assert isinstance(data["recommendations"], list)


def test_analyze_message_phishing() -> None:
    client = TestClient(create_app())
    response = client.post(
        "/api/analyze-message",
        json={
            "message": "Your account is suspended. Verify your identity by clicking here immediately."
        },
    )
    assert response.status_code == 200
    data = response.json()
    assert data["status"] in {"SUSPICIOUS", "HIGH RISK"}
    assert data["risk_score"] >= 20
    assert isinstance(data["suspicious_keywords"], list)


def test_analyze_message_fake_banking() -> None:
    client = TestClient(create_app())
    response = client.post(
        "/api/analyze-message",
        json={
            "message": "Your bank account has been debited $1,200.00. Click here to verify your account."
        },
    )
    assert response.status_code == 200
    data = response.json()
    assert data["status"] in {"SUSPICIOUS", "HIGH RISK"}
    assert data["risk_score"] >= 30


def test_analyze_message_otp_scam() -> None:
    client = TestClient(create_app())
    response = client.post(
        "/api/analyze-message",
        json={"message": "Your OTP is 123456. Never share your one-time password."},
    )
    assert response.status_code == 200
    data = response.json()
    assert data["status"] in {"SUSPICIOUS", "HIGH RISK"}
    assert data["risk_score"] >= 30


def test_analyze_message_suspicious_url() -> None:
    client = TestClient(create_app())
    response = client.post(
        "/api/analyze-message",
        json={"message": "Claim your prize at http://192.168.1.50/verify-account now!"},
    )
    assert response.status_code == 200
    data = response.json()
    assert data["status"] in {"SUSPICIOUS", "HIGH RISK"}
    assert len(data["urls"]) >= 1


def test_analyze_message_empty_input() -> None:
    client = TestClient(create_app())
    response = client.post("/api/analyze-message", json={"message": ""})
    assert response.status_code == 400

    response = client.post("/api/analyze-message", json={"message": "   "})
    assert response.status_code == 400


def test_analyze_message_too_long() -> None:
    client = TestClient(create_app())
    response = client.post(
        "/api/analyze-message",
        json={"message": "x" * 10001},
    )
    assert response.status_code == 400


def test_analyze_message_invalid_format() -> None:
    client = TestClient(create_app())
    response = client.post("/api/analyze-message", json={})
    assert response.status_code == 422

    response = client.post("/api/analyze-message", json={"message": 123})
    assert response.status_code == 422

    response = client.post("/api/analyze-message", content=b"not json")
    assert response.status_code == 422
