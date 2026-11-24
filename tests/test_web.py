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
