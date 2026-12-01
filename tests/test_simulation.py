"""Tests for the attack simulation engine and API routes."""

import time
import pytest
from fastapi.testclient import TestClient

from minimon.web.app import create_app
from minimon.web.simulation import SimulationEngine, list_scenarios, _SCENARIOS


class _FakeEventStream:
    """Minimal EventStream substitute for testing."""

    def __init__(self) -> None:
        self.published: list[dict] = []

    def subscribe(self):
        return None

    def unsubscribe(self, client) -> None:
        pass

    def publish(self, update: dict) -> None:
        self.published.append(update)


def test_list_scenarios_returns_all_four() -> None:
    scenarios = list_scenarios()
    assert len(scenarios) == 4
    names = {s["name"] for s in scenarios}
    assert names == {"syn_flood", "udp_flood", "icmp_flood", "http_flood"}
    for s in scenarios:
        assert s["packets_per_second"] > 0
        assert s["duration_seconds"] > 0
        assert s["cycles"] > 0


def test_simulation_engine_start_stop() -> None:
    es = _FakeEventStream()
    engine = SimulationEngine(event_stream=es)

    # Start syn_flood
    result = engine.start_scenario("syn_flood")
    assert result["status"] == "started"
    assert result["scenario"] == "syn_flood"

    status = engine.status
    assert status.running is True
    assert status.scenario == "syn_flood"
    assert status.phase == "attack"

    # Stop
    result = engine.stop()
    assert result["status"] == "stopped"
    status = engine.status
    assert status.running is False
    assert status.phase == "idle"


def test_simulation_engine_unknown_scenario() -> None:
    es = _FakeEventStream()
    engine = SimulationEngine(event_stream=es)
    result = engine.start_scenario("nonexistent")
    assert result["status"] == "error"
    assert "Unknown scenario" in result["detail"]


def test_simulation_engine_double_start() -> None:
    es = _FakeEventStream()
    engine = SimulationEngine(event_stream=es)
    engine.start_scenario("syn_flood")
    result = engine.start_scenario("udp_flood")
    assert result["status"] == "error"
    assert "already running" in result["detail"]
    engine.stop()


def test_simulation_engine_invalid_params() -> None:
    es = _FakeEventStream()
    engine = SimulationEngine(event_stream=es)

    result = engine.start_scenario("syn_flood", packets_per_second=0)
    assert result["status"] == "error"
    assert "greater than zero" in result["detail"]

    result = engine.start_scenario("syn_flood", packets_per_second=99999)
    assert result["status"] == "error"
    assert "10,000" in result["detail"]

    result = engine.start_scenario("syn_flood", duration_seconds=999)
    assert result["status"] == "error"
    assert "300" in result["detail"]

    result = engine.start_scenario("syn_flood", cycles=99)
    assert result["status"] == "error"
    assert "20" in result["detail"]


def test_simulation_stop_when_not_running() -> None:
    es = _FakeEventStream()
    engine = SimulationEngine(event_stream=es)
    result = engine.stop()
    assert result["status"] == "not_running"


def test_simulation_reset() -> None:
    es = _FakeEventStream()
    engine = SimulationEngine(event_stream=es)
    engine.start_scenario("syn_flood")
    result = engine.reset()
    assert result["status"] == "reset"
    assert engine.status.running is False


def test_simulation_api_scenarios_route() -> None:
    client = TestClient(create_app())
    res = client.get("/api/simulation/scenarios")
    assert res.status_code == 200
    data = res.json()
    assert len(data["scenarios"]) == 4


def test_simulation_api_status_route() -> None:
    client = TestClient(create_app())
    res = client.get("/api/simulation/status")
    assert res.status_code == 200
    data = res.json()
    assert data["running"] is False
    assert data["phase"] == "idle"


def test_simulation_api_start_route() -> None:
    client = TestClient(create_app())
    res = client.post(
        "/api/simulation/start",
        json={"scenario": "syn_flood"},
    )
    assert res.status_code == 200
    data = res.json()
    assert data["status"] == "started"
    assert data["scenario"] == "syn_flood"


def test_simulation_api_start_invalid_scenario() -> None:
    client = TestClient(create_app())
    res = client.post(
        "/api/simulation/start",
        json={"scenario": "nonexistent"},
    )
    assert res.status_code == 200
    data = res.json()
    assert data["status"] == "error"


def test_simulation_api_stop_route() -> None:
    client = TestClient(create_app())
    res = client.post("/api/simulation/stop")
    assert res.status_code == 200
    data = res.json()
    assert data["status"] == "not_running"


def test_simulation_api_reset_route() -> None:
    client = TestClient(create_app())
    res = client.post("/api/simulation/reset")
    assert res.status_code == 200
    data = res.json()
    assert data["status"] == "reset"


def test_scenario_config_values_safe() -> None:
    """Verify all scenario configs use safe, local-only values."""
    for name, scenario in _SCENARIOS.items():
        assert scenario.packets_per_second <= 1000
        assert scenario.duration_seconds <= 30
        assert scenario.cycles <= 5
        assert scenario.source_ip_count <= 50
        # Target is always a localhost-safe reserved IP
        assert scenario.dst_port is None or scenario.dst_port in {53, 80}


def test_dashboard_routes_serve_html(tmp_path) -> None:
    """Verify all four dashboard routes return HTML."""
    client = TestClient(create_app())

    routes = ["/overview", "/ddos", "/message-analyzer", "/attack-simulation"]
    for route in routes:
        res = client.get(route)
        assert res.status_code == 200, f"{route} returned {res.status_code}"
        assert "text/html" in res.headers.get("content-type", "")


def test_root_route_serves_overview() -> None:
    """Verify the root route serves the overview dashboard."""
    client = TestClient(create_app())
    res = client.get("/")
    assert res.status_code == 200
    assert "text/html" in res.headers.get("content-type", "")


def test_graph_receives_multiple_samples_during_pcap_playback() -> None:
    """Verify that PCAP playback with pacing produces multiple graph samples."""
    from minimon.aggregate import TrafficAggregator
    from minimon.capture import PacketRecord
    from minimon.cli import _evaluate, _run_pcap
    from minimon.config import ThresholdConfig
    from minimon.detect import AttackDetector

    aggregator = TrafficAggregator(["203.0.113.0/24"])
    detector = AttackDetector(
        ThresholdConfig(
            packets_per_second_per_host=10000,
            megabits_per_second_per_host=100,
            flows_per_second_per_host=300,
        ),
        consecutive_breaches=1,
    )

    samples = []

    def on_update(metrics, events, timestamp):
        total_pps = sum(
            float(m.packets_per_second) for m in metrics.values()
        )
        samples.append({"timestamp": timestamp, "pps": total_pps})

    # Create records spanning 5 seconds, one packet per second
    records = [
        PacketRecord(
            timestamp=100.0 + i,
            src_ip="192.0.2.1",
            dst_ip="203.0.113.10",
            protocol="TCP",
            src_port=10000 + i,
            dst_port=443,
            size=100,
            tcp_flags="S",
        )
        for i in range(5)
    ]

    _run_pcap(
        records,
        aggregator,
        detector,
        [],
        on_update=on_update,
        playback_speed=1.0,
    )

    assert len(samples) >= 2, f"Expected 2+ samples, got {len(samples)}"
    assert samples[0]["pps"] > 0
    assert all(isinstance(s["pps"], (int, float)) for s in samples)


def _wait_for_completion(engine: SimulationEngine, timeout: float = 10.0) -> None:
    """Poll the engine status until the simulation completes or times out."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        status = engine.status
        if not status.running:
            return
        time.sleep(0.05)
    raise TimeoutError("Simulation did not complete within timeout")


def test_simulation_syn_flood_generates_real_attack_events() -> None:
    """SYN flood simulation must produce genuine AttackEvent objects via the detector."""
    es = _FakeEventStream()
    engine = SimulationEngine(event_stream=es)

    result = engine.start_scenario(
        "syn_flood",
        packets_per_second=250,
        duration_seconds=3,
        recovery_seconds=2,
        cycles=1,
        source_ip_count=20,
    )
    assert result["status"] == "started"

    _wait_for_completion(engine)

    status = engine.status
    assert status.running is False
    assert status.phase == "complete"
    assert status.attacks_detected > 0, (
        f"Expected attacks_detected > 0, got {status.attacks_detected}"
    )

    # Verify AttackEvent objects were published to the event stream
    attack_events = [
        e
        for u in es.published
        for e in u.get("events", [])
        if e.get("kind") == "attack"
    ]
    assert len(attack_events) > 0, "No attack events published to event stream"
    assert all(e.get("attack_type") == "syn_flood" for e in attack_events)


def test_simulation_udp_flood_generates_real_attack_events() -> None:
    """UDP flood simulation must produce genuine AttackEvent objects."""
    es = _FakeEventStream()
    engine = SimulationEngine(event_stream=es)

    result = engine.start_scenario(
        "udp_flood",
        packets_per_second=500,
        duration_seconds=3,
        recovery_seconds=2,
        cycles=1,
        source_ip_count=30,
    )
    assert result["status"] == "started"

    _wait_for_completion(engine)

    status = engine.status
    assert status.running is False
    assert status.attacks_detected > 0, (
        f"Expected attacks_detected > 0, got {status.attacks_detected}"
    )

    attack_events = [
        e
        for u in es.published
        for e in u.get("events", [])
        if e.get("kind") == "attack"
    ]
    assert len(attack_events) > 0
    assert all(e.get("attack_type") == "udp_flood" for e in attack_events)


def test_simulation_icmp_flood_generates_real_attack_events() -> None:
    """ICMP flood simulation must produce genuine AttackEvent objects."""
    es = _FakeEventStream()
    engine = SimulationEngine(event_stream=es)

    result = engine.start_scenario(
        "icmp_flood",
        packets_per_second=300,
        duration_seconds=3,
        recovery_seconds=2,
        cycles=1,
        source_ip_count=25,
    )
    assert result["status"] == "started"

    _wait_for_completion(engine)

    status = engine.status
    assert status.running is False
    assert status.attacks_detected > 0, (
        f"Expected attacks_detected > 0, got {status.attacks_detected}"
    )

    attack_events = [
        e
        for u in es.published
        for e in u.get("events", [])
        if e.get("kind") == "attack"
    ]
    assert len(attack_events) > 0
    assert all(e.get("attack_type") == "icmp_flood" for e in attack_events)


def test_simulation_generates_recovery_events() -> None:
    """After attack traffic stops, the detector must emit genuine RecoveryEvent objects."""
    es = _FakeEventStream()
    engine = SimulationEngine(event_stream=es)

    result = engine.start_scenario(
        "syn_flood",
        packets_per_second=250,
        duration_seconds=2,
        recovery_seconds=3,
        cycles=1,
        source_ip_count=20,
    )
    assert result["status"] == "started"

    _wait_for_completion(engine)

    status = engine.status
    assert status.running is False

    # Recovery events should be published (either during recovery phase or
    # from the final zero-traffic evaluation).
    recovery_events = [
        u
        for u in es.published
        for e in u.get("events", [])
        if e.get("kind") == "recovery"
    ]
    assert len(recovery_events) > 0, (
        "No recovery events published after attack stopped"
    )


def test_simulation_repeated_cycles() -> None:
    """Multiple attack/recovery cycles should produce multiple attack events."""
    es = _FakeEventStream()
    engine = SimulationEngine(event_stream=es)

    result = engine.start_scenario(
        "syn_flood",
        packets_per_second=250,
        duration_seconds=2,
        recovery_seconds=1,
        cycles=3,
        source_ip_count=20,
    )
    assert result["status"] == "started"

    _wait_for_completion(engine)

    status = engine.status
    assert status.running is False
    assert status.cycle == 3
    assert status.attacks_detected >= 3, (
        f"Expected >= 3 attacks for 3 cycles, got {status.attacks_detected}"
    )


def test_dashboard_routes_serve_html(tmp_path) -> None:
    """Verify all dashboard routes (including /dashboard/*) return HTML."""
    client = TestClient(create_app())

    routes = [
        "/overview",
        "/ddos",
        "/message-analyzer",
        "/attack-simulation",
        "/dashboard",
        "/dashboard/ddos",
        "/dashboard/messages",
        "/dashboard/simulation",
    ]
    for route in routes:
        res = client.get(route)
        assert res.status_code == 200, f"{route} returned {res.status_code}"
        assert "text/html" in res.headers.get("content-type", "")


def test_dashboard_pages_have_correct_titles() -> None:
    """Verify each /dashboard/* page has its own page title."""
    client = TestClient(create_app())

    expected_titles = {
        "/dashboard": "MINIMON | Security Operations Center",
        "/dashboard/ddos": "MINIMON | DDoS Monitoring",
        "/dashboard/messages": "MINIMON | Message Threat Analyzer",
        "/dashboard/simulation": "MINIMON | Attack Simulation Center",
    }

    for route, expected_title in expected_titles.items():
        res = client.get(route)
        assert res.status_code == 200
        html = res.text
        assert f"<title>{expected_title}</title>" in html, (
            f"{route}: expected title {expected_title!r}"
        )
