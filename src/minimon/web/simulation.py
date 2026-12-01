"""Safe, local-only attack simulation engine for the MINIMON dashboard.

Generates synthetic :class:`minimon.capture.PacketRecord` objects and feeds
them through the real detection pipeline (aggregator + detector). No actual
network packets are sent -- everything runs in memory on localhost.

Supported scenarios:
  * syn_flood    - TCP SYN packets from multiple sources to one target
  * udp_flood    - UDP packets from multiple sources to one target
  * icmp_flood   - ICMP echo-request packets (ping flood)
  * http_flood   - TCP packets to port 80/443 simulating HTTP request flood

Each scenario runs attack/recovery cycles with configurable intensity and
duration. The detection pipeline is genuinely exercised: synthetic packets
are aggregated and evaluated by :class:`minimon.detect.AttackDetector`.
"""

from __future__ import annotations

import ipaddress
import math
import threading
import time
from dataclasses import dataclass, field
from typing import Any, TYPE_CHECKING

from minimon.aggregate import HostMetrics, TrafficAggregator
from minimon.capture import PacketRecord
from minimon.config import ThresholdConfig
from minimon.detect import AttackDetector, AttackEvent, DetectionEvent, RecoveryEvent
from minimon.web.stream import EventStream

if TYPE_CHECKING:
    from minimon.web.monitor import DashboardMonitor

# Base timestamp for all simulated packets (fixed, far in the past).
_BASE_TIMESTAMP = 1_700_000_000.0

# Default target and source network for simulations.
_DEFAULT_TARGET = "203.0.113.10"
_SOURCE_NETWORK = "198.51.100.0/24"
_MONITORED_NETWORK = "203.0.113.0/24"


@dataclass(slots=True)
class SimulationScenario:
    """Definition of a single attack simulation scenario."""

    name: str
    display_name: str
    attack_type: str
    protocol: str
    dst_port: int | None
    tcp_flags: str | None
    packets_per_second: int
    duration_seconds: int
    recovery_seconds: int
    cycles: int
    source_ip_count: int


# Predefined scenarios. All values are safe defaults for local simulation.
_SCENARIOS: dict[str, SimulationScenario] = {
    "syn_flood": SimulationScenario(
        name="syn_flood",
        display_name="SYN Flood",
        attack_type="syn_flood",
        protocol="TCP",
        dst_port=80,
        tcp_flags="S",
        packets_per_second=250,
        duration_seconds=10,
        recovery_seconds=5,
        cycles=3,
        source_ip_count=20,
    ),
    "udp_flood": SimulationScenario(
        name="udp_flood",
        display_name="UDP Flood",
        attack_type="udp_flood",
        protocol="UDP",
        dst_port=53,
        tcp_flags=None,
        packets_per_second=500,
        duration_seconds=8,
        recovery_seconds=5,
        cycles=3,
        source_ip_count=30,
    ),
    "icmp_flood": SimulationScenario(
        name="icmp_flood",
        display_name="ICMP Flood",
        attack_type="icmp_flood",
        protocol="ICMP",
        dst_port=None,
        tcp_flags=None,
        packets_per_second=300,
        duration_seconds=10,
        recovery_seconds=5,
        cycles=2,
        source_ip_count=25,
    ),
    "http_flood": SimulationScenario(
        name="http_flood",
        display_name="HTTP Flood",
        attack_type="http_flood",
        protocol="TCP",
        dst_port=80,
        tcp_flags="A",
        packets_per_second=400,
        duration_seconds=10,
        recovery_seconds=5,
        cycles=3,
        source_ip_count=15,
    ),
}


def list_scenarios() -> list[dict[str, object]]:
    """Return metadata for all available simulation scenarios."""
    return [
        {
            "name": s.name,
            "display_name": s.display_name,
            "attack_type": s.attack_type,
            "packets_per_second": s.packets_per_second,
            "duration_seconds": s.duration_seconds,
            "recovery_seconds": s.recovery_seconds,
            "cycles": s.cycles,
            "source_ip_count": s.source_ip_count,
        }
        for s in _SCENARIOS.values()
    ]


@dataclass(slots=True)
class SimulationStatus:
    """Current state of the simulation engine."""

    running: bool = False
    scenario: str | None = None
    cycle: int = 0
    total_cycles: int = 0
    phase: str = "idle"  # idle | attack | recovery | complete
    elapsed_seconds: float = 0.0
    packets_sent: int = 0
    attacks_detected: int = 0
    recoveries_detected: int = 0


class SimulationEngine:
    """Run safe, local attack simulations through the detection pipeline."""

    def __init__(self, event_stream: EventStream | None = None) -> None:
        self.event_stream = event_stream or EventStream()
        self._lock = threading.Lock()
        self._thread: threading.Thread | None = None
        self._stop_event = threading.Event()
        self._status = SimulationStatus()

    # ------------------------------------------------------------------ #
    # Public API
    # ------------------------------------------------------------------ #

    @property
    def status(self) -> SimulationStatus:
        with self._lock:
            return SimulationStatus(
                running=self._status.running,
                scenario=self._status.scenario,
                cycle=self._status.cycle,
                total_cycles=self._status.total_cycles,
                phase=self._status.phase,
                elapsed_seconds=self._status.elapsed_seconds,
                packets_sent=self._status.packets_sent,
                attacks_detected=self._status.attacks_detected,
                recoveries_detected=self._status.recoveries_detected,
            )

    def start_scenario(
        self,
        scenario_name: str,
        *,
        packets_per_second: int | None = None,
        duration_seconds: int | None = None,
        recovery_seconds: int | None = None,
        cycles: int | None = None,
        source_ip_count: int | None = None,
    ) -> dict[str, object]:
        """Start a simulation scenario. Returns the resolved scenario config."""
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return {
                    "status": "error",
                    "detail": "A simulation is already running.",
                }

            scenario = _SCENARIOS.get(scenario_name)
            if scenario is None:
                return {
                    "status": "error",
                    "detail": f"Unknown scenario: {scenario_name}",
                }

            pps = (
                packets_per_second
                if packets_per_second is not None
                else scenario.packets_per_second
            )
            dur = (
                duration_seconds
                if duration_seconds is not None
                else scenario.duration_seconds
            )
            rec = (
                recovery_seconds
                if recovery_seconds is not None
                else scenario.recovery_seconds
            )
            cyc = cycles if cycles is not None else scenario.cycles
            src_count = (
                source_ip_count
                if source_ip_count is not None
                else scenario.source_ip_count
            )

            if pps <= 0 or dur <= 0 or rec <= 0 or cyc <= 0 or src_count <= 0:
                return {
                    "status": "error",
                    "detail": "All simulation parameters must be greater than zero.",
                }
            if pps > 10_000:
                return {
                    "status": "error",
                    "detail": "packets_per_second must not exceed 10,000.",
                }
            if dur > 300:
                return {
                    "status": "error",
                    "detail": "duration_seconds must not exceed 300.",
                }
            if cyc > 20:
                return {
                    "status": "error",
                    "detail": "cycles must not exceed 20.",
                }

            self._stop_event.clear()
            self._status = SimulationStatus(
                running=True,
                scenario=scenario_name,
                cycle=0,
                total_cycles=cyc,
                phase="attack",
                elapsed_seconds=0.0,
                packets_sent=0,
                attacks_detected=0,
                recoveries_detected=0,
            )
            self._thread = threading.Thread(
                target=self._run_simulation,
                args=(scenario, pps, dur, rec, cyc, src_count),
                name="minimon-simulation",
                daemon=True,
            )
            self._thread.start()

        return {
            "status": "started",
            "scenario": scenario_name,
            "packets_per_second": pps,
            "duration_seconds": dur,
            "recovery_seconds": rec,
            "cycles": cyc,
            "source_ip_count": src_count,
        }

    def stop(self) -> dict[str, object]:
        """Stop the running simulation."""
        thread: threading.Thread | None = None
        with self._lock:
            if self._thread is None or not self._thread.is_alive():
                self._status = SimulationStatus()
                return {"status": "not_running"}
            self._stop_event.set()
            thread = self._thread

        if thread is not None:
            thread.join(timeout=5)

        with self._lock:
            if thread is not None and thread.is_alive():
                return {
                    "status": "error",
                    "detail": "Simulation did not stop within 5 seconds.",
                }
            self._thread = None
            self._status = SimulationStatus(running=False, phase="idle")
            return {"status": "stopped"}

    def reset(self) -> dict[str, object]:
        """Reset simulation state and clear the event stream history."""
        thread: threading.Thread | None = None
        with self._lock:
            self._stop_event.set()
            if self._thread is not None and self._thread.is_alive():
                thread = self._thread

        if thread is not None:
            thread.join(timeout=5)

        with self._lock:
            self._thread = None
            self._status = SimulationStatus()
            self.event_stream = EventStream()
        return {"status": "reset"}

    # ------------------------------------------------------------------ #
    # Internal simulation loop
    # ------------------------------------------------------------------ #

    def _run_simulation(
        self,
        scenario: SimulationScenario,
        packets_per_second: int,
        duration_seconds: int,
        recovery_seconds: int,
        cycles: int,
        source_ip_count: int,
    ) -> None:
        try:
            source_ips = self._generate_source_ips(source_ip_count)
            aggregator = TrafficAggregator([_MONITORED_NETWORK])
            thresholds = ThresholdConfig(
                packets_per_second_per_host=100,
                megabits_per_second_per_host=1000,
                flows_per_second_per_host=10_000,
                consecutive_breaches=1,
            )
            detector = AttackDetector(thresholds, consecutive_breaches=1)

            total_packets = 0
            total_attacks = 0
            total_recoveries = 0

            for cycle_index in range(cycles):
                if self._stop_event.is_set():
                    break

                # ---- Attack phase ----
                self._set_status(
                    cycle=cycle_index + 1,
                    phase="attack",
                    packets_sent=total_packets,
                    attacks_detected=total_attacks,
                    recoveries_detected=total_recoveries,
                )
                cycle_packets, cycle_attacks, cycle_recoveries = self._run_attack_phase(
                    scenario,
                    source_ips,
                    packets_per_second,
                    duration_seconds,
                    _BASE_TIMESTAMP + (cycle_index * (duration_seconds + recovery_seconds)),
                    aggregator,
                    detector,
                )
                total_packets += cycle_packets
                total_attacks += cycle_attacks
                total_recoveries += cycle_recoveries

                # ---- Recovery phase ----
                if cycle_index < cycles - 1 and not self._stop_event.is_set():
                    self._set_status(
                        cycle=cycle_index + 1,
                        phase="recovery",
                        packets_sent=total_packets,
                        attacks_detected=total_attacks,
                        recoveries_detected=total_recoveries,
                    )
                    rec_attacks, rec_recoveries = self._run_recovery_phase(
                        recovery_seconds,
                        _BASE_TIMESTAMP
                        + (cycle_index * (duration_seconds + recovery_seconds))
                        + duration_seconds,
                        aggregator,
                        detector,
                    )
                    total_attacks += rec_attacks
                    total_recoveries += rec_recoveries
                    # Reset detector state between cycles so each new attack
                    # cycle is detected as a fresh breach, simulating the
                    # network returning to baseline between attack waves.
                    detector._states.clear()

            # Final evaluation with zero traffic to surface any pending recoveries.
            if not self._stop_event.is_set():
                final_ts = _BASE_TIMESTAMP + (
                    cycles * (duration_seconds + recovery_seconds)
                )
                empty_metrics = aggregator.get_metrics(now=final_ts)
                final_events = detector.evaluate(
                    empty_metrics, timestamp=final_ts
                )
                final_recoveries = sum(
                    1 for e in final_events if isinstance(e, RecoveryEvent)
                )
                total_recoveries += final_recoveries
                if final_events:
                    self._publish_update(final_ts, empty_metrics, final_events)

            # Final status.
            self._set_status(
                running=False,
                cycle=cycles,
                phase="complete",
                packets_sent=total_packets,
                attacks_detected=total_attacks,
                recoveries_detected=total_recoveries,
            )
        finally:
            with self._lock:
                self._status.running = False
                self._thread = None

    def _run_attack_phase(
        self,
        scenario: SimulationScenario,
        source_ips: list[str],
        packets_per_second: int,
        duration_seconds: int,
        base_timestamp: float,
        aggregator: TrafficAggregator,
        detector: AttackDetector,
    ) -> tuple[int, int, int]:
        """Generate packets at the specified rate for the attack duration.

        Packets are added at the same integer-second timestamp as the metrics
        query, keeping them inside the aggregator's 1-second sliding window so
        the AttackDetector genuinely sees the breach.

        Returns (packets_sent, attacks_detected, recoveries_detected).
        """
        packets_sent = 0
        total_attacks = 0
        total_recoveries = 0
        ips = source_ips
        ip_index = 0

        for second in range(duration_seconds):
            if self._stop_event.is_set():
                break

            eval_ts = base_timestamp + second

            # Add all packets for this second at the same timestamp.
            for _ in range(packets_per_second):
                if self._stop_event.is_set():
                    break
                src_ip = ips[ip_index % len(ips)]
                ip_index += 1

                aggregator.add_packet(
                    PacketRecord(
                        timestamp=eval_ts,
                        src_ip=src_ip,
                        dst_ip=_DEFAULT_TARGET,
                        protocol=scenario.protocol,
                        src_port=10000 + (ip_index % 60000),
                        dst_port=scenario.dst_port or 0,
                        size=60,
                        tcp_flags=scenario.tcp_flags,
                    )
                )
                packets_sent += 1

            # Evaluate the detection pipeline at this exact second.
            metrics = aggregator.get_metrics(now=eval_ts)
            events: list[DetectionEvent] = detector.evaluate(
                metrics, timestamp=eval_ts
            )

            cycle_attacks = sum(
                1 for e in events if isinstance(e, AttackEvent)
            )
            cycle_recoveries = sum(
                1 for e in events if isinstance(e, RecoveryEvent)
            )
            total_attacks += cycle_attacks
            total_recoveries += cycle_recoveries

            self._publish_update(eval_ts, metrics, events)

            self._set_status(
                packets_sent=packets_sent,
                attacks_detected=total_attacks,
                recoveries_detected=total_recoveries,
            )

            # Small real-time delay so the simulation is observable.
            time.sleep(0.05)

        return packets_sent, total_attacks, total_recoveries

    def _run_recovery_phase(
        self,
        recovery_seconds: int,
        base_timestamp: float,
        aggregator: TrafficAggregator,
        detector: AttackDetector,
    ) -> tuple[int, int]:
        """Evaluate the pipeline during recovery with no new packets.

        Old traffic buckets expire naturally, letting the detector emit
        genuine RecoveryEvent objects.

        Returns (attacks_detected, recoveries_detected).
        """
        total_attacks = 0
        total_recoveries = 0

        for second in range(recovery_seconds):
            if self._stop_event.is_set():
                break

            eval_ts = base_timestamp + second

            metrics = aggregator.get_metrics(now=eval_ts)
            events: list[DetectionEvent] = detector.evaluate(
                metrics, timestamp=eval_ts
            )

            cycle_attacks = sum(
                1 for e in events if isinstance(e, AttackEvent)
            )
            cycle_recoveries = sum(
                1 for e in events if isinstance(e, RecoveryEvent)
            )
            total_attacks += cycle_attacks
            total_recoveries += cycle_recoveries

            self._publish_update(eval_ts, metrics, events)

            self._set_status(
                attacks_detected=total_attacks,
                recoveries_detected=total_recoveries,
            )

            time.sleep(0.05)

        return total_attacks, total_recoveries

    # ------------------------------------------------------------------ #
    # Helpers
    # ------------------------------------------------------------------ #

    @staticmethod
    def _generate_source_ips(count: int) -> list[str]:
        """Generate a list of distinct source IP addresses."""
        network = ipaddress.ip_network(_SOURCE_NETWORK)
        hosts = list(network.hosts())
        return [str(hosts[i % len(hosts)]) for i in range(count)]

    @staticmethod
    def _host_metrics_dict(rates: HostMetrics) -> dict[str, object]:
        return {
            "packets_per_second": rates.packets_per_second,
            "megabits_per_second": rates.megabits_per_second,
            "flows_per_second": rates.flows_per_second,
            "syn_count": rates.syn_count,
            "unique_source_ips": rates.unique_source_ips,
            "protocol_counts": dict(rates.protocol_counts),
            "average_packet_size_bytes": rates.average_packet_size_bytes,
        }

    def _publish_update(
        self,
        timestamp: float,
        metrics: dict[str, HostMetrics],
        events: list[DetectionEvent],
    ) -> None:
        """Publish a dashboard update to the SSE event stream."""
        hosts = [
            {"ip": host, **self._host_metrics_dict(rates)}
            for host, rates in sorted(metrics.items())
        ]
        total_pps = sum(
            float(h.get("packets_per_second", 0) or 0) for h in hosts
        )
        serialized_events = []
        for event in events:
            attack_type = (
                event.type
                if isinstance(event, AttackEvent)
                else event.recovered_attack_type
            )
            serialized_events.append(
                {
                    "kind": "attack"
                    if isinstance(event, AttackEvent)
                    else "recovery",
                    "ip": event.ip,
                    "attack_type": attack_type,
                    "timestamp": event.timestamp,
                    "rates": self._host_metrics_dict(event.rates),
                }
            )
        self.event_stream.publish(
            {
                "type": "snapshot",
                "timestamp": timestamp,
                "hosts": hosts,
                "events": serialized_events,
                "samples": [
                    {"timestamp": timestamp, "pps": total_pps}
                ],
            }
        )

    def _set_status(self, **updates: object) -> None:
        with self._lock:
            for key, value in updates.items():
                if hasattr(self._status, key):
                    setattr(self._status, key, value)
