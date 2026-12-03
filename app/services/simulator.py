"""Simulation engine.

Fabricates feature windows only. It never crafts or transmits packets.
Top source IPs and ports are synthetic display data attached to each window.
"""
from __future__ import annotations

import math
import random
import time

from app.services.features import clip_features

SCENARIOS = ["normal", "syn", "udp", "icmp", "http", "spike", "stop"]
ATTACK_SCENARIOS = {"syn", "udp", "icmp", "http"}

_BENIGN_IPS = [f"192.168.1.{n}" for n in range(10, 60)]
_ATTACK_IPS = [f"203.0.113.{n}" for n in range(5, 80)]  # TEST-NET-3 documentation range


class Simulator:
    def __init__(self, seed: int | None = None) -> None:
        self.rng = random.Random(seed)
        self.scenario = "normal"
        self.scenario_started_at = time.time()
        self.attack_started_at: float | None = None
        self.tick = 0

    def set_scenario(self, name: str) -> str:
        name = name.lower()
        if name not in SCENARIOS:
            raise ValueError(f"Unknown scenario: {name}")
        self.scenario = name
        self.scenario_started_at = time.time()
        self.attack_started_at = self.scenario_started_at if name in ATTACK_SCENARIOS else None
        return self.scenario

    def _ramp(self) -> float:
        """0..1 ramp over roughly the first 12 seconds of a scenario."""
        elapsed = time.time() - self.scenario_started_at
        return min(1.0, max(0.15, elapsed / 12.0))

    def _diurnal(self) -> float:
        phase = (self.tick % 240) / 240.0 * 2 * math.pi
        return 1.0 + 0.35 * math.sin(phase)

    def _noise(self, value: float, spread: float = 0.12) -> float:
        return max(0.0, value * self.rng.uniform(1 - spread, 1 + spread))

    def _normal(self) -> dict:
        pps = self._noise(140 * self._diurnal(), 0.2)
        avg = self._noise(720, 0.15)
        return {
            "packets_per_sec": pps,
            "bytes_per_sec": pps * avg,
            "avg_packet_size": avg,
            "syn_ratio": self.rng.uniform(0.02, 0.09),
            "tcp_share": self.rng.uniform(0.62, 0.78),
            "udp_share": self.rng.uniform(0.14, 0.26),
            "icmp_share": self.rng.uniform(0.02, 0.08),
            "http_share": self.rng.uniform(0.25, 0.45),
            "unique_src_ips": int(self._noise(24, 0.3)),
            "unique_dst_ports": int(self._noise(16, 0.3)),
        }

    def _attack(self, kind: str) -> dict:
        ramp = self._ramp()
        base = self._normal()
        if kind == "syn":
            pps = self._noise(3400 * ramp + 200, 0.15)
            avg = self.rng.uniform(52, 84)
            base.update({
                "packets_per_sec": pps, "bytes_per_sec": pps * avg, "avg_packet_size": avg,
                "syn_ratio": self.rng.uniform(0.82, 0.97),
                "tcp_share": self.rng.uniform(0.9, 0.98),
                "udp_share": self.rng.uniform(0.0, 0.05),
                "icmp_share": self.rng.uniform(0.0, 0.03),
                "http_share": self.rng.uniform(0.0, 0.06),
                "unique_src_ips": int(self._noise(420 * ramp + 30, 0.25)),
                "unique_dst_ports": self.rng.randint(1, 3),
            })
        elif kind == "udp":
            pps = self._noise(2700 * ramp + 200, 0.15)
            avg = self.rng.uniform(300, 520)
            base.update({
                "packets_per_sec": pps, "bytes_per_sec": pps * avg, "avg_packet_size": avg,
                "syn_ratio": self.rng.uniform(0.0, 0.05),
                "tcp_share": self.rng.uniform(0.02, 0.1),
                "udp_share": self.rng.uniform(0.82, 0.95),
                "icmp_share": self.rng.uniform(0.0, 0.04),
                "http_share": self.rng.uniform(0.0, 0.03),
                "unique_src_ips": int(self._noise(180 * ramp + 20, 0.25)),
                "unique_dst_ports": self.rng.randint(1, 4),
            })
        elif kind == "icmp":
            pps = self._noise(2200 * ramp + 150, 0.15)
            avg = self.rng.uniform(80, 140)
            base.update({
                "packets_per_sec": pps, "bytes_per_sec": pps * avg, "avg_packet_size": avg,
                "syn_ratio": self.rng.uniform(0.0, 0.04),
                "tcp_share": self.rng.uniform(0.02, 0.08),
                "udp_share": self.rng.uniform(0.0, 0.06),
                "icmp_share": self.rng.uniform(0.84, 0.96),
                "http_share": self.rng.uniform(0.0, 0.02),
                "unique_src_ips": int(self._noise(120 * ramp + 15, 0.25)),
                "unique_dst_ports": self.rng.randint(1, 2),
            })
        elif kind == "http":
            pps = self._noise(1900 * ramp + 150, 0.15)
            avg = self.rng.uniform(650, 950)
            base.update({
                "packets_per_sec": pps, "bytes_per_sec": pps * avg, "avg_packet_size": avg,
                "syn_ratio": self.rng.uniform(0.03, 0.1),
                "tcp_share": self.rng.uniform(0.86, 0.95),
                "udp_share": self.rng.uniform(0.01, 0.06),
                "icmp_share": self.rng.uniform(0.0, 0.03),
                "http_share": self.rng.uniform(0.72, 0.9),
                "unique_src_ips": int(self._noise(90 * ramp + 15, 0.25)),
                "unique_dst_ports": self.rng.randint(1, 2),
            })
        return base

    def _spike(self) -> dict:
        ramp = self._ramp()
        pps = self._noise(2100 * ramp + 200, 0.18)
        avg = self.rng.uniform(780, 1050)
        return {
            "packets_per_sec": pps,
            "bytes_per_sec": pps * avg,
            "avg_packet_size": avg,
            "syn_ratio": self.rng.uniform(0.02, 0.08),
            "tcp_share": self.rng.uniform(0.7, 0.85),
            "udp_share": self.rng.uniform(0.08, 0.2),
            "icmp_share": self.rng.uniform(0.01, 0.05),
            "http_share": self.rng.uniform(0.5, 0.7),
            "unique_src_ips": int(self._noise(340 * ramp + 40, 0.25)),
            "unique_dst_ports": int(self._noise(22, 0.3)),
        }

    def _top_talkers(self, total_packets: int) -> tuple[list, list]:
        attacking = self.scenario in ATTACK_SCENARIOS
        pool = _ATTACK_IPS if attacking else _BENIGN_IPS
        ips = self.rng.sample(pool, k=min(5, len(pool)))
        weights = sorted((self.rng.random() for _ in ips), reverse=True)
        total_w = sum(weights) or 1.0
        share = 0.75 if attacking else 0.45
        top_ips = [
            {"ip": ip, "packets": max(1, int(total_packets * share * w / total_w))}
            for ip, w in zip(ips, weights)
        ]
        if self.scenario == "http":
            ports = [443, 80]
        elif self.scenario == "syn":
            ports = [443, 80, 22]
        elif self.scenario == "udp":
            ports = [53, 123]
        elif self.scenario == "icmp":
            ports = [0]
        else:
            ports = [443, 80, 53, 22, 8080]
        top_ports = [
            {"port": p, "packets": max(1, int(total_packets * (0.6 / (i + 1))))}
            for i, p in enumerate(ports[:5])
        ]
        return top_ips, top_ports

    def next_window(self, window_seconds: float) -> dict:
        self.tick += 1
        if self.scenario in ATTACK_SCENARIOS:
            raw = self._attack(self.scenario)
        elif self.scenario == "spike":
            raw = self._spike()
        elif self.scenario == "stop":
            raw = self._normal()
            raw["packets_per_sec"] *= 0.3
            raw["bytes_per_sec"] *= 0.3
        else:
            raw = self._normal()
        features = clip_features(raw)
        total_packets = int(features["packets_per_sec"] * max(window_seconds, 0.1))
        top_ips, top_ports = self._top_talkers(total_packets)
        features.update({
            "total_packets": total_packets,
            "top_src_ips": top_ips,
            "top_dst_ports": top_ports,
            "source": "simulation",
        })
        return features
