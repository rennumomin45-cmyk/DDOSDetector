"""Async engine: produce windows, detect, persist, and broadcast."""
from __future__ import annotations

import asyncio
import json
import logging
import time
from datetime import datetime, timezone

from fastapi import WebSocket

from app.core import config
from app.core.database import SessionLocal
from app.models.db_models import Alert, Detection, TrafficWindow
from app.services import alerts as alert_policy
from app.services.capture import LiveCapture
from app.services.detector import Detector
from app.services.features import aggregate_packets, clip_features
from app.services.simulator import Simulator

logger = logging.getLogger(__name__)


def _iso(dt: datetime) -> str:
    return dt.replace(tzinfo=timezone.utc).isoformat()


def window_to_dict(window: TrafficWindow) -> dict:
    return {
        "id": window.id,
        "ts": _iso(window.ts),
        "packets_per_sec": window.packets_per_sec,
        "bytes_per_sec": window.bytes_per_sec,
        "avg_packet_size": window.avg_packet_size,
        "syn_ratio": window.syn_ratio,
        "tcp_share": window.tcp_share,
        "udp_share": window.udp_share,
        "icmp_share": window.icmp_share,
        "http_share": window.http_share,
        "unique_src_ips": window.unique_src_ips,
        "unique_dst_ports": window.unique_dst_ports,
        "total_packets": window.total_packets,
        "top_src_ips": window.top_src_ips,
        "top_dst_ports": window.top_dst_ports,
        "source": window.source,
    }


def alert_to_dict(alert: Alert) -> dict:
    return {
        "id": alert.id,
        "ts": _iso(alert.ts),
        "attack_type": alert.attack_type,
        "severity": alert.severity,
        "status": alert.status,
        "confidence": alert.confidence,
        "pps": alert.pps,
        "top_src_ips": alert.top_src_ips,
        "detection_delay_s": alert.detection_delay_s,
        "precautions": alert.precautions,
        "window_id": alert.window_id,
    }


class Engine:
    def __init__(self) -> None:
        self.simulator = Simulator()
        self.detector = Detector()
        self.capture = LiveCapture()
        self.mode = config.DEFAULT_MODE if config.DEFAULT_MODE in ("simulation", "live", "replay") else "simulation"
        self.window_seconds = min(5.0, max(1.0, config.WINDOW_SECONDS))
        self.consecutive_n = min(10, max(1, config.CONSECUTIVE_N))
        self.interface: str | None = config.CAPTURE_INTERFACE or None
        self.replay_speed = 1.0
        self.replay_rows: list[dict] = []
        self.replay_index = 0
        self.live_notice: str | None = None
        self.total_packets = 0
        self.detected_attacks = 0
        self._detection_delays: list[float] = []
        self.started_at = datetime.now(timezone.utc)
        self.clients: set[WebSocket] = set()
        self.demo_running = False
        self._demo_task: asyncio.Task | None = None
        self._loop_task: asyncio.Task | None = None
        self._loop: asyncio.AbstractEventLoop | None = None
        self._stopped = False

    # -- settings ---------------------------------------------------------
    def apply_settings(self, window_seconds=None, consecutive_n=None, mode=None,
                       interface=None, replay_speed=None) -> None:
        if window_seconds is not None:
            self.window_seconds = float(window_seconds)
        if consecutive_n is not None:
            self.consecutive_n = int(consecutive_n)
        if replay_speed is not None:
            self.replay_speed = float(replay_speed)
        if interface is not None:
            self.interface = interface or None
        if mode is not None and mode != self.mode:
            self.mode = mode
            if mode == "live":
                if not self.capture.start(self.interface):
                    self.live_notice = self.capture.notice
                    self.mode = "simulation"
                else:
                    self.live_notice = None
            else:
                self.capture.stop()
                self.live_notice = None

    def settings_dict(self) -> dict:
        return {
            "window_seconds": self.window_seconds,
            "consecutive_n": self.consecutive_n,
            "mode": self.mode,
            "interface": self.interface,
            "replay_speed": self.replay_speed,
        }

    def status_dict(self) -> dict:
        avg_delay = (
            round(sum(self._detection_delays) / len(self._detection_delays), 3)
            if self._detection_delays else None
        )
        return {
            "mode": self.mode,
            "scenario": self.simulator.scenario,
            "window_seconds": self.window_seconds,
            "consecutive_n": self.consecutive_n,
            "model_loaded": self.detector.model_loaded,
            "model_name": self.detector.model_name,
            "metrics_available": self.detector.metrics is not None,
            "current_state": self.detector.current_state,
            "live_notice": self.live_notice,
            "demo_running": self.demo_running,
            "total_packets": self.total_packets,
            "detected_attacks": self.detected_attacks,
            "avg_detection_delay_s": avg_delay,
            "started_at": self.started_at.isoformat(),
        }

    # -- window sources ---------------------------------------------------
    def _next_window(self) -> dict:
        if self.mode == "live":
            if self.capture.running:
                records = self.capture.drain()
                window = aggregate_packets(records, self.window_seconds)
                window["source"] = "live"
                return window
            self.live_notice = self.capture.notice or "Live capture is not running; using simulation."
            self.mode = "simulation"
        if self.mode == "replay" and self.replay_rows:
            row = self.replay_rows[self.replay_index % len(self.replay_rows)]
            self.replay_index += 1
            features = clip_features(row)
            features.update({
                "total_packets": int(row.get("total_packets", features["packets_per_sec"] * self.window_seconds)),
                "top_src_ips": row.get("top_src_ips", []),
                "top_dst_ports": row.get("top_dst_ports", []),
                "source": "replay",
            })
            return features
        return self.simulator.next_window(self.window_seconds)

    # -- main loop ----------------------------------------------------------
    async def run(self) -> None:
        while not self._stopped:
            started = time.time()
            try:
                await self._tick()
            except Exception:
                logger.exception("Engine tick failed")
            interval = self.window_seconds
            if self.mode == "replay":
                interval = self.window_seconds / max(self.replay_speed, 0.1)
            await asyncio.sleep(max(0.05, interval - (time.time() - started)))

    async def _tick(self) -> None:
        raw = self._next_window()
        features = clip_features(raw)
        result = self.detector.process(
            features, self.consecutive_n, self.simulator.attack_started_at
        )

        now = datetime.now(timezone.utc).replace(tzinfo=None)
        db = SessionLocal()
        try:
            window = TrafficWindow(
                ts=now,
                **{col: features[col] for col in (
                    "packets_per_sec", "bytes_per_sec", "avg_packet_size", "syn_ratio",
                    "tcp_share", "udp_share", "icmp_share", "http_share",
                    "unique_src_ips", "unique_dst_ports")},
                total_packets=int(raw.get("total_packets", 0)),
                top_src_ips_json=json.dumps(raw.get("top_src_ips", [])),
                top_dst_ports_json=json.dumps(raw.get("top_dst_ports", [])),
                source=str(raw.get("source", "simulation")),
            )
            db.add(window)
            db.flush()
            detection = Detection(
                ts=now,
                window_id=window.id,
                predicted_class=result["predicted_class"],
                confidence=result["confidence"],
                state=result["state"],
                streak=result["streak"],
                detection_delay_s=result["detection_delay_s"],
                top_features_json=json.dumps(result["top_features"]),
            )
            db.add(detection)
            alert = None
            if result["alert_severity"] is not None:
                alert = Alert(
                    ts=now,
                    attack_type=result["predicted_class"],
                    severity=result["alert_severity"],
                    status="New",
                    confidence=result["confidence"],
                    pps=features["packets_per_sec"],
                    top_src_ips_json=json.dumps(raw.get("top_src_ips", [])),
                    detection_delay_s=result["detection_delay_s"],
                    precautions_json=json.dumps(alert_policy.precautions_for(result["predicted_class"])),
                    window_id=window.id,
                )
                db.add(alert)
            db.commit()
            db.refresh(window)
            db.refresh(detection)
            if alert is not None:
                db.refresh(alert)
            window_dict = window_to_dict(window)
            alert_dict = alert_to_dict(alert) if alert is not None else None
        finally:
            db.close()

        self.total_packets += int(raw.get("total_packets", 0))
        if alert_dict is not None:
            self.detected_attacks += 1
            if alert_dict["detection_delay_s"] is not None:
                self._detection_delays.append(float(alert_dict["detection_delay_s"]))
            await asyncio.to_thread(alert_policy.notify, alert_dict)

        status = self.status_dict()
        payload = {
            "type": "window",
            "window": window_dict,
            "detection": {
                "predicted_class": result["predicted_class"],
                "confidence": result["confidence"],
                "state": result["state"],
                "streak": result["streak"],
                "detection_delay_s": result["detection_delay_s"],
                "top_features": result["top_features"],
            },
            "alert": alert_dict,
            "status": {
                "current_state": status["current_state"],
                "total_packets": status["total_packets"],
                "detected_attacks": status["detected_attacks"],
                "avg_detection_delay_s": status["avg_detection_delay_s"],
            },
        }
        await self._broadcast(payload)

    async def _broadcast(self, payload: dict) -> None:
        dead = []
        for client in list(self.clients):
            try:
                await client.send_json(payload)
            except Exception:
                dead.append(client)
        for client in dead:
            self.clients.discard(client)

    # -- demo ---------------------------------------------------------------
    async def _demo_script(self) -> None:
        # 90-second scripted story: normal, SYN flood, recovery, UDP flood,
        # legitimate flash crowd (must not be flagged), back to normal.
        phases = [
            ("normal", 15), ("syn", 20), ("normal", 10),
            ("udp", 20), ("spike", 15), ("normal", 10),
        ]
        self.demo_running = True
        try:
            for scenario, seconds in phases:
                self.simulator.set_scenario(scenario)
                await asyncio.sleep(seconds)
        except asyncio.CancelledError:
            pass
        finally:
            self.simulator.set_scenario("normal")
            self.demo_running = False

    def _schedule(self, coro) -> asyncio.Task | None:
        """Schedule a coroutine on the app event loop from any thread.

        Sync FastAPI endpoints run in a threadpool with no running event
        loop, so asyncio.create_task() there raises RuntimeError. Route
        scheduling through the loop captured at engine start instead.
        """
        try:
            return asyncio.get_running_loop().create_task(coro)
        except RuntimeError:
            pass
        loop = self._loop
        if loop is None or loop.is_closed() or not loop.is_running():
            coro.close()
            return None
        return asyncio.run_coroutine_threadsafe(coro, loop)  # type: ignore[return-value]

    def start_demo(self) -> None:
        if self._demo_task and not self._demo_task.done():
            return
        self.demo_running = True
        task = self._schedule(self._demo_script())
        if task is None:
            self.demo_running = False
            logger.warning("Demo requested but no event loop is available yet")
            return
        self._demo_task = task  # type: ignore[assignment]

    def stop_demo(self) -> None:
        task = self._demo_task
        if task is not None and not task.done():
            if isinstance(task, asyncio.Task):
                task.get_loop().call_soon_threadsafe(task.cancel)
            else:
                task.cancel()
        self._demo_task = None
        self.demo_running = False
        self.simulator.set_scenario("normal")

    def start(self) -> None:
        self._loop = asyncio.get_running_loop()
        self._loop_task = asyncio.create_task(self.run())

    def stop(self) -> None:
        self._stopped = True
        self.stop_demo()
        self.capture.stop()
        if self._loop_task and not self._loop_task.done():
            self._loop_task.cancel()


engine = Engine()
