"""Model loading, prediction, and consecutive-window confirmation logic."""
from __future__ import annotations

import json
import logging
import time
from collections import deque

import joblib
import numpy as np

from app.core.config import METRICS_PATH, MODEL_PATH
from app.services import alerts as alert_policy
from app.services.features import ATTACK_CLASSES, BENIGN_CLASSES, FEATURE_COLUMNS, clip_features

logger = logging.getLogger(__name__)

_DEFAULT_BASELINE = {
    "packets_per_sec": 140.0,
    "bytes_per_sec": 100_000.0,
    "avg_packet_size": 720.0,
    "syn_ratio": 0.05,
    "tcp_share": 0.7,
    "udp_share": 0.2,
    "icmp_share": 0.05,
    "http_share": 0.35,
    "unique_src_ips": 24.0,
    "unique_dst_ports": 16.0,
}


class Detector:
    def __init__(self, model_bundle=None, model=None, consecutive_n: int = 3) -> None:
        self.model_loaded = False
        self.model_name: str | None = None
        self._pipeline = None
        self._labels: list[str] = []
        self._importances: dict[str, float] = {}
        self.metrics: dict | None = None
        self.streak = 0
        self.current_state = "NORMAL"
        self._episode_alerted_high = False
        self._episode_alerted_first = False
        self._episode_attack: str | None = None
        self._baseline_samples: deque[dict] = deque(maxlen=30)
        self.default_consecutive_n = consecutive_n
        bundle = model_bundle if model_bundle is not None else model
        if bundle is not None:
            if isinstance(bundle, dict):
                self._pipeline = bundle.get("pipeline") or bundle.get("model")
                self._labels = list(bundle.get("labels") or bundle.get("classes") or [])
                self.model_name = bundle.get("model_name")
            else:
                self._pipeline = bundle
                self._labels = list(getattr(bundle, "classes_", []) or [])
            self.model_loaded = self._pipeline is not None

    def load(self) -> bool:
        try:
            if MODEL_PATH.exists():
                bundle = joblib.load(MODEL_PATH)
                self._pipeline = bundle["pipeline"]
                self._labels = list(bundle["labels"])
                self.model_name = bundle.get("model_name")
                self.model_loaded = True
            if METRICS_PATH.exists():
                self.metrics = json.loads(METRICS_PATH.read_text(encoding="utf-8"))
                if not self.model_name:
                    self.model_name = self.metrics.get("selected_model")
                self._importances = {
                    item["feature"]: float(item["importance"])
                    for item in self.metrics.get("feature_importances", [])
                }
        except Exception as exc:
            logger.exception("Failed to load model: %s", exc)
            self.model_loaded = False
        return self.model_loaded

    def predict(self, features: dict) -> tuple[str, float]:
        if not self.model_loaded or self._pipeline is None:
            return "Normal", 0.0
        clipped = clip_features(features)
        vector = np.array([[float(clipped[col]) for col in FEATURE_COLUMNS]])
        if hasattr(self._pipeline, "predict_proba"):
            proba = self._pipeline.predict_proba(vector)[0]
            classes = list(self._pipeline.classes_)
            idx = int(np.argmax(proba))
            label = str(classes[idx])
            confidence = float(proba[idx])
        else:
            label = str(self._pipeline.predict(vector)[0])
            confidence = 0.5
        return label, confidence

    def _baseline(self) -> dict:
        if not self._baseline_samples:
            return dict(_DEFAULT_BASELINE)
        return {
            col: float(np.mean([s[col] for s in self._baseline_samples]))
            for col in FEATURE_COLUMNS
        }

    def top_features(self, features: dict, limit: int = 4) -> list[dict]:
        clipped = clip_features(features)
        baseline = self._baseline()
        scored = []
        for col in FEATURE_COLUMNS:
            importance = self._importances.get(col, 1.0 / len(FEATURE_COLUMNS))
            deviation = abs(float(clipped[col]) - baseline[col]) / (abs(baseline[col]) + 1e-6)
            scored.append((col, importance * deviation))
        total = sum(score for _, score in scored) or 1.0
        scored.sort(key=lambda item: item[1], reverse=True)
        return [
            {"feature": col, "contribution": round(score / total, 4)}
            for col, score in scored[:limit]
        ]

    def process(
        self,
        features: dict,
        consecutive_n: int | None = None,
        attack_started_at: float | None = None,
    ) -> dict:
        if consecutive_n is None:
            consecutive_n = self.default_consecutive_n
        """Classify one window and update streak/episode state.

        Returns detection fields plus `alert_severity` when a new alert
        should be created (first attack window of an episode, and again
        on escalation to HIGH).
        """
        label, confidence = self.predict(features)
        is_attack = label in ATTACK_CLASSES

        if is_attack and confidence >= 0.6:
            if self._episode_attack == label:
                self.streak += 1
            else:
                self.streak = 1
                self._episode_attack = label
                self._episode_alerted_first = False
                self._episode_alerted_high = False
        elif is_attack:
            if self._episode_attack != label:
                self._episode_attack = label
                self._episode_alerted_first = False
                self._episode_alerted_high = False
        else:
            self.streak = 0
            self._episode_attack = None
            self._episode_alerted_first = False
            self._episode_alerted_high = False

        severity = alert_policy.severity_for(label, confidence, self.streak, consecutive_n)
        alert_severity: str | None = None
        if is_attack and severity is not None:
            if severity == "HIGH" and not self._episode_alerted_high:
                alert_severity = "HIGH"
                self._episode_alerted_high = True
                self._episode_alerted_first = True
            elif severity in ("MEDIUM", "LOW") and not self._episode_alerted_first:
                alert_severity = severity
                self._episode_alerted_first = True

        if self.streak >= consecutive_n and is_attack:
            state = "UNDER ATTACK"
        elif is_attack:
            state = "SUSPECT"
        else:
            state = "NORMAL"
        self.current_state = state

        detection_delay = None
        if alert_severity is not None and attack_started_at is not None:
            detection_delay = max(0.0, time.time() - attack_started_at)

        if label in BENIGN_CLASSES:
            self._baseline_samples.append(clip_features(features))

        return {
            "predicted_class": label,
            "confidence": round(confidence, 4),
            "state": state,
            "streak": self.streak,
            "detection_delay_s": round(detection_delay, 3) if detection_delay is not None else None,
            "top_features": self.top_features(features),
            "severity": severity,
            "alert_severity": alert_severity,
        }
