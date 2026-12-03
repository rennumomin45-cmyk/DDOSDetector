"""Tests for the detector's consecutive-window confirmation policy.

Policy under test:
- attack prediction with confidence >= 0.6 increments the streak;
- streak >= N (consecutive_n) produces HIGH severity;
- the first attack window (streak < N) produces MEDIUM severity;
- an attack prediction with confidence < 0.6 produces LOW severity;
- a Normal (or Legitimate Spike) prediction resets the streak.

Tests drive the policy through ``app.services.alerts.severity_for`` when it
is exposed and through ``Detector.process`` with a scripted stub model when
the Detector accepts one, so they never need a trained model file.
"""

import importlib

import pytest

from app.services.features import CLASSES, FEATURE_COLUMNS

ATTACK = "SYN Flood"
NORMAL = "Normal"


def _severity_for():
    module = importlib.import_module("app.services.alerts")
    func = getattr(module, "severity_for", None)
    return func if callable(func) else None


def _severity(streak, confidence, consecutive_n=3):
    func = _severity_for()
    assert func is not None, "app.services.alerts.severity_for is not exposed"
    return func(ATTACK, confidence, streak, consecutive_n)


class StubModel:
    """Scripted stand-in for a trained classifier (predict/predict_proba)."""

    def __init__(self, script):
        # script: list of (class_name, confidence) consumed one per call.
        self.script = list(script)
        self.classes_ = list(CLASSES)
        self._index = 0

    def _next(self):
        item = self.script[min(self._index, len(self.script) - 1)]
        self._index += 1
        return item

    def predict(self, rows):
        label, _confidence = self._next()
        return [label for _ in rows]

    def predict_proba(self, rows):
        label, confidence = self._next()
        rest = (1.0 - confidence) / max(len(CLASSES) - 1, 1)
        row = [confidence if name == label else rest for name in CLASSES]
        return [row for _ in rows]


def _make_detector(script, consecutive_n=3):
    """Construct a Detector around the stub model, tolerating bundle shapes."""
    module = importlib.import_module("app.services.detector")
    detector_cls = getattr(module, "Detector")
    stub = StubModel(script)
    bundles = [
        {"model": stub, "classes": list(CLASSES), "feature_columns": list(FEATURE_COLUMNS)},
        {"model": stub},
        stub,
        None,
    ]
    last_error = None
    for bundle in bundles:
        for kwargs in (
            {"model_bundle": bundle, "consecutive_n": consecutive_n},
            {"model": bundle, "consecutive_n": consecutive_n},
            {"consecutive_n": consecutive_n},
        ):
            try:
                detector = detector_cls(**kwargs)
            except TypeError as exc:
                last_error = exc
                continue
            if hasattr(detector, "process"):
                return detector
    raise AssertionError("Could not construct Detector: %r" % (last_error,))


def _process(detector, window):
    result = detector.process(window)
    assert isinstance(result, dict)
    return result


# --- Severity policy (alerts.severity_for) ---

def test_first_attack_window_is_medium():
    assert _severity(streak=1, confidence=0.9, consecutive_n=3) == "MEDIUM"


def test_streak_reaching_n_is_high():
    assert _severity(streak=3, confidence=0.9, consecutive_n=3) == "HIGH"


def test_streak_beyond_n_stays_high():
    assert _severity(streak=7, confidence=0.95, consecutive_n=3) == "HIGH"


def test_low_confidence_attack_is_low():
    assert _severity(streak=1, confidence=0.45, consecutive_n=3) == "LOW"
    assert _severity(streak=3, confidence=0.59, consecutive_n=3) == "LOW"


def test_streak_below_n_is_medium():
    assert _severity(streak=2, confidence=0.8, consecutive_n=3) == "MEDIUM"


def test_confidence_boundary_counts_as_confirmed():
    assert _severity(streak=3, confidence=0.6, consecutive_n=3) == "HIGH"


# --- Detector streak behaviour (scripted stub model) ---

def test_detector_streak_escalates_to_high(syn_flood_window):
    detector = _make_detector([(ATTACK, 0.92)] * 3, consecutive_n=3)
    first = _process(detector, syn_flood_window)
    second = _process(detector, syn_flood_window)
    third = _process(detector, syn_flood_window)
    assert first["predicted_class"] == ATTACK
    assert first["severity"] == "MEDIUM"
    assert second["severity"] == "MEDIUM"
    assert third["severity"] == "HIGH"
    assert third["streak"] >= 3


def test_detector_normal_prediction_resets_streak(syn_flood_window, normal_window):
    script = [(ATTACK, 0.92), (ATTACK, 0.92), (NORMAL, 0.97), (ATTACK, 0.92)]
    detector = _make_detector(script, consecutive_n=3)
    _process(detector, syn_flood_window)
    _process(detector, syn_flood_window)
    reset = _process(detector, normal_window)
    assert reset["predicted_class"] == NORMAL
    assert reset["streak"] == 0
    after = _process(detector, syn_flood_window)
    assert after["streak"] == 1
    assert after["severity"] == "MEDIUM"


def test_detector_low_confidence_attack_is_low(syn_flood_window):
    detector = _make_detector([(ATTACK, 0.4)], consecutive_n=3)
    result = _process(detector, syn_flood_window)
    assert result["predicted_class"] == ATTACK
    assert result["confidence"] == pytest.approx(0.4, abs=0.05)
    assert result["severity"] == "LOW"


def test_detector_result_shape(syn_flood_window):
    detector = _make_detector([(ATTACK, 0.88)], consecutive_n=3)
    result = _process(detector, syn_flood_window)
    for key in ("predicted_class", "confidence", "severity", "streak"):
        assert key in result
    assert result["predicted_class"] in CLASSES
    assert 0.0 <= float(result["confidence"]) <= 1.0
