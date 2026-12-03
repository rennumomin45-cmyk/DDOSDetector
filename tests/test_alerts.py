"""Tests for the alert service: recommended precautions per attack type.

Mitigation in THREAT-PULSE is advisory only. Every attack class must map to
concrete, operator-actionable precautions, and benign classes must not be
presented as attacks needing mitigation.
"""

import importlib

import pytest

from app.services.features import CLASSES

ATTACK_CLASSES = ["SYN Flood", "UDP Flood", "ICMP Flood", "HTTP Flood"]


def _precautions_for(attack_type):
    module = importlib.import_module("app.services.alerts")
    func = getattr(module, "precautions_for", None)
    if callable(func):
        return func(attack_type)
    table = getattr(module, "PRECAUTIONS", None)
    assert table is not None, "alerts module exposes neither precautions_for nor PRECAUTIONS"
    return table.get(attack_type)


def _as_text(precautions):
    if precautions is None:
        return ""
    if isinstance(precautions, str):
        return precautions
    return " ".join(str(item) for item in precautions)


@pytest.mark.parametrize("attack_type", ATTACK_CLASSES)
def test_every_attack_has_precautions(attack_type):
    precautions = _precautions_for(attack_type)
    assert precautions, "no precautions defined for %s" % attack_type
    assert len(_as_text(precautions)) > 20


def test_syn_flood_precautions_mention_syn_cookies():
    text = _as_text(_precautions_for("SYN Flood")).lower()
    assert "syn cookie" in text


def test_syn_flood_precautions_mention_rate_limit_or_backlog():
    text = _as_text(_precautions_for("SYN Flood")).lower()
    assert "rate" in text or "backlog" in text


def test_udp_flood_precautions_mention_filtering_or_rate_limit():
    text = _as_text(_precautions_for("UDP Flood")).lower()
    assert "filter" in text or "rate" in text


def test_icmp_flood_precautions_mention_echo_or_rate_limit():
    text = _as_text(_precautions_for("ICMP Flood")).lower()
    assert "echo" in text or "rate" in text or "icmp" in text


def test_http_flood_precautions_mention_waf_or_rate_limit():
    text = _as_text(_precautions_for("HTTP Flood")).lower()
    assert "waf" in text or "rate" in text or "captcha" in text or "challenge" in text


def test_benign_classes_are_not_treated_as_attacks():
    for benign in ("Normal", "Legitimate Spike"):
        assert benign in CLASSES
        precautions = _precautions_for(benign)
        # Benign traffic needs no mitigation: empty, missing, or an explicit
        # "no action" note are all acceptable; attack advice is not.
        text = _as_text(precautions).lower()
        assert "syn cookie" not in text
        assert "block" not in text


def test_unknown_attack_type_does_not_crash():
    precautions = _precautions_for("Not A Real Attack")
    assert precautions is None or _as_text(precautions) == "" or len(_as_text(precautions)) > 0
