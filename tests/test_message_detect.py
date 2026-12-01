"""Tests for the message threat detector engine."""

import pytest

from minimon.message_detect import (
    MAX_MESSAGE_LENGTH,
    MessageAnalysis,
    analyze_message,
    analysis_to_dict,
)


def _analysis(message: str) -> MessageAnalysis:
    return analyze_message(message)


def test_safe_message() -> None:
    analysis = _analysis("Hello, are we still on for lunch tomorrow at noon?")
    assert analysis.status == "SAFE"
    assert analysis.risk_score < 30
    assert analysis.category == "No Threat"
    assert analysis.urls == []


def test_phishing_message() -> None:
    analysis = _analysis(
        "Your account is suspended. Verify your identity by clicking here immediately."
    )
    assert analysis.status in {"SUSPICIOUS", "HIGH RISK"}
    assert analysis.risk_score >= 20
    assert analysis.category != "No Threat"
    assert any("verify" in kw.lower() for kw in analysis.suspicious_keywords)


def test_fake_banking_message() -> None:
    analysis = _analysis(
        "Your bank account has been debited $1,200.00. Click here to verify your account."
    )
    assert analysis.status in {"SUSPICIOUS", "HIGH RISK"}
    assert analysis.risk_score >= 30
    assert "Fake Bank / Payment" in analysis.category or "Phishing" in analysis.category


def test_otp_scam_message() -> None:
    analysis = _analysis(
        "Your OTP is 123456. Never share your one-time password with anyone."
    )
    assert analysis.status in {"SUSPICIOUS", "HIGH RISK"}
    assert analysis.risk_score >= 30
    assert any("otp" in kw.lower() or "password" in kw.lower() for kw in analysis.suspicious_keywords)


def test_suspicious_urls() -> None:
    analysis = _analysis(
        "Claim your prize at http://192.168.1.50/verify-account now!"
    )
    assert analysis.status in {"SUSPICIOUS", "HIGH RISK"}
    assert len(analysis.urls) >= 1
    assert any("192.168.1.50" in u for u in analysis.urls)
    assert any("IP address" in r for r in analysis.reasons)


def test_urgent_threatening_language() -> None:
    analysis = _analysis(
        "URGENT: Act now within 24 hours or your account will be terminated."
    )
    assert analysis.status in {"SUSPICIOUS", "HIGH RISK"}
    assert analysis.risk_score >= 30


def test_empty_input_rejected() -> None:
    with pytest.raises(ValueError, match="must not be empty"):
        analyze_message("")
    with pytest.raises(ValueError, match="must not be empty"):
        analyze_message("   ")


def test_too_long_input_rejected() -> None:
    with pytest.raises(ValueError, match="maximum length"):
        analyze_message("x" * (MAX_MESSAGE_LENGTH + 1))


def test_non_string_input_rejected() -> None:
    with pytest.raises(TypeError):
        analyze_message(None)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        analyze_message(123)  # type: ignore[arg-type]


def test_high_risk_threshold() -> None:
    analysis = _analysis(
        "URGENT: Your bank account is blocked. Wire transfer required immediately. "
        "Send your OTP and password to verify. Click http://evil.xyz/login now."
    )
    assert analysis.status == "HIGH RISK"
    assert analysis.risk_score >= 60


def test_no_false_safe_guarantee() -> None:
    analysis = _analysis("Hello friend")
    assert analysis.status == "SAFE"
    assert "No strong phishing" in analysis.reasons[0] or len(analysis.reasons) > 0


def test_analysis_to_dict_shape() -> None:
    analysis = _analysis("Your account is blocked. Verify your identity here.")
    data = analysis_to_dict(analysis)
    assert set(data.keys()) == {
        "status",
        "risk_score",
        "category",
        "reasons",
        "suspicious_keywords",
        "urls",
        "recommendations",
    }
    assert isinstance(data["risk_score"], int)
    assert 0 <= data["risk_score"] <= 100
    assert isinstance(data["reasons"], list)
    assert isinstance(data["suspicious_keywords"], list)
    assert isinstance(data["urls"], list)
    assert isinstance(data["recommendations"], list)
    assert data["status"] in {"SAFE", "SUSPICIOUS", "HIGH RISK"}
