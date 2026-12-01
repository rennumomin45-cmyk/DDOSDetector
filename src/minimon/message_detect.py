"""Rule-based suspicious email and message detector.

This module analyzes free-form text (email, SMS, WhatsApp, etc.) for phishing,
scam, spam, and social-engineering indicators. It is intentionally dependency-
free beyond the Python standard library so it works without paid APIs, API keys,
or internet access.

The detector is completely independent of MINIMON's DDoS detection pipeline and
never executes, visits, or fetches any content found in a submitted message.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

# Maximum input length accepted for analysis. Extremely long inputs are rejected
# before any processing to keep memory and CPU usage bounded.
MAX_MESSAGE_LENGTH = 10000

# URL pattern that extracts candidate URLs without visiting them. Only the
# scheme, host, and path/query fragments are captured; nothing is fetched.
_URL_RE = re.compile(
    r"\b(?:https?://|www\.\d+|www\.)[^\s<>()\[\]{}]+",
    re.IGNORECASE,
)

# Token pattern used to split a message into words for keyword matching.
_TOKEN_RE = re.compile(r"[A-Za-z0-9@._-]+")

# Suspicious keywords grouped by threat category. Matching is case-insensitive
# and performed against individual whitespace/punctuation-delimited tokens.
_KEYWORDS: dict[str, list[str]] = {
    "Phishing": [
        "verify your account",
        "verify your identity",
        "account suspended",
        "account blocked",
        "account locked",
        "unusual activity",
        "sign in to confirm",
        "confirm your identity",
        "confirm your account",
        "security alert",
        "unauthorized access",
        "login attempt",
        "password reset",
        "reset your password",
        "update your payment",
        "update account information",
        "billing information",
        "invalid login",
        "unauthorized login",
    ],
    "Fake Bank / Payment": [
        "bank account",
        "wire transfer",
        "direct deposit",
        "paypal",
        "venmo",
        "cash app",
        "zelle",
        "refund",
        "overpayment",
        "failed payment",
        "payment failed",
        "credit card",
        "debit card",
        "invoice",
        "receipt",
        "charge",
        "debited",
        "transaction",
        "statement",
    ],
    "OTP / PIN / Password Theft": [
        "otp",
        "one-time password",
        "verification code",
        "pin",
        "password",
        "passcode",
        "two-factor",
        "2fa",
        "authenticate",
        "authentication code",
        "security code",
        "enter your code",
        "share your code",
        "never share",
        "do not share",
        "login credentials",
        "credentials",
        "username",
    ],
    "Urgent / Threatening Language": [
        "urgent",
        "immediate action",
        "act now",
        "within 24 hours",
        "within 48 hours",
        "expires today",
        "expire",
        "suspended",
        "deactivated",
        "deactivate",
        "close your account",
        "close account",
        "terminated",
        "legal action",
        "lawsuit",
        "arrest",
        "police",
        "irs",
        "tax",
        "fine",
        "penalty",
        "final notice",
        "last warning",
        "immediately",
        "right away",
    ],
    "Fake Lottery / Prize / Reward": [
        "lottery",
        "won",
        "winner",
        "prize",
        "reward",
        "congratulations",
        "claim your prize",
        "claim now",
        "you have been selected",
        "lucky winner",
        "giveaway",
        "free money",
        "cash prize",
        "jackpot",
        "inheritance",
        "unclaimed",
        "refund due",
    ],
    "Impersonation": [
        "microsoft",
        "apple",
        "google",
        "amazon",
        "facebook",
        "meta",
        "netflix",
        "linkedin",
        "dhl",
        "fedex",
        "ups",
        "usps",
        "irs",
        "government",
        "official",
        "support team",
        "customer support",
        "security team",
        "fraud department",
        "billing department",
    ],
    "Suspicious Links / Downloads": [
        "click here",
        "click link",
        "download now",
        "download attachment",
        "open attachment",
        "invoice.pdf",
        "document.zip",
        "file.exe",
        "verify here",
        "login here",
        "sign in here",
        "update here",
        "secure link",
        "safe link",
    ],
    "Spam / Fraudulent Promotion": [
        "make money",
        "earn money",
        "work from home",
        "guaranteed",
        "no risk",
        "risk free",
        "limited time",
        "act fast",
        "exclusive offer",
        "special promotion",
        "discount",
        "cheap",
        "buy now",
        "order now",
        "credit score",
        "loan",
        "debt relief",
        "investment",
        "bitcoin",
        "crypto",
    ],
}

# High-severity individual tokens that push a message toward HIGH RISK on their
# own when present.
_HIGH_RISK_TOKENS = {
    "wire transfer",
    "western union",
    "moneygram",
    "gift card",
    "bitcoin",
    "crypto",
    "password",
    "pin",
    "otp",
    "ssn",
    "social security",
    "bank account",
    "credit card",
}

# URL-related risk indicators (checked on extracted URL strings, never fetched).
_SUSPICIOUS_URL_PATTERNS = [
    r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}",  # raw IP address as host
    r"@.*@",  # multiple @ symbols (userinfo spoofing)
    r"\b(?:secure|account|verify|login|signin|update)\b.*\.(?:xyz|top|club|work|loan|buzz)\b",
    r"\b(?:paypal|apple|microsoft|amazon|google|facebook|netflix|linkedin)\b.*\.(?:xyz|top|club|work|loan|buzz)\b",
    r"\.zip\b",  # executable/archive download
    r"\.exe\b",
    r"\.scr\b",
    r"\.js\b",
]


@dataclass(frozen=True, slots=True)
class MessageAnalysis:
    """Result of analyzing a single message."""

    status: str
    risk_score: int
    category: str
    reasons: list[str]
    suspicious_keywords: list[str]
    urls: list[str]
    recommendations: list[str]


def _normalize(text: str) -> str:
    """Lowercase and collapse whitespace for matching."""
    return re.sub(r"\s+", " ", text or "").strip().lower()


def _extract_urls(text: str) -> list[str]:
    """Extract candidate URLs without visiting or fetching them."""
    seen: list[str] = []
    for match in _URL_RE.findall(text):
        url = match.strip().rstrip(".,;:!?)]}>\"'")
        if url and url not in seen:
            seen.append(url)
    return seen


def _url_risk_flags(urls: list[str]) -> list[str]:
    """Return risk reasons derived from URL shape only."""
    flags: list[str] = []
    for url in urls:
        lowered = url.lower()
        if re.search(r"\d{1,3}(?:\.\d{1,3}){3}", url):
            flags.append(f"URL uses raw IP address: {url}")
            continue
        if lowered.count("@") > 1:
            flags.append(f"URL contains multiple @ symbols (possible spoofing): {url}")
            continue
        for pattern in _SUSPICIOUS_URL_PATTERNS:
            if re.search(pattern, lowered):
                flags.append(f"Suspicious URL pattern: {url}")
                break
    return flags


def _match_keywords(text_lower: str) -> tuple[list[str], list[str]]:
    """Return matched category keywords and the categories they belong to."""
    matched_keywords: list[str] = []
    for category, keywords in _KEYWORDS.items():
        for keyword in keywords:
            if keyword in text_lower:
                matched_keywords.append(keyword)
    # Preserve a stable, deduplicated order.
    deduped: list[str] = []
    seen: set[str] = set()
    for keyword in matched_keywords:
        if keyword not in seen:
            seen.add(keyword)
            deduped.append(keyword)
    return deduped


def _score_message(
    text_lower: str,
    keywords: list[str],
    urls: list[str],
    url_flags: list[str],
) -> int:
    """Compute a 0-100 risk score from rule matches."""
    score = 0

    # Keyword matches contribute up to 40 points total.
    keyword_points = min(len(keywords) * 8, 40)
    score += keyword_points

    # Each URL adds up to 8 points, capped at 24.
    score += min(len(urls) * 8, 24)

    # URL risk flags add up to 20 points.
    score += min(len(url_flags) * 7, 20)

    # High-risk tokens push the score up sharply.
    high_risk_hits = sum(1 for token in _HIGH_RISK_TOKENS if token in text_lower)
    score += min(high_risk_hits * 10, 25)

    return min(score, 100)


def _classify(score: int) -> str:
    """Map a 0-100 score to a SAFE / SUSPICIOUS / HIGH RISK label."""
    if score >= 60:
        return "HIGH RISK"
    if score >= 20:
        return "SUSPICIOUS"
    return "SAFE"


def _category_for(keywords: list[str], urls: list[str], text_lower: str) -> str:
    """Pick the most relevant threat category from matched keywords."""
    category_counts: dict[str, int] = {}
    for category, category_keywords in _KEYWORDS.items():
        count = sum(1 for kw in category_keywords if kw in text_lower)
        if count:
            category_counts[category] = count
    if not category_counts:
        if urls:
            return "Suspicious Link"
        return "No Threat"
    return max(category_counts, key=category_counts.get)


def _recommendations(status: str, category: str, urls: list[str]) -> list[str]:
    """Build a short list of safety actions."""
    recs: list[str] = []
    if status == "HIGH RISK":
        recs.append("Do not click any links in this message")
        recs.append("Never share passwords, OTPs, or PINs")
        recs.append("Report the message as phishing to your provider")
        recs.append("Contact the organization through its official website")
    elif status == "SUSPICIOUS":
        recs.append("Treat this message with caution")
        recs.append("Avoid clicking links or opening attachments")
        recs.append("Verify the sender through official channels")
    else:
        recs.append("Remain cautious with unsolicited messages")
        recs.append("Do not share personal information unless you initiated contact")
    if urls:
        recs.append("Hover over links to inspect the real destination before clicking")
    if category in {"Phishing", "Fake Bank / Payment"}:
        recs.append("Log in to your accounts only by typing the official URL yourself")
    return recs


def analyze_message(message: str) -> MessageAnalysis:
    """Analyze a message and return a threat classification.

    Parameters
    ----------
    message:
        The free-form text to analyze. Empty or whitespace-only messages raise
        ``ValueError``. Inputs longer than :data:`MAX_MESSAGE_LENGTH` raise
        ``ValueError``.

    Returns
    -------
    MessageAnalysis
        The classification, risk score, category, reasons, keywords, URLs, and
        recommendations.

    Raises
    ------
    ValueError
        If the message is empty or exceeds the maximum length.
    TypeError
        If the message is not a string.
    """
    if not isinstance(message, str):
        raise TypeError("message must be a string")
    if not message.strip():
        raise ValueError("message must not be empty")
    if len(message) > MAX_MESSAGE_LENGTH:
        raise ValueError(
            f"message exceeds maximum length of {MAX_MESSAGE_LENGTH} characters"
        )

    text_lower = _normalize(message)
    urls = _extract_urls(message)
    url_flags = _url_risk_flags(urls)
    keywords = _match_keywords(text_lower)

    score = _score_message(text_lower, keywords, urls, url_flags)
    status = _classify(score)
    category = _category_for(keywords, urls, text_lower)

    reasons: list[str] = []
    if keywords:
        reasons.append(f"Suspicious keywords detected ({len(keywords)})")
    if urls:
        reasons.append(f"{len(urls)} URL(s) found in message")
    if url_flags:
        reasons.extend(url_flags)
    if not reasons:
        reasons.append("No strong phishing or scam indicators detected")

    return MessageAnalysis(
        status=status,
        risk_score=score,
        category=category,
        reasons=reasons,
        suspicious_keywords=keywords,
        urls=urls,
        recommendations=_recommendations(status, category, urls),
    )


def analysis_to_dict(analysis: MessageAnalysis) -> dict[str, Any]:
    """Convert a :class:`MessageAnalysis` to a JSON-friendly dict."""
    return {
        "status": analysis.status,
        "risk_score": analysis.risk_score,
        "category": analysis.category,
        "reasons": analysis.reasons,
        "suspicious_keywords": analysis.suspicious_keywords,
        "urls": analysis.urls,
        "recommendations": analysis.recommendations,
    }
