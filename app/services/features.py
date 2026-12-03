"""Feature definitions, validation, and window aggregation.

The seven conceptual features from the synopsis expand to ten numeric
columns because the protocol-distribution feature is stored as four shares.
"""
from __future__ import annotations

from collections import Counter

FEATURE_COLUMNS = [
    "packets_per_sec",
    "bytes_per_sec",
    "avg_packet_size",
    "syn_ratio",
    "tcp_share",
    "udp_share",
    "icmp_share",
    "http_share",
    "unique_src_ips",
    "unique_dst_ports",
]

CLASSES = [
    "Normal",
    "SYN Flood",
    "UDP Flood",
    "ICMP Flood",
    "HTTP Flood",
    "Legitimate Spike",
]

ATTACK_CLASSES = ["SYN Flood", "UDP Flood", "ICMP Flood", "HTTP Flood"]
BENIGN_CLASSES = ["Normal", "Legitimate Spike"]

_BOUNDS = {
    "packets_per_sec": (0.0, 1_000_000.0),
    "bytes_per_sec": (0.0, 1_000_000_000.0),
    "avg_packet_size": (0.0, 65_535.0),
    "syn_ratio": (0.0, 1.0),
    "tcp_share": (0.0, 1.0),
    "udp_share": (0.0, 1.0),
    "icmp_share": (0.0, 1.0),
    "http_share": (0.0, 1.0),
    "unique_src_ips": (0.0, 1_000_000.0),
    "unique_dst_ports": (0.0, 65_535.0),
}


def clip_features(raw: dict) -> dict:
    """Return a validated feature dict with every column present and clipped."""
    out: dict = {}
    for col in FEATURE_COLUMNS:
        try:
            value = float(raw.get(col, 0.0))
        except (TypeError, ValueError):
            value = 0.0
        if value != value or value in (float("inf"), float("-inf")):
            value = 0.0
        lo, hi = _BOUNDS[col]
        out[col] = min(max(value, lo), hi)
    out["unique_src_ips"] = int(out["unique_src_ips"])
    out["unique_dst_ports"] = int(out["unique_dst_ports"])
    return out


def feature_vector(features: dict) -> list[float]:
    clipped = clip_features(features)
    return [float(clipped[col]) for col in FEATURE_COLUMNS]


def aggregate_packets(records: list[dict], window_seconds: float) -> dict:
    """Aggregate passive packet records into one feature window.

    Each record: {size, protocol ('tcp'|'udp'|'icmp'|'other'), syn (bool),
    src_ip, dst_port, is_http (bool)}. Used only by live capture.
    """
    window_seconds = max(float(window_seconds), 0.1)
    total = len(records)
    if total == 0:
        empty = clip_features({})
        empty.update({"total_packets": 0, "top_src_ips": [], "top_dst_ports": []})
        return empty

    total_bytes = sum(int(r.get("size", 0)) for r in records)
    syn_count = sum(1 for r in records if r.get("syn"))
    tcp = sum(1 for r in records if r.get("protocol") == "tcp")
    udp = sum(1 for r in records if r.get("protocol") == "udp")
    icmp = sum(1 for r in records if r.get("protocol") == "icmp")
    http = sum(1 for r in records if r.get("is_http"))
    src_counter = Counter(str(r.get("src_ip", "unknown")) for r in records)
    port_counter = Counter(int(r.get("dst_port", 0)) for r in records)

    features = clip_features(
        {
            "packets_per_sec": total / window_seconds,
            "bytes_per_sec": total_bytes / window_seconds,
            "avg_packet_size": total_bytes / total,
            "syn_ratio": syn_count / total,
            "tcp_share": tcp / total,
            "udp_share": udp / total,
            "icmp_share": icmp / total,
            "http_share": http / total,
            "unique_src_ips": len(src_counter),
            "unique_dst_ports": len(port_counter),
        }
    )
    features["total_packets"] = total
    features["top_src_ips"] = [
        {"ip": ip, "packets": count} for ip, count in src_counter.most_common(5)
    ]
    features["top_dst_ports"] = [
        {"port": port, "packets": count} for port, count in port_counter.most_common(5)
    ]
    return features
