"""Tests for the shared feature contract in app.services.features.

These tests pin the contract every other component depends on: the exact
10 numeric feature columns (7 grouped features, with protocol distribution
expanded into 4 shares) and the 6 traffic classes.
"""

import importlib

import pytest

from app.services.features import CLASSES, FEATURE_COLUMNS

EXPECTED_FEATURES = [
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

EXPECTED_CLASSES = [
    "Normal",
    "SYN Flood",
    "UDP Flood",
    "ICMP Flood",
    "HTTP Flood",
    "Legitimate Spike",
]

PROTOCOL_SHARES = ["tcp_share", "udp_share", "icmp_share", "http_share"]


def _feature_vector_function():
    """Return the module's dict-to-vector helper, whatever its exact name."""
    module = importlib.import_module("app.services.features")
    for name in ("feature_vector", "build_feature_vector", "vectorize", "to_vector"):
        func = getattr(module, name, None)
        if callable(func):
            return func
    return None


def _vector_from_dict(window):
    """Build a feature vector via the module helper, else via column order."""
    func = _feature_vector_function()
    if func is not None:
        return list(func(window))
    return [float(window[name]) for name in FEATURE_COLUMNS]


def test_feature_columns_exact_and_ordered():
    assert list(FEATURE_COLUMNS) == EXPECTED_FEATURES


def test_feature_columns_are_ten_unique_names():
    assert len(FEATURE_COLUMNS) == 10
    assert len(set(FEATURE_COLUMNS)) == 10
    assert all(isinstance(name, str) and name for name in FEATURE_COLUMNS)


def test_classes_exact():
    assert list(CLASSES) == EXPECTED_CLASSES


def test_classes_include_four_attacks_and_flash_crowd():
    for attack in ("SYN Flood", "UDP Flood", "ICMP Flood", "HTTP Flood"):
        assert attack in CLASSES
    # The flash-crowd class is what teaches the model to avoid false alarms.
    assert "Legitimate Spike" in CLASSES
    assert "Normal" in CLASSES


def test_protocol_distribution_is_grouped_feature_set():
    for share in PROTOCOL_SHARES:
        assert share in FEATURE_COLUMNS


def test_feature_vector_length_and_order(normal_window):
    vector = _vector_from_dict(normal_window)
    assert len(vector) == len(FEATURE_COLUMNS)
    for value, name in zip(vector, FEATURE_COLUMNS):
        assert float(value) == pytest.approx(float(normal_window[name]))


def test_feature_vector_distinguishes_syn_flood(syn_flood_window, normal_window):
    flood = _vector_from_dict(syn_flood_window)
    normal = _vector_from_dict(normal_window)
    syn_index = FEATURE_COLUMNS.index("syn_ratio")
    pps_index = FEATURE_COLUMNS.index("packets_per_sec")
    assert flood[syn_index] > normal[syn_index]
    assert flood[pps_index] > normal[pps_index]


def test_protocol_shares_sum_to_one(normal_window, syn_flood_window):
    for window in (normal_window, syn_flood_window):
        total = sum(float(window[name]) for name in PROTOCOL_SHARES)
        assert total == pytest.approx(1.0, abs=0.02)


def test_window_fixtures_cover_every_feature(normal_window, syn_flood_window):
    for window in (normal_window, syn_flood_window):
        for name in FEATURE_COLUMNS:
            assert name in window
            assert isinstance(window[name], (int, float))
