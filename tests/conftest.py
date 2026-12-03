"""Shared pytest fixtures for THREAT-PULSE.

Environment variables are set BEFORE importing ``app.main`` so the test run
uses a throwaway SQLite database and never starts the background traffic
engine loop. Tests therefore run fast, offline, and without a trained model.
"""

import os
import tempfile

# --- Test environment (must be set before importing the application) ---
_TEST_DIR = tempfile.mkdtemp(prefix="threat_pulse_tests_")
_DB_PATH = os.path.join(_TEST_DIR, "test_threat_pulse.db")

os.environ["DATABASE_URL"] = "sqlite:///" + _DB_PATH.replace("\\", "/")
os.environ["DB_BACKEND"] = "sqlite"
os.environ["THREAT_PULSE_DISABLE_ENGINE"] = "1"
os.environ["THREAT_PULSE_TESTING"] = "1"
os.environ["THREAT_PULSE_DISABLE_AUTOTRAIN"] = "1"
os.environ["JWT_SECRET"] = "test-secret"
os.environ.setdefault("APP_MODE", "simulation")

import pytest
from fastapi.testclient import TestClient

from app.main import app


@pytest.fixture(scope="session")
def client():
    """FastAPI TestClient with application startup/shutdown executed."""
    with TestClient(app) as test_client:
        yield test_client


def _login(client, username, password):
    response = client.post(
        "/api/auth/login",
        json={"username": username, "password": password},
    )
    assert response.status_code == 200, response.text
    return response.json()


@pytest.fixture(scope="session")
def admin_token(client):
    return _login(client, "admin", "Admin@123")["access_token"]


@pytest.fixture(scope="session")
def viewer_token(client):
    return _login(client, "viewer", "Viewer@123")["access_token"]


@pytest.fixture(scope="session")
def admin_headers(admin_token):
    return {"Authorization": "Bearer " + admin_token}


@pytest.fixture(scope="session")
def viewer_headers(viewer_token):
    return {"Authorization": "Bearer " + viewer_token}


@pytest.fixture()
def normal_window():
    """A plausible benign traffic window in the 10-feature contract format."""
    return {
        "packets_per_sec": 420.0,
        "bytes_per_sec": 310000.0,
        "avg_packet_size": 738.0,
        "syn_ratio": 0.04,
        "tcp_share": 0.72,
        "udp_share": 0.18,
        "icmp_share": 0.02,
        "http_share": 0.08,
        "unique_src_ips": 38,
        "unique_dst_ports": 12,
    }


@pytest.fixture()
def syn_flood_window():
    """A plausible SYN-flood traffic window in the 10-feature contract format."""
    return {
        "packets_per_sec": 18000.0,
        "bytes_per_sec": 1152000.0,
        "avg_packet_size": 64.0,
        "syn_ratio": 0.97,
        "tcp_share": 0.99,
        "udp_share": 0.005,
        "icmp_share": 0.001,
        "http_share": 0.004,
        "unique_src_ips": 2400,
        "unique_dst_ports": 1,
    }
