"""HTTP API tests for THREAT-PULSE.

These tests assert response *shape* and authorization behaviour, never exact
metric values, so they pass both before training (metrics unavailable) and
after a real training run.
"""

import pytest

SCENARIO_CANDIDATES = ["normal", "stop", "syn", "syn_flood", "udp", "icmp", "http"]


def _items(payload):
    """Normalize list-or-envelope responses to a list."""
    if isinstance(payload, list):
        return payload
    if isinstance(payload, dict):
        for key in ("items", "windows", "detections", "alerts", "results", "data"):
            if isinstance(payload.get(key), list):
                return payload[key]
    raise AssertionError("response is neither a list nor a list envelope: %r" % (payload,))


def _valid_scenario(client, admin_headers):
    """Find a scenario name the admin endpoint accepts."""
    for name in SCENARIO_CANDIDATES:
        response = client.post("/api/scenario/" + name, headers=admin_headers)
        if response.status_code == 200:
            return name
    raise AssertionError("no candidate scenario name was accepted for admin")


# --- Health and status ---

def test_health_ok(client):
    response = client.get("/health")
    assert response.status_code == 200
    body = response.json()
    assert "status" in body
    assert "model_loaded" in body
    assert "mode" in body


def test_status_ok(client, admin_headers):
    response = client.get("/api/status", headers=admin_headers)
    assert response.status_code == 200
    assert isinstance(response.json(), dict)


# --- Authentication ---

def test_login_admin_success(client):
    response = client.post(
        "/api/auth/login", json={"username": "admin", "password": "Admin@123"}
    )
    assert response.status_code == 200
    body = response.json()
    assert body["access_token"]
    assert body["username"] == "admin"
    assert body["role"] == "admin"
    assert "must_change_password" in body


def test_login_viewer_success(client):
    response = client.post(
        "/api/auth/login", json={"username": "viewer", "password": "Viewer@123"}
    )
    assert response.status_code == 200
    body = response.json()
    assert body["access_token"]
    assert body["role"] == "viewer"


def test_login_wrong_password_rejected(client):
    response = client.post(
        "/api/auth/login", json={"username": "admin", "password": "wrong-password"}
    )
    assert response.status_code == 401


def test_login_unknown_user_rejected(client):
    response = client.post(
        "/api/auth/login", json={"username": "nobody", "password": "whatever"}
    )
    assert response.status_code == 401


def test_me_without_token_is_401(client):
    response = client.get("/api/auth/me")
    assert response.status_code == 401


def test_me_with_token_returns_identity(client, admin_headers):
    response = client.get("/api/auth/me", headers=admin_headers)
    assert response.status_code == 200
    body = response.json()
    assert body["username"] == "admin"
    assert body["role"] == "admin"


def test_me_with_bad_token_is_401(client):
    response = client.get(
        "/api/auth/me", headers={"Authorization": "Bearer not-a-real-token"}
    )
    assert response.status_code == 401


# --- Data endpoints (shape only) ---

def test_windows_list_shape(client, admin_headers):
    response = client.get("/api/windows", headers=admin_headers)
    assert response.status_code == 200
    assert isinstance(_items(response.json()), list)


def test_detections_list_shape(client, admin_headers):
    response = client.get("/api/detections", headers=admin_headers)
    assert response.status_code == 200
    assert isinstance(_items(response.json()), list)


def test_alerts_list_shape(client, admin_headers):
    response = client.get("/api/alerts", headers=admin_headers)
    assert response.status_code == 200
    assert isinstance(_items(response.json()), list)


def test_ack_nonexistent_alert_is_404(client, admin_headers):
    response = client.post("/api/alerts/999999/ack", headers=admin_headers)
    assert response.status_code == 404


def test_metrics_shape(client, admin_headers):
    response = client.get("/api/model/metrics", headers=admin_headers)
    assert response.status_code == 200
    body = response.json()
    assert "available" in body
    assert isinstance(body["available"], bool)
    if body["available"]:
        # Trained: real metrics must be present somewhere in the payload,
        # but their values depend on the actual training run.
        text = str(body).lower()
        assert "accuracy" in text
        assert "recall" in text or "f1" in text


# --- Authorization and validation ---

def test_admin_can_start_scenario(client, admin_headers):
    name = _valid_scenario(client, admin_headers)
    assert name in SCENARIO_CANDIDATES


def test_viewer_cannot_start_scenario(client, admin_headers, viewer_headers):
    name = _valid_scenario(client, admin_headers)
    response = client.post("/api/scenario/" + name, headers=viewer_headers)
    assert response.status_code == 403


def test_scenario_without_token_is_401(client):
    response = client.post("/api/scenario/normal")
    assert response.status_code == 401


def test_settings_rejects_window_seconds_out_of_range(client, admin_headers):
    response = client.put(
        "/api/settings", json={"window_seconds": 99}, headers=admin_headers
    )
    assert response.status_code == 422


def test_settings_rejects_zero_window_seconds(client, admin_headers):
    response = client.put(
        "/api/settings", json={"window_seconds": 0}, headers=admin_headers
    )
    assert response.status_code == 422


def test_settings_accepts_valid_window_seconds(client, admin_headers):
    response = client.put(
        "/api/settings", json={"window_seconds": 3}, headers=admin_headers
    )
    assert response.status_code == 200


def test_viewer_cannot_change_settings(client, viewer_headers):
    response = client.put(
        "/api/settings", json={"window_seconds": 3}, headers=viewer_headers
    )
    assert response.status_code == 403


# --- Export ---

def test_export_alerts_csv(client, admin_headers):
    candidates = [
        "/api/export/alerts.csv",
        "/api/alerts/export.csv",
        "/api/alerts/export",
        "/api/export/alerts",
    ]
    for path in candidates:
        response = client.get(path, headers=admin_headers)
        if response.status_code == 200:
            content_type = response.headers.get("content-type", "")
            assert "csv" in content_type or "text" in content_type
            return
    pytest.fail("no alerts CSV export endpoint returned 200")
