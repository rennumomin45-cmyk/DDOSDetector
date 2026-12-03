"""Tests for the health endpoint, the /login page route, and login failure."""


def test_api_health_shape(client):
    response = client.get("/api/health")
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ok"
    assert isinstance(body["demo_mode"], bool)
    assert "model_loaded" in body
    assert "mode" in body


def test_login_page_serves(client):
    response = client.get("/login")
    assert response.status_code == 200
    assert "loginForm" in response.text


def test_login_wrong_password_rejected(client):
    response = client.post(
        "/api/auth/login",
        json={"username": "admin", "password": "definitely-wrong"},
    )
    assert response.status_code == 401


def test_login_unknown_user_rejected(client):
    response = client.post(
        "/api/auth/login",
        json={"username": "no-such-user", "password": "whatever"},
    )
    assert response.status_code == 401


def test_demo_start_and_stop(client, admin_headers):
    """Regression: demo start used to 500 (asyncio.create_task in threadpool)."""
    started = client.post("/api/demo/start", headers=admin_headers)
    assert started.status_code == 200
    assert started.json()["demo_running"] is True
    stopped = client.post("/api/demo/stop", headers=admin_headers)
    assert stopped.status_code == 200
    assert stopped.json()["demo_running"] is False
