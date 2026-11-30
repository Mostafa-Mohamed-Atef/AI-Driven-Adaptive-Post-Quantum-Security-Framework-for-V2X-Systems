import pytest

from conftest import T0, cam
from ids import config
from ids.service import IDSService, create_app


@pytest.fixture
def client(monkeypatch, tmp_path):
    monkeypatch.setattr(config, "ARTIFACT_DIR", str(tmp_path))
    service = IDSService()                      # background threads are not started
    app = create_app(service)
    app.testing = True
    return app.test_client()


def test_health_and_stats(client):
    h = client.get("/health").get_json()
    assert h["status"] == "running" and h["ml_enabled"] is False
    s = client.get("/api/ids/stats").get_json()
    for key in ("messages_processed", "alerts_generated", "attacks_detected", "avg_latency_ms", "models_trained"):
        assert key in s


def test_detect_returns_alerts_for_that_message(client):
    fired = []
    for k in range(3):
        r = client.post("/api/ids/detect", json=cam(t=T0 + k, x=25.0 * k, speed=25.0, heading=270.0))
        assert r.status_code == 200
        fired += r.get_json()["alerts"]
    assert [a["vehicle_id"] for a in fired] == ["1"]
    alerts = client.get("/api/ids/alerts?vehicle_id=1").get_json()
    assert alerts["count"] == 1


def test_control_endpoints_require_token_when_configured(client, monkeypatch):
    monkeypatch.setattr(config, "IDS_API_TOKEN", "s3cret")
    assert client.post("/api/ids/alerts/clear").status_code == 401
    assert client.post("/api/ids/detect", json=cam()).status_code == 401
    ok = client.post("/api/ids/alerts/clear", headers={"X-IDS-Token": "s3cret"})
    assert ok.status_code == 200
    ok = client.post("/api/ids/detect", json=cam(), headers={"Authorization": "Bearer s3cret"})
    assert ok.status_code == 200


def test_training_is_offline(client):
    assert client.post("/api/ids/train").status_code == 501


def test_adaptation_endpoints_without_a_model(client):
    assert client.get("/api/ids/adaptation").get_json() == {"enabled": False}
    assert client.post("/api/ids/adaptation/promote").get_json()["promoted"] is False
    assert client.post("/api/ids/adaptation/rollback").get_json()["rolled_back"] is False
    assert client.post("/api/ids/adaptation/reset").get_json()["reset"] is False
    assert client.post("/api/ids/adaptation/nonsense").status_code == 404


def test_adaptation_endpoints_with_the_deployed_model(monkeypatch):
    import os
    art = os.path.join(os.path.dirname(config.__file__), "artifacts")
    if not os.path.exists(os.path.join(art, "adaptation_ref.json")):
        pytest.skip("no deployed model with an adaptation reference")
    monkeypatch.setattr(config, "ARTIFACT_DIR", art)
    monkeypatch.setattr(config, "SHADOW_DIR", os.path.join(art, "no_candidate"))
    app = create_app(IDSService())
    app.testing = True
    c = app.test_client()
    s = c.get("/api/ids/adaptation").get_json()
    assert s["enabled"] and s["ml_mode"] == "full" and s["threshold"] == s["trained_threshold"]
    assert s["bounds"][0] < s["threshold"] < s["bounds"][1]
    assert c.post("/api/ids/adaptation/reset").get_json()["reset"] is True
