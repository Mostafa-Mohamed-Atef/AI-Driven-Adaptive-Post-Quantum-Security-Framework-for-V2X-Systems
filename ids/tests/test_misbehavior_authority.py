"""The MA's revocation policy (scms/misbehavior_authority.py)."""

import pytest

from conftest import T0
from scms import misbehavior_authority as ma


def alert(cert="pc-1", layers=("plausibility",), kinds=("position_jump", "speed_mismatch"),
          reporter="ids-1", severity="medium"):
    return {"certificate_id": cert, "vehicle_id": "9", "layers": list(layers), "kinds": list(kinds),
            "reporter": reporter, "severity": severity, "score": 1.0, "alert_id": "x"}


@pytest.fixture(autouse=True)
def no_pca(monkeypatch):
    monkeypatch.setattr(ma, "_notify_pca", lambda cert: None)


def test_single_alert_never_revokes():
    store = ma.EvidenceStore()
    assert store.add_report(alert(layers=("plausibility", "ml")), now=T0)["decision"] == "pending"
    assert store.crl == []


def test_independent_layers_revoke():
    store = ma.EvidenceStore()
    store.add_report(alert(layers=("plausibility",)), now=T0)
    d = store.add_report(alert(layers=("ml",)), now=T0 + 10)
    assert d["decision"] == "revoked" and store.is_revoked("pc-1")
    assert len(store.crl[0]["evidence"]) == 2


def test_independent_reporters_revoke():
    store = ma.EvidenceStore()
    store.add_report(alert(reporter="rsu-1"), now=T0)
    assert store.add_report(alert(reporter="rsu-2"), now=T0 + 5)["decision"] == "revoked"


def test_same_source_needs_sustained_misbehaviour():
    store = ma.EvidenceStore(sustained=3)
    assert store.add_report(alert(), now=T0)["decision"] == "pending"
    assert store.add_report(alert(), now=T0 + 10)["decision"] == "pending"
    assert store.add_report(alert(), now=T0 + 20)["decision"] == "revoked"


def test_old_evidence_expires():
    store = ma.EvidenceStore(window_s=60, sustained=3)
    store.add_report(alert(), now=T0)
    store.add_report(alert(), now=T0 + 100)
    assert store.add_report(alert(), now=T0 + 110)["decision"] == "pending"


def test_reports_without_certificate_are_recorded_not_revoked():
    store = ma.EvidenceStore()
    for k in range(5):
        assert store.add_report(alert(cert=""), now=T0 + k)["decision"] == "no_certificate"
    assert store.crl == [] and store.stats["reports_without_certificate"] == 5


def test_flask_endpoints():
    ma.store = ma.EvidenceStore()
    client = ma.app.test_client()
    client.post("/ids_alert", json=alert(layers=("plausibility",)))
    r = client.post("/ids_alert", json=alert(layers=("ml",))).get_json()
    assert r["decision"] == "revoked"
    crl = client.get("/crl").get_json()
    assert crl["count"] == 1 and crl["crl"][0]["certificate_id"] == "pc-1"
    assert client.get("/health").get_json()["revoked_certificates"] == 1
    assert client.post("/ids_alert", data="nope").status_code == 400
    assert client.post("/report_misbehavior", json={"certificate_id": "pc-1"}).get_json()["status"] == "already_revoked"
