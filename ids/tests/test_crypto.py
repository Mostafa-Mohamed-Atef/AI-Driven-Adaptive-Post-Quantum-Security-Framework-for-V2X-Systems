"""L0 signature verification against the real PCA certificate format."""

import copy

import pytest

from conftest import T0
from ids.layers.l0_crypto import CRLCache, SignatureVerifier
from ids.service import IDSPipeline
from scms import pca
from vehicle import Vehicle


def certified_vehicle(vid="1", **kw):
    v = Vehicle(vid, start_time=T0, **kw)
    v.set_certificate(pca.issue_certificate(v.public_key_pem(), now=T0))
    return v


@pytest.fixture
def pipe():
    return IDSPipeline(crl=CRLCache(), verifier=SignatureVerifier(pca_public_pem=pca.PCA_PUBLIC_PEM))


def send(pipe, msg, t):
    return pipe.process(msg, recv_time=t)


def test_genuine_messages_verify(pipe):
    v = certified_vehicle()
    for k in range(1, 15):
        for msg, _ in v.step(T0 + k):           # CAMs (ECDSA) and a DENM (simulated PQC)
            assert send(pipe, msg, T0 + k) == []
    assert pipe.verifier.verified >= 14 and pipe.verifier.failed == 0


def test_tampered_message_is_rejected_and_not_attributed(pipe):
    v = certified_vehicle()
    msg, _ = v.step(T0 + 1)[0]
    forged = copy.deepcopy(msg)
    forged["data"]["speed"] = 3.0
    fired = send(pipe, forged, T0 + 1)
    assert fired and fired[0]["kinds"] == ["invalid_signature"]
    assert fired[0]["certificate_id"] == ""                       # nothing for the MA to revoke
    assert fired[0]["vehicle_id"].startswith("unauthenticated:")
    assert pipe.forged == 1 and pipe.extractor.tracked_vehicles() == 0   # victim's history untouched


def test_certificate_not_from_pca(pipe):
    v = certified_vehicle()
    rogue = copy.deepcopy(v.certificate)
    rogue["body"]["expires"] += 1                                  # PCA signature no longer matches
    v.certificate = rogue
    fired = send(pipe, v.step(T0 + 1)[0][0], T0 + 1)
    assert fired and "invalid_certificate" in fired[0]["kinds"]


def test_certificate_id_mismatch(pipe):
    v = certified_vehicle()
    msg = v.step(T0 + 1)[0][0]
    other = certified_vehicle("2").certificate
    msg["certificate"] = other
    fired = send(pipe, msg, T0 + 1)
    assert fired and "certificate_mismatch" in fired[0]["kinds"]


def test_expired_certificate(pipe):
    v = Vehicle("1", start_time=T0)
    v.set_certificate(pca.issue_certificate(v.public_key_pem(), now=T0 - pca.PSEUDONYM_LIFETIME_S - 60))
    fired = send(pipe, v.step(T0 + 1)[0][0], T0 + 1)
    assert fired and "expired_certificate" in fired[0]["kinds"] and fired[0]["severity"] == "critical"


def test_missing_certificate_is_weak_evidence(pipe):
    v = Vehicle("1", start_time=T0)        # never got a certificate
    assert send(pipe, v.step(T0 + 1)[0][0], T0 + 1) == []
    assert pipe.evidence_counts["missing_certificate"] == 1


def test_tamper_attack_end_to_end(pipe):
    honest = certified_vehicle("1")
    attacker = certified_vehicle("9", attack="tamper", attack_start=5)
    alerted = set()
    for k in range(1, 20):
        for v in (honest, attacker):
            for msg, _ in v.step(T0 + k):
                alerted |= {a["vehicle_id"] for a in send(pipe, msg, T0 + k)}
    assert alerted == {"unauthenticated:9"}
