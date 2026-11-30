"""L0 verification against the published Paper 1 formats (scms/pca.py certificates,
hex ECDSA CAMs, real CRYSTALS-Dilithium2 DENMs)."""

import copy
import time

import pytest

from conftest import T0
from ids.layers.l0_crypto import CRLCache, SignatureVerifier
from ids.service import IDSPipeline
from ids_vehicle import PQC_AVAILABLE, Vehicle
from scms import pca as pca_module

PCA = pca_module.pca          # the published PseudonymCA instance


def certified_vehicle(vid="1", start=T0, **kw):
    v = Vehicle(vid, start_time=start, **kw)
    v.set_certificate(PCA.issue(vid))
    return v


@pytest.fixture
def pipe():
    return IDSPipeline(crl=CRLCache(), verifier=SignatureVerifier(pca_public_hex=PCA.signing_pub_hex))


def send(pipe, msg, t):
    return pipe.process(msg, recv_time=t)


def test_certificate_private_key_is_never_broadcast():
    v = certified_vehicle()
    msg = v.step(T0 + 1)[0][0]
    assert "pseudonym_private_key" not in msg["certificate"]
    assert msg["public_key"] == msg["certificate"]["pseudonym_public_key"]   # signs with the PCA-issued key


def test_genuine_messages_verify(pipe):
    v = certified_vehicle()
    for k in range(1, 15):
        for msg, _ in v.step(T0 + k):           # CAMs (ECDSA) and a DENM (SHA-512 stand-in)
            assert send(pipe, msg, T0 + k) == []
    assert pipe.verifier.verified >= 14 and pipe.verifier.failed == 0


@pytest.mark.skipif(not PQC_AVAILABLE, reason="dilithium-py not installed")
def test_real_dilithium2_denm_verifies_and_tampering_is_caught(pipe):
    v = certified_vehicle(pqc="dilithium2")
    denm = v.make_denm(T0 + 1)
    assert denm["pqc_algorithm"] == "CRYSTALS-DILITHIUM2" and denm["crypto"] == "post_quantum"
    assert send(pipe, denm, T0 + 1) == [] and pipe.verifier.pqc_verified == 1
    forged = copy.deepcopy(denm)
    forged["data"]["severity"] = 9
    fired = send(pipe, forged, T0 + 2)
    assert fired and fired[0]["kinds"] == ["invalid_signature"]
    assert fired[0]["vehicle_id"].startswith("unauthenticated:")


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
    rogue["not_after"] = "2099-01-01T00:00:00"                     # PCA signature no longer matches
    v.certificate = rogue
    fired = send(pipe, v.step(T0 + 1)[0][0], T0 + 1)
    assert fired and "invalid_certificate" in fired[0]["kinds"]


def test_certificate_id_mismatch(pipe):
    v = certified_vehicle()
    msg = v.step(T0 + 1)[0][0]
    msg["certificate"] = certified_vehicle("2").certificate
    fired = send(pipe, msg, T0 + 1)
    assert fired and "certificate_mismatch" in fired[0]["kinds"]


def test_expired_certificate(pipe):
    later = time.time() + 8 * 24 * 3600                            # published certificates last 7 days
    v = certified_vehicle("1", start=later - 1)
    fired = send(pipe, v.step(later)[0][0], later)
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
