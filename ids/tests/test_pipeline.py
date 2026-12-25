import json
import os

import pytest

from conftest import T0, cam
from ids import config
from ids.layers.l0_crypto import CRLCache
from ids.layers.l2_ml import load_detector
from ids.core.features import WINDOW_FEATURES
from ids.layers.l3_fusion import EvidenceFusion, fused_score
from ids.core.evidence import STRONG, WEAK, Evidence
from ids.service import IDSPipeline
from ids_vehicle import ATTACKS, Vehicle


def simulate(attack, seconds=90, attack_start=20):
    pipe = IDSPipeline(crl=CRLCache())
    vehicles = [Vehicle(i, start_time=T0) for i in range(1, 6)]
    if attack != "none":
        vehicles.append(Vehicle(9, attack=attack, attack_start=attack_start, start_time=T0))
    first_alert = {}
    for k in range(1, seconds + 1):
        for v in vehicles:
            for msg, _ in v.step(T0 + k):
                for a in pipe.process(msg, recv_time=msg["data"]["timestamp"] + 0.002):
                    first_alert.setdefault(a["vehicle_id"], k)
    return pipe, first_alert


def test_benign_traffic_raises_no_alerts():
    pipe, alerts = simulate("none")
    assert alerts == {}
    assert pipe.processed > 400 and pipe.rejected == 0


def test_position_mirroring_is_invisible_to_the_rules_alone():
    """The mirrored track is as smooth as the true one: only the road map can expose it."""
    assert simulate("positionMirroring")[1] == {}


@pytest.mark.parametrize("attack", [a for a in ATTACKS if a not in ("none", "positionMirroring")])
def test_every_simulated_attack_is_detected_quickly_without_false_alarms(attack):
    _, alerts = simulate(attack)
    attacker = {v: k for v, k in alerts.items() if v.startswith("9")}
    benign = {v: k for v, k in alerts.items() if not v.startswith("9")}
    assert attacker, f"{attack} not detected"
    # with suddenConstantSpeed the lie grows while the car brakes
    assert min(attacker.values()) <= 20 + (30 if attack == "suddenConstantSpeed" else 5)
    assert benign == {}


def test_alert_carries_evidence_and_certificate():
    pipe = IDSPipeline(crl=CRLCache())
    msgs = [cam(t=T0 + k, x=25.0 * k, speed=25.0, heading=270.0, certificate_id="pc-1") for k in range(4)]
    fired = [a for m in msgs for a in pipe.process(m, recv_time=m["data"]["timestamp"])]
    assert len(fired) == 1
    a = fired[0]
    assert a["certificate_id"] == "pc-1" and a["vehicle_id"] == "1"
    assert {e["kind"] for e in a["evidence"]} >= {"heading_mismatch", "position_jump"}
    assert pipe.stats()["alerts_generated"] == 1


def test_revoked_certificate_is_critical():
    crl = CRLCache()
    crl.set_revoked({"pc-bad"})
    pipe = IDSPipeline(crl=crl)
    fired = pipe.process(cam(certificate_id="pc-bad"), recv_time=T0)
    assert fired and fired[0]["severity"] == "critical" and "revoked_certificate" in fired[0]["kinds"]


@pytest.mark.parametrize("max_hz", [1.0, 10.0])
def test_a_revoked_vehicle_raises_no_evidence_against_the_car_beside_it(max_hz):
    def overlaps(revoke_at):
        """Car 1 is honest; car 9 claims the same place from t = 0."""
        crl = CRLCache()
        pipe = IDSPipeline(crl=crl, max_beacon_hz=max_hz, seed=0)
        seen, liar_flagged = [], 0
        for k in range(12):
            if k == revoke_at:
                crl.set_revoked({"pc-bad"})
            t = T0 + k
            before = pipe.evidence_counts["revoked_certificate"]
            pipe.process(cam("9", t, x=20.0 * k, certificate_id="pc-bad"), recv_time=t + 0.002)
            liar_flagged += pipe.evidence_counts["revoked_certificate"] - before
            before = pipe.evidence_counts["position_overlap"]
            pipe.process(cam("1", t + 0.1, x=20.0 * k + 2.0, certificate_id="pc-good"), recv_time=t + 0.102)
            seen.append(pipe.evidence_counts["position_overlap"] - before)
        return seen, liar_flagged
    assert sum(overlaps(None)[0]) >= 5
    seen, liar_flagged = overlaps(6)
    assert sum(seen[:6]) >= 3 and sum(seen[6:]) == 0
    assert liar_flagged == 6                     # the revoked car itself is still reported


def test_malformed_messages_are_counted_not_raised():
    pipe = IDSPipeline(crl=CRLCache())
    assert pipe.process({"garbage": True}) == []
    assert pipe.rejected == 1


def test_one_weak_kind_repeating_needs_corroboration():
    ev = [(T0 + k, Evidence("position_jump", WEAK, "")) for k in range(5)]
    assert fused_score(ev) == WEAK
    assert fused_score(ev + [(T0, Evidence("speed_mismatch", WEAK, ""))]) == 2 * WEAK
    flood = [(T0 + k, Evidence("beacon_rate", WEAK, "")) for k in range(3)]
    assert fused_score(flood) == 3 * WEAK


def test_fusion_cooldown():
    from ids.core.schema import parse_message
    fusion = EvidenceFusion()
    alerts = [fusion.add(parse_message(cam(t=T0 + k), recv_time=T0 + k),
                         [Evidence("replay", STRONG, "")]) for k in range(5)]
    assert sum(a is not None for a in alerts) == 1


def _weak_stream(pattern, seconds=40):
    """Feed one sender 1 Hz messages; WEAK speed_mismatch on seconds where pattern(k) is true."""
    from ids.core.schema import parse_message
    fusion = EvidenceFusion()
    return [fusion.add(parse_message(cam(t=T0 + k), recv_time=T0 + k),
                       [Evidence("speed_mismatch", WEAK, "")] if pattern(k) else [])
            for k in range(seconds)]


def test_sustained_weak_evidence_keeps_alerting():
    alerts = [a for a in _weak_stream(lambda k: True) if a is not None]
    assert len(alerts) >= 3                       # enough for the MA's sustained-report rule
    assert alerts[0]["sustained_kinds"] == ["speed_mismatch"]


def test_intermittent_weak_evidence_does_not_alert():
    assert not any(_weak_stream(lambda k: k % 3 == 0))   # one in three messages: noise


def test_pipeline_latency():
    pipe, _ = simulate("randomPosOffset", seconds=60)
    assert pipe.stats()["avg_latency_ms"] < 2.0


# ── ML artifact contract ─────────────────────────────────────────────────────

def write_manifest(tmp_path, **overrides):
    m = {"model": "xgboost", "file": "xgb_model.json", "feature_names": WINDOW_FEATURES,
         "window_size": config.WINDOW_SIZE, "threshold": 0.5}
    m.update(overrides)
    (tmp_path / "manifest.json").write_text(json.dumps(m))
    return str(tmp_path)


def test_missing_artifact_disables_ml(tmp_path):
    assert load_detector(str(tmp_path)) is None


def test_feature_mismatch_is_refused(tmp_path):
    assert load_detector(write_manifest(tmp_path, feature_names=WINDOW_FEATURES[:-1])) is None
    assert load_detector(write_manifest(tmp_path, feature_names=list(reversed(WINDOW_FEATURES)))) is None
    assert load_detector(write_manifest(tmp_path, window_size=config.WINDOW_SIZE + 1)) is None


def test_ml_evidence_is_added_above_threshold():
    class Fake:
        name, threshold = "fake", 0.5

        def score(self, window):
            assert window.shape == (len(WINDOW_FEATURES),)
            return 0.9

    pipe = IDSPipeline(crl=CRLCache(), detector=Fake())
    for k in range(5):
        pipe.process(cam(t=T0 + k, x=25.0 * k, speed=25.0), recv_time=T0 + k)
    assert pipe.evidence_counts["ml_anomaly"] == 5          # every message is scored
    assert len(pipe.alerts) == 1 and pipe.alerts[0]["layers"] == ["ml"]   # cooldown after the first


def test_ml_failures_are_counted():
    class Broken:
        name, threshold = "broken", 0.5

        def score(self, window):
            raise ValueError("boom")

    pipe = IDSPipeline(crl=CRLCache(), detector=Broken())
    for k in range(3):
        pipe.process(cam(t=T0 + k, x=25.0 * k, speed=25.0), recv_time=T0 + k)
    assert pipe.ml_errors == 3 and not pipe.alerts


def test_evidence_does_not_follow_a_vehicle_to_its_new_certificate():
    """Evidence about a revoked certificate must not be reported under the
    vehicle's next pseudonym certificate (the MA would revoke that one too)."""
    from ids.core.schema import parse_message
    fusion = EvidenceFusion()
    old = [fusion.add(parse_message(cam(t=T0 + k, certificate_id="pc-old"), recv_time=T0 + k),
                      [Evidence("revoked_certificate", STRONG, "", layer="crypto")]) for k in range(3)]
    assert old[0]["certificate_id"] == "pc-old"
    new = [fusion.add(parse_message(cam(t=T0 + 3 + k, certificate_id="pc-new"), recv_time=T0 + 3 + k), [])
           for k in range(15)]
    assert not any(new)
