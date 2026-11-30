"""Safety properties of ML threshold adaptation and shadow promotion (ids/adaptation)."""

import numpy as np
import pytest

from ids import config
from ids.adaptation.manager import AdaptationManager
from ids.adaptation.reference import DRIFT_FEATURES, build_reference, logit, sigmoid
from ids.adaptation.shadow import ShadowEvaluator
from ids.core.evidence import STRONG, Evidence
from ids.core.features import WINDOW_FEATURES

T0 = 1_700_000_000.0
NF = len(WINDOW_FEATURES)


class FakeDetector:
    """score = window[0] (a probability); road map: none."""
    name = "fake"
    road_map = None

    def __init__(self, threshold=0.5):
        self.threshold = threshold

    def score(self, window):
        return float(window[0])


def win(score, rng, noise=1.0):
    w = rng.normal(0, noise, NF)
    w[0] = score
    return w


@pytest.fixture
def rng():
    return np.random.default_rng(0)


@pytest.fixture
def reference(rng):
    scores = sigmoid_array(rng.normal(-6, 1, 5000))
    windows = np.stack([win(s, rng) for s in scores])
    return build_reference(windows, scores)


def sigmoid_array(x):
    return 1 / (1 + np.exp(-x))


def drive(mgr, rng, seconds, n_vehicles=60, mean_logit=-6.0, evidence_for=(), alert_for=(), start=T0,
          per_vehicle_logit=None, noise=1.0):
    """1 Hz messages from n vehicles; returns the threshold history."""
    hist = []
    for k in range(seconds):
        now = start + k
        for i in range(n_vehicles):
            sid = f"v{i}"
            mu = per_vehicle_logit.get(sid, mean_logit) if per_vehicle_logit else mean_logit
            s = float(sigmoid_array(rng.normal(mu, 1)))
            ev = [Evidence("speed_mismatch", STRONG, "", layer="plausibility")] if sid in evidence_for else []
            alert = {"layers": ["ml", "plausibility"]} if sid in alert_for else None
            mgr.observe(sid, now, win(s, rng, noise), s, ev, alert)
        hist.append(mgr.threshold)
    return hist


def test_nominal_traffic_keeps_the_trained_threshold(reference, rng):
    mgr = AdaptationManager(FakeDetector(0.5), reference)
    drive(mgr, rng, 300)
    assert mgr.threshold == pytest.approx(0.5, abs=0.02)
    assert mgr.drift == "stable"


def test_threshold_rises_under_benign_drift_but_stays_bounded_and_rate_limited(reference, rng):
    mgr = AdaptationManager(FakeDetector(0.5), reference)
    hist = drive(mgr, rng, 900, mean_logit=-2.0)          # benign scores shifted by +4 logit; the tail crosses 0.5
    upper = sigmoid(logit(0.5) + config.ADAPT_MAX_UP_LOGIT)
    assert max(hist) <= upper + 1e-9
    assert hist[-1] == pytest.approx(upper, abs=1e-6)
    steps = np.abs(np.diff([logit(h) for h in hist]))
    assert steps.max() <= config.ADAPT_MAX_STEP_LOGIT + 1e-9
    assert all(c["to"] <= upper + 1e-4 for c in mgr.changes)


def test_feature_drift_is_reported(reference, rng):
    mgr = AdaptationManager(FakeDetector(0.5), reference)
    drive(mgr, rng, 120, noise=4.0)                       # window features much wider than the reference
    assert mgr.drift == "drift" and max(mgr.psi.values()) >= config.DRIFT_PSI_ALERT


def test_freezes_while_many_vehicles_have_corroborated_alerts(reference, rng):
    mgr = AdaptationManager(FakeDetector(0.5), reference)
    attacked = {f"v{i}" for i in range(15)}               # 25 % of vehicles under 2-layer alerts
    drive(mgr, rng, 600, mean_logit=-2.0, alert_for=attacked)
    assert mgr.state == "frozen" and mgr.threshold == 0.5


def test_no_adaptation_with_too_few_vehicles(reference, rng):
    mgr = AdaptationManager(FakeDetector(0.5), reference)
    drive(mgr, rng, 600, n_vehicles=5, mean_logit=-2.0)
    assert mgr.state == "insufficient_data" and mgr.threshold == 0.5


def test_a_few_high_scoring_vehicles_cannot_push_the_threshold(reference, rng):
    """Vehicles flagged only by ML (no other evidence) are in the benign sample;
    the per-vehicle cap and the 98th-percentile statistic keep one of 60 from moving it."""
    mgr = AdaptationManager(FakeDetector(0.5), reference)
    drive(mgr, rng, 600, per_vehicle_logit={"v0": 8.0})
    assert mgr.threshold == pytest.approx(0.5, abs=0.02)


def test_vehicles_with_physics_evidence_are_not_learned_from(reference, rng):
    mgr = AdaptationManager(FakeDetector(0.5), reference)
    bad = {f"v{i}" for i in range(30)}
    drive(mgr, rng, 600, per_vehicle_logit={s: 8.0 for s in bad}, evidence_for=bad)
    assert mgr.threshold == pytest.approx(0.5, abs=0.02)


def test_reset_restores_the_trained_threshold(reference, rng):
    mgr = AdaptationManager(FakeDetector(0.5), reference)
    drive(mgr, rng, 600, mean_logit=-2.0)
    assert mgr.threshold > 0.5
    mgr.reset(T0 + 601)
    assert mgr.threshold == 0.5 and mgr.changes[-1]["to"] == 0.5


def test_shadow_gate_promotion_and_rollback(reference, rng, monkeypatch):
    monkeypatch.setattr(config, "SHADOW_MIN_MSGS", 500)
    active = FakeDetector(0.5)
    trigger_happy = ShadowEvaluator(FakeDetector(0.0001), reference)   # flags almost everything
    mgr = AdaptationManager(active, reference, trigger_happy)
    drive(mgr, rng, 30)
    result = mgr.promote(T0 + 31)
    assert not result["promoted"] and any("presumed-benign" in r for r in result["reasons"])
    assert mgr.detector is active

    good = FakeDetector(0.6)
    mgr = AdaptationManager(active, reference, ShadowEvaluator(good, reference))
    assert not mgr.promote(T0)["promoted"]                # not enough shadow traffic yet
    drive(mgr, rng, 30)
    assert mgr.promote(T0 + 31)["promoted"] and mgr.detector is good and mgr.threshold == 0.6
    assert mgr.rollback(T0 + 32)["rolled_back"] and mgr.detector is active and mgr.threshold == 0.5


def test_drift_too_strong_to_follow_is_reported_not_learned(reference, rng):
    """If most benign vehicles are flagged, nobody is left to learn from: the
    threshold stays, the drift alarm goes to the operator."""
    mgr = AdaptationManager(FakeDetector(0.5), reference)
    drive(mgr, rng, 300, mean_logit=+2.0, noise=4.0)
    assert mgr.threshold == 0.5 and mgr.drift == "drift"


def test_reference_roundtrip(reference, tmp_path):
    reference.save(str(tmp_path))
    from ids.adaptation.reference import Reference
    back = Reference.load(str(tmp_path))
    assert back.score_quantile_logit == pytest.approx(reference.score_quantile_logit)
    vals = np.zeros((10, len(DRIFT_FEATURES)))
    assert back.psi(vals) == pytest.approx(reference.psi(vals))


def test_fallback_when_the_model_is_out_of_its_depth_and_recovery(reference, rng):
    from ids.core.evidence import WEAK
    mgr = AdaptationManager(FakeDetector(0.5), reference)
    drive(mgr, rng, 300, mean_logit=+2.0, noise=4.0)       # drift + most vehicles flagged
    assert mgr.ml_weight == WEAK and mgr.status()["ml_mode"] == "fallback"
    drive(mgr, rng, 900, start=T0 + 300)                    # sensors back to normal
    assert mgr.ml_weight == config.ML_EVIDENCE_WEIGHT


def test_an_attack_wave_alone_does_not_trigger_fallback(reference, rng):
    """20 % of vehicles flagged by ML, but no feature drift: an attack, not a model failure."""
    mgr = AdaptationManager(FakeDetector(0.5), reference)
    drive(mgr, rng, 600, per_vehicle_logit={f"v{i}": 8.0 for i in range(12)})
    assert mgr.ml_weight == config.ML_EVIDENCE_WEIGHT
    assert mgr.threshold == pytest.approx(0.5, abs=0.02)
