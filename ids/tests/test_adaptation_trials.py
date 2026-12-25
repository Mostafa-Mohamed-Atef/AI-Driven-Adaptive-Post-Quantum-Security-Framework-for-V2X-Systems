"""Near-threshold attacker and noise schedules of ids/experiments/adaptation_trials.py."""

import pytest

pytest.importorskip("xgboost")

from ids.adaptation.reference import logit  # noqa: E402
from ids.experiments import adaptation_eval as ae  # noqa: E402
from ids.experiments import adaptation_trials as trials  # noqa: E402


@pytest.fixture(scope="module")
def deployed():
    detector, reference = ae.load_detector("ids/artifacts"), ae.Reference.load("ids/artifacts")
    if detector is None or reference is None:
        pytest.skip("no deployed model")
    return detector, reference


def test_gradual_noise_starts_nominal_and_ends_at_the_target():
    at = trials.ramp(trials.SEVERE)
    assert at(0) == at(trials.CHANGE_AT) == ae.NOMINAL
    assert at(trials.RAMP_END) == at(9999) == pytest.approx(trials.SEVERE)
    middle = at((trials.CHANGE_AT + trials.RAMP_END) / 2)
    assert all(a < m < b for a, m, b in zip(ae.NOMINAL, middle, trials.SEVERE))


def test_lasting_drift_ignores_single_updates():
    c = trials.CHANGE_AT
    trace = [(c - 30, "drift"), (c + 10, "drift"), (c + 40, "warning"), (c + 70, "drift"), (c + 100, "drift")]
    assert trials.lasting_drift(trace, 1) == 10
    assert trials.lasting_drift(trace, 2) == 70
    assert trials.lasting_drift(trace, 3) is None


def test_attacker_scores_high_but_below_the_threshold_without_physics_evidence(deployed):
    detector, reference = deployed
    plan = ae.plan_traffic(120.0, 8.0, 0.0, 99)
    poisoners = {p["id"] for p in plan[::2]}
    crafter = trials.NearThresholdAttacker(poisoners, seed=1)
    seen = []

    def spy(vehicle, bsm, pipe):
        out = crafter(vehicle, bsm, pipe)
        seen.append((bsm.sender_id, out is bsm))
        return out

    r = ae.run(plan, {}, detector, reference, True, 120.0, None, (), crafter=spy)
    assert all(same for sid, same in seen if sid not in poisoners)      # honest messages are untouched
    honest = ae.run(plan, {}, detector, reference, True, 120.0, None, (), crafter=lambda v, b, p: b)
    assert not any(v["alerted"] for v in honest["vehicles"])
    below = [score < cut for score, cut, *_ in crafter.log]
    assert sum(below) / len(below) > 0.9
    assert sorted(z for z, *_ in crafter.log)[len(below) // 2] > reference.score_quantile_logit + 1.0
    assert logit(detector.threshold) > 0 and len(r["vehicles"]) == len(honest["vehicles"])
