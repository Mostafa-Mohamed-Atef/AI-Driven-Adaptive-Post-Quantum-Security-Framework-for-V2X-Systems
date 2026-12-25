"""The CaTch baseline and the fusion ablation (ids/experiments) on hand-made traffic."""

from math import pi
from types import SimpleNamespace

import numpy as np
import pytest

from ids.core.evidence import STRONG, WEAK, Evidence
from ids.experiments import catch_baseline as catch
from ids.experiments.fusion_ablation import AllPolicies

N = 10


def drive(sender=0, x0=0.0, speed=20.0, heading=90.0, start=0.0):
    """One car driving east at constant speed, 1 Hz, 0.5 m claimed error."""
    t = start + np.arange(N)
    ones = np.ones(N)
    return {"x": x0 + speed * (t - start), "y": 0 * t, "px": 0.5 * ones, "py": 0.5 * ones, "pz": 0 * t, "rx": 0 * t, "ry": 50 * ones,
            "rpx": 0.5 * ones, "v": speed * ones, "pv": 0.1 * ones, "hed": heading * ones, "ph": ones, "edge": 3 * ones,
            "send_ns": (t * 1e9).astype(np.int64), "rcv_ns": ((t + 0.001) * 1e9).astype(np.int64), "send": t, "who": np.full(N, sender)}


def flagged(m):
    F = catch.checks(m, catch.PARAMS["highway"])
    return {name for name, col in zip(catch.CHECKS, F.T) if (col < 0.5).any()}


def test_catch_accepts_a_consistent_car():
    assert flagged(drive()) == set()


@pytest.mark.parametrize("change, expected", [
    ({"x": lambda m: m["x"] + 5000}, "range"),
    ({"edge": lambda m: m["edge"] - 20}, "road"),
    ({"v": lambda m: m["v"] + 60}, "speed"),
    ({"x": lambda m: m["x"] + 200 * (np.arange(N) == 5)}, "position_change"),
    ({"v": lambda m: m["v"] - 15 * (np.arange(N) == 5)}, "speed_change"),
    ({"v": lambda m: m["v"] * 0 + 5}, "position_speed"),
    ({"hed": lambda m: m["hed"] + 180}, "position_heading"),
])
def test_catch_flags_each_lie(change, expected):
    m = drive()
    assert expected in flagged(dict(m, **{k: f(m) for k, f in change.items()}))


def test_catch_overlap_needs_two_cars_in_one_place():
    def two(gap):
        a, b = drive(0), drive(1, x0=gap, start=0.01)
        order = np.argsort(np.r_[a["rcv_ns"], b["rcv_ns"]], kind="stable")
        return {k: np.r_[a[k], b[k]][order] for k in a}
    assert "overlap" in flagged(two(0.3))
    assert "overlap" not in flagged(two(15.0))


def test_ellipse_overlap():
    one = np.ones(1)
    same = catch.ellipse_overlap(0 * one, 0 * one, 5 * one, 2 * one, 0.7 * one, 5 * one, 2 * one, 0.7 * one)
    assert same[0] == pytest.approx(pi * 2.5, rel=1e-3)
    circles = catch.ellipse_overlap(one, 0 * one, 2 * one, 2 * one, 0 * one, 2 * one, 2 * one, 0 * one)
    assert circles[0] == pytest.approx(float(catch.lens(one, one, one)[0]), rel=1e-3)


def test_fusion_policies_treat_a_single_weak_hit_differently():
    stage = AllPolicies()
    weak, strong = Evidence("speed_mismatch", WEAK, ""), Evidence("ml_anomaly", STRONG, "", layer="ml")
    for t, evidence in enumerate([[weak], [weak], [], [strong]]):
        stage.add(SimpleNamespace(sender_id="a", certificate_id="", recv_time=float(t)), evidence)
    n = {k: len(alerts) for k, (_, alerts) in stage.runs.items()}
    assert n["fusion", "rules only"] == 0 and n["strong only", "rules only"] == 0
    assert n["no weighting", "rules only"] == 1 and n["no fusion", "rules only"] == 2
    assert n["fusion", "rules + ML"] == 1 and n["no fusion", "rules + ML"] == 3
