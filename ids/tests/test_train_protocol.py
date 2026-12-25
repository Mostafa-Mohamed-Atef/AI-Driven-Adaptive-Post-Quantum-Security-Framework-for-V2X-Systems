"""Training protocol: the separate-traffic road map and the non-Sybil vehicle metrics."""
import numpy as np
import pandas as pd
import pytest

from ids.experiments.train import SYBIL_SCENARIO, non_sybil_metrics, separate_road_map


def _row(sender, x, t, label=0):
    return dict(pos_x=x, pos_y=0.0, spd=25.0, hed=90.0, acl=0.0, inter_msg_gap=0.001, pos_noise_mag=1.0,
                spd_noise=0.0, hed_noise=0.0, acl_noise=0.0, sender_id=sender, rcvTime=int(t * 1e9),
                attack_type="normal", label=label)


def test_separate_map_drops_evaluated_and_attacking_vehicles(tmp_path):
    rows = [_row("other", 100.0, 1), _row("evaluated", 500.0, 2), _row("liar", 900.0, 3, label=1)]
    path = tmp_path / "map.csv"
    pd.DataFrame(rows).to_csv(path, index=False)
    road_map = separate_road_map(str(path), {"evaluated"})
    assert road_map.query(100.0, 0.0, 90.0)[0] > 0
    assert road_map.query(500.0, 0.0, 90.0)[0] == 0
    assert road_map.query(900.0, 0.0, 90.0)[0] == 0


def test_non_sybil_metrics_ignore_ghosts():
    traces = {"suddenStop|a": (1, 0.9), "suddenStop|b": (0, 0.1), "dosAttack|a": (0, 0.2), "dosAttack|b": (1, 0.3),
              **{f"{SYBIL_SCENARIO}|g{i}": (1, 0.99) for i in range(100)}}
    v = pd.DataFrame(traces.values(), columns=["y", "p"], index=pd.Index(traces, name="veh"))
    m = non_sybil_metrics(v, thr=0.5, seed=0, resamples=200)
    assert m["attackers"] == 2 and m["unique_vehicles"] == 2
    assert m["detection_rate"] == pytest.approx(0.5)
    assert m["false_alarm_rate"] == 0.0
    assert m["sybil_detection_rate"] == 1.0
    lo, hi = m["detection_rate_ci95"]
    assert 0.0 <= lo <= 0.5 <= hi <= 1.0 and np.isfinite([lo, hi]).all()
