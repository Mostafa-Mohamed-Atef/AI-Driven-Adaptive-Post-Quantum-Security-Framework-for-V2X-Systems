import pandas as pd

from conftest import T0, cam
from ids.core.features import FeatureExtractor, dedupe_veremi, veremi_row_to_bsm
from ids.layers.l1_plausibility import PlausibilityChecker
from ids.core.schema import parse_message


def run(msgs, recv_offset=0.002):
    ext, chk, out = FeatureExtractor(), PlausibilityChecker(), []
    for m in msgs:
        bsm = parse_message(m, recv_time=m["data"]["timestamp"] + recv_offset)
        out.append({e.kind for e in chk.check(bsm, ext.process(bsm))})
    return out


def test_honest_vehicle_produces_no_evidence():
    assert all(not kinds for kinds in run([cam(t=T0 + k, x=25.0 * k, speed=25.0) for k in range(30)]))


def test_out_of_range_values():
    assert "implausible_speed" in run([cam(speed=120.0)])[0]
    assert "implausible_accel" in run([cam(accel=-30.0)])[0]


def test_position_jump_and_speed_mismatch():
    msgs = [cam(t=T0 + k, x=25.0 * k, speed=25.0) for k in range(5)]
    msgs.append(cam(t=T0 + 5, x=25.0 * 5 + 200.0, speed=25.0))
    assert {"position_jump", "speed_mismatch"} <= run(msgs)[-1]


def test_heading_mismatch():
    msgs = [cam(t=T0 + k, x=25.0 * k, speed=25.0, heading=270.0) for k in range(3)]
    assert "heading_mismatch" in run(msgs)[-1]


def test_replay_of_identical_signature():
    msgs = [cam(t=T0, sig="same"), cam(t=T0 + 1, x=25.0, sig="same")]
    assert "replay" in run(msgs)[-1]


def test_future_and_stale_timestamps():
    assert "future_timestamp" in run([cam()], recv_offset=-5.0)[0]
    assert "stale_message" in run([cam()], recv_offset=5.0)[0]


def test_beacon_flooding():
    msgs = [cam(t=T0 + k * 0.1, x=2.5 * k, speed=25.0) for k in range(5)]
    assert "beacon_rate" in run(msgs)[-1]


def test_benign_veremi_traffic_rarely_triggers_rules(veremi):
    """Calibration guard: on benign VeReMi messages each check fires rarely."""
    df = dedupe_veremi(veremi)
    ext, chk = FeatureExtractor(), PlausibilityChecker()
    fired, benign = [], 0
    for _, part in df.groupby("attack_type"):
        ext, chk = FeatureExtractor(), PlausibilityChecker()
        for row in part.sort_values("rcvTime").itertuples(index=False):
            bsm = veremi_row_to_bsm(row)
            kinds = {e.kind for e in chk.check(bsm, ext.process(bsm))}
            if row.label == 0:
                benign += 1
                fired.extend(kinds)
    per_kind = pd.Series(fired, dtype=str).value_counts() / benign
    assert benign > 300
    assert (per_kind < 0.02).all(), per_kind.to_dict()


def test_reversed_heading_attackers_are_caught(veremi):
    df = dedupe_veremi(veremi[veremi.attack_type == "reversedHeading"])
    ext, chk, hits, total = FeatureExtractor(), PlausibilityChecker(), 0, 0
    for row in df.sort_values("rcvTime").itertuples(index=False):
        bsm = veremi_row_to_bsm(row)
        kinds = {e.kind for e in chk.check(bsm, ext.process(bsm))}
        if row.label == 1:
            total += 1
            hits += "heading_mismatch" in kinds
    assert total > 20 and hits / total > 0.7


def test_two_vehicles_in_the_same_place_overlap():
    msgs = [cam(vid="1", t=T0, x=0.0, speed=25.0), cam(vid="2", t=T0 + 0.02, x=1.0, speed=25.0)]
    assert "position_overlap" in run(msgs)[-1]


def test_driving_over_the_spot_the_leader_left_is_not_an_overlap():
    # 20 m behind at 25 m/s: 0.8 s later the follower is exactly where the leader last reported.
    msgs = []
    for k in range(5):
        msgs += [cam(vid="lead", t=T0 + k, x=25.0 * k, speed=25.0),
                 cam(vid="follow", t=T0 + k + 0.8, x=25.0 * k, speed=25.0)]
    assert all(not kinds for kinds in run(msgs))


def test_overlap_after_a_vehicle_sent_only_a_position():
    denm = cam(vid="1", t=T0, x=0.0)
    denm["data"].update(message_type="DENM", speed=None, heading=None)
    assert "position_overlap" in run([denm, cam(vid="2", t=T0 + 0.02, x=0.5, speed=25.0)])[-1]
