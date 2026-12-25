import numpy as np
import pytest

from conftest import T0, cam
from ids import config
from ids.core.features import (MESSAGE_FEATURES, WINDOW_FEATURES, FeatureExtractor, angle_diff,
                          build_veremi_road_map, dedupe_veremi, extract_veremi, movement_heading,
                          veremi_row_to_bsm)
from ids.core.roadmap import RoadMap
from ids.core.schema import parse_message


def drive(ext, msgs):
    return [ext.process(parse_message(m, recv_time=m["data"]["timestamp"] + 0.002)) for m in msgs]


def test_compass_convention():
    assert movement_heading(0, 1) == pytest.approx(0.0)     # north
    assert movement_heading(1, 0) == pytest.approx(90.0)    # east
    assert movement_heading(0, -1) == pytest.approx(180.0)
    assert angle_diff(10, 350) == pytest.approx(20.0)
    assert angle_diff(350, 10) == pytest.approx(-20.0)


def test_consistent_eastbound_vehicle_has_no_kinematic_error():
    ext = FeatureExtractor()
    out = drive(ext, [cam(t=T0 + k, x=20.0 * k, speed=20.0, heading=90.0) for k in range(3)])
    f = out[-1]
    assert f["has_prev"] == 1.0
    assert f["kinematic_error"] == pytest.approx(0.0, abs=1e-6)
    assert f["speed_consistency"] == pytest.approx(0.0, abs=1e-6)
    assert f["heading_consistency"] == pytest.approx(0.0, abs=1e-6)
    assert f["beacon_interval"] == pytest.approx(1.0)


def test_reversed_heading_is_visible():
    ext = FeatureExtractor()
    out = drive(ext, [cam(t=T0 + k, x=20.0 * k, speed=20.0, heading=270.0) for k in range(3)])
    assert out[-1]["heading_consistency"] == pytest.approx(180.0)


def test_neighbours():
    ext = FeatureExtractor()
    drive(ext, [cam("a", t=T0, x=0, y=0), cam("b", t=T0 + 0.1, x=30, y=40)])
    f = ext.process(parse_message(cam("c", t=T0 + 0.2, x=0, y=1), recv_time=T0 + 0.2))
    assert f["neighbor_count"] == 2
    assert f["min_neighbor_dist"] == pytest.approx(1.0)
    far = ext.process(parse_message(cam("d", t=T0 + 0.3, x=5000, y=0), recv_time=T0 + 0.3))
    assert far["neighbor_count"] == 0 and far["min_neighbor_dist"] == config.NEIGHBOR_RANGE_M


def test_stale_neighbours_are_ignored():
    ext = FeatureExtractor()
    drive(ext, [cam("a", t=T0, x=0, y=0)])
    later = T0 + config.NEIGHBOR_RECENCY_S + 1
    f = ext.process(parse_message(cam("b", t=later, x=1, y=0), recv_time=later))
    assert f["neighbor_count"] == 0


def test_window_exists_from_first_message_and_matches_contract():
    ext = FeatureExtractor()
    out = drive(ext, [cam(t=T0 + k, x=20.0 * k) for k in range(config.WINDOW_SIZE + 5)])
    hist = WINDOW_FEATURES.index("history_len")
    assert [f.window[hist] for f in out[:3]] == [1.0, 2.0, 3.0]
    assert out[-1].window[hist] == config.WINDOW_SIZE          # capped at the window size
    assert all(f.window.shape == (len(WINDOW_FEATURES),) for f in out)
    assert len(WINDOW_FEATURES) == 4 * len(MESSAGE_FEATURES) + 1
    assert out[-1].window[WINDOW_FEATURES.index("speed_mean")] == pytest.approx(20.0)


def test_map_features_are_missing_without_a_map():
    f = FeatureExtractor().process(parse_message(cam(), recv_time=T0))
    assert np.isnan(f["map_density"]) and np.isnan(f["map_heading_dev"])
    assert not np.isnan(f.window[WINDOW_FEATURES.index("speed_mean")])


def test_road_map_features():
    road = RoadMap(cell_m=5.0)
    for k in range(200):                                  # eastbound lane along y = 0, 25 m/s
        road.add(x=2.0 * k, y=0.0, heading=90.0, speed=25.0, first=(k == 0))
    ext = FeatureExtractor(road_map=road)
    on_road = ext.process(parse_message(cam("a", x=100.0, y=0.0, heading=90.0, speed=25.0), recv_time=T0))
    wrong_way = ext.process(parse_message(cam("b", x=150.0, y=0.0, heading=270.0, speed=25.0), recv_time=T0))
    off_road = ext.process(parse_message(cam("c", x=100.0, y=80.0, heading=90.0, speed=25.0), recv_time=T0))
    assert on_road["map_density"] > 0 and on_road["map_heading_dev"] == pytest.approx(0.0, abs=1e-6)
    assert wrong_way["map_heading_dev"] > 150.0          # nothing travels west there
    assert off_road["map_density"] == 0.0


def test_road_map_round_trip(tmp_path):
    road = RoadMap(cell_m=5.0)
    road.add(1.0, 2.0, 45.0, 10.0, True)
    road.save(str(tmp_path / "m.npz"))
    again = RoadMap.load(str(tmp_path / "m.npz"))
    assert again.query(1.0, 2.0, 45.0) == road.query(1.0, 2.0, 45.0)


def test_opposite_carriageways_do_not_cancel():
    road = RoadMap(cell_m=5.0)
    for k in range(100):
        road.add(2.0 * k, 0.0, 90.0, 25.0, False)     # eastbound
        road.add(2.0 * k, 4.0, 270.0, 25.0, False)    # westbound, 4 m away: same neighbourhood
    assert road.query(100.0, 0.0, 90.0)[1] == pytest.approx(0.0)
    assert road.query(100.0, 4.0, 270.0)[1] == pytest.approx(0.0)
    assert road.query(100.0, 2.0, 0.0)[1] > 60.0       # northbound: no lane goes that way


def test_extractor_memory_is_bounded_under_identity_flooding():
    ext = FeatureExtractor(max_vehicles=100)
    for k in range(1_000):
        ext.process(parse_message(cam(f"ghost{k}", t=T0 + k * 0.01, x=k, y=0), recv_time=T0 + k * 0.01))
    assert ext.tracked_vehicles() == 100
    assert sum(len(b) for b in ext._grid.values()) <= 100


def test_dedupe_removes_duplicate_receptions(veremi):
    dd = dedupe_veremi(veremi)
    assert len(dd) < 0.6 * len(veremi)
    send_ms = ((dd.rcvTime - dd.inter_msg_gap * 1e9) / 1e6).round()
    key = dd[["attack_type", "sender_id", "pos_x", "pos_y", "spd", "hed"]].assign(send_ms=send_ms)
    assert not key.duplicated().any()


def test_labels_come_from_attacker_flag_not_scenario(veremi):
    _, y, meta = extract_veremi(veremi, window_only=False)
    in_attack_scenario = meta["scenario"] != "normal"
    assert y[in_attack_scenario.values].mean() < 0.6   # benign vehicles exist in attack scenarios
    assert y[(~in_attack_scenario).values].sum() == 0


def test_train_serve_contract(veremi):
    """Offline features (extract_veremi) == features of the same rows sent over
    the wire format and parsed by the live service path."""
    part = dedupe_veremi(veremi[veremi.attack_type == "reversedHeading"]).sort_values("rcvTime")
    X_offline, _, _ = extract_veremi(part, window_only=False, dedupe=False)

    ext = FeatureExtractor()
    online = []
    for row in part.itertuples(index=False):
        b = veremi_row_to_bsm(row)
        wire = {"data": {"message_type": "CAM", "vehicle_id": b.sender_id, "timestamp": b.send_time,
                         "position_xy": [b.x, b.y], "speed": b.speed, "heading": b.heading,
                         "acceleration": b.accel, "pos_confidence": b.pos_conf,
                         "speed_confidence": b.spd_conf, "heading_confidence": b.hed_conf,
                         "accel_confidence": b.acl_conf}}
        online.append(ext.process(parse_message(wire, recv_time=b.recv_time)).vector)
    np.testing.assert_allclose(np.asarray(online, dtype=np.float32), X_offline, rtol=1e-5, atol=1e-4)


def test_train_serve_contract_with_road_map(veremi):
    """Same as above, with a road map: offline windows == live windows."""
    df = dedupe_veremi(veremi)
    road = build_veremi_road_map(df[df.attack_type == "normal"])
    part = df[df.attack_type == "randomPositionOffset"].sort_values("rcvTime")
    X_offline, _, _ = extract_veremi(part, dedupe=False, road_map=road)
    ext = FeatureExtractor(road_map=road)
    online = [ext.process(veremi_row_to_bsm(r)).window for r in part.itertuples(index=False)]
    np.testing.assert_allclose(np.asarray(online, dtype=np.float32), X_offline, rtol=1e-5, atol=1e-4)
    assert not np.isnan(X_offline[:, WINDOW_FEATURES.index("map_density_mean")]).any()


def test_dedupe_keeps_one_copy_when_receivers_logged_different_content():
    """suddenStop / suddenConstantSpeed: the copies of one broadcast claim different speeds."""
    import pandas as pd
    from ids.core.features import dedupe_veremi
    rows = [dict(attack_type="suddenStop", sender_id="a", pos_x=0.0, pos_y=0.0, spd=s, hed=0.0, acl=0.0,
                 inter_msg_gap=0.001, rcvTime=t) for s, t in ((9.0, 1_001_000_300), (5.0, 1_001_000_000), (5.0, 2_001_000_000))]
    out = dedupe_veremi(pd.DataFrame(rows))
    assert list(out.spd) == [5.0, 5.0] and list(out.rcvTime) == [1_001_000_000, 2_001_000_000]
