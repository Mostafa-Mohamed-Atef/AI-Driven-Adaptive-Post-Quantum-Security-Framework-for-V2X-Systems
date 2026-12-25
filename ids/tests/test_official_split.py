"""The official-partition experiment: no vehicle may shape its own road map, and label correction."""
import numpy as np
import pandas as pd

from ids.core.features import FeatureExtractor, build_veremi_road_map, dedupe_veremi, veremi_row_to_bsm
from ids.experiments import official_split as o


def test_others_map_equals_one_replay_per_fold(veremi, monkeypatch):
    df = dedupe_veremi(veremi[veremi.attack_type == "normal"]).assign(sender_id=lambda d: d.sender_id.astype(str))
    df = df.sort_values("rcvTime", kind="stable")
    monkeypatch.setattr(o, "load", lambda *a: df)
    shared = o.OthersMap("x", "Test")
    ext = FeatureExtractor(road_map=shared)
    got = []
    for row in df.itertuples(index=False):
        shared.use(row.sender_id)
        got.append(ext.process(veremi_row_to_bsm(row)).window)
    fold = df.sender_id.map(o.fold_of).values
    assert len(set(fold)) > 1
    for k in set(fold):
        own = FeatureExtractor(road_map=build_veremi_road_map(df[fold != k]))      # map without fold k
        want = [own.process(veremi_row_to_bsm(row)).window for row in df.itertuples(index=False)]
        assert np.array_equal(np.array(got)[fold == k], np.array(want)[fold == k], equal_nan=True)


def test_only_speed_changes_above_the_generators_threshold_count(monkeypatch):
    base = pd.DataFrame({"sender_id": ["a", "b", "c"], "rcvTime": [1, 2, 3], "spd": [10.0, 10.0, 10.0], "label": 0})
    scs = base.assign(spd=[10.5, 13.0, 13.0], label=[0, 0, 1], attack_type="suddenConstantSpeed")
    frames = {"suddenConstantSpeed": scs, "normal": base.assign(attack_type="normal")}
    monkeypatch.setattr(o, "load", lambda data, part, sc: frames[sc])
    assert o.unlabelled_attackers("x", "Test", "suddenConstantSpeed") == {"b"}
    assert o.unlabelled_attackers("x", "Test", "suddenStop") == set()
