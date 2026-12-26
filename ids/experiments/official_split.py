#!/usr/bin/env python3
"""
VeReMi NextGen's own Train / Validation / Test partitions, highway and urban (2 AM).

train.py splits the highway Train partition by vehicle. Here the model is trained on
a whole Train partition, tuned on Validation and tested once on Test, which lies on
another part of the road network. Some vehicles drive through two partitions, so
every result is given for all test vehicles and for the `unseen` ones only.

Road map: the Test area is not covered by the Train map. Each vehicle's map features
come from a map of its own area built from *other* vehicles' benign traffic (`others`:
5 vehicle folds per partition); `none` leaves the map out.
Labels: `official` = the dataset's attacker flag; `corrected` also counts the
suddenConstantSpeed vehicles whose speed the dataset changed by more than its own
1 m/s threshold without ever flagging them. Training always uses the official labels.

    python -m ids.experiments.official_split --data highway      # ~10 min
    python -m ids.experiments.official_split --data urban        # after highway: also tests the highway model on urban traffic (~1 h)
    python -m ids.experiments.official_split --data highway --step seeds   # spread over 5 training seeds
"""

from __future__ import annotations

import argparse
import io
import json
import logging
import os
import zipfile
import zlib
from concurrent.futures import ProcessPoolExecutor

import numpy as np
import pandas as pd

from ids.core.features import (WINDOW_FEATURES, FeatureExtractor, build_veremi_road_map, dedupe_veremi,
                               veremi_row_to_bsm)
from ids.experiments.train import (RESULTS_DIR, SYBIL_SCENARIO, balanced_weights, metrics, non_sybil_metrics,
                                   oof_threshold, vehicle_scores)

# data set -> (scenario name, benign archive per partition, folders with the attack archives)
DATA = {
    "highway": ("InTAS_highway_2", "dataset/InTAS_highway_2/InTAS_highway_2/{part}/InTAS_highway_2.zip",
                ("dataset/InTAS_highway_2", "dataset/InTAS_highway_2_extra")),   # _extra: constantSpeedOffset
    "urban": ("InTAS_urban_2", "dataset/InTAS_urban_2/InTAS_urban_2.zip", ("dataset/InTAS_urban_2",)),
}
PARTS = ("Train", "Validation", "Test")
FOLDS = 5
MAPS = ("others", "none")


def work(data: str, *p: str) -> str:
    return os.path.join("dataset/cache/official", data, *p)


def fold_of(sender: str) -> int:
    return zlib.crc32(sender.encode()) % FOLDS


def scenarios(data: str) -> list[str]:
    return sorted(n[len("Test_"):-4] for n in os.listdir(work(data, "messages")) if n.startswith("Test_"))


def load(data: str, part: str, scenario: str) -> pd.DataFrame:
    return pd.read_pickle(work(data, "messages", f"{part}_{scenario}.pkl"))


# ── data ─────────────────────────────────────────────────────────────────────

def sources(data: str) -> list[tuple[str, str]]:
    name, benign, folders = DATA[data]
    out = [("normal", benign)]
    for folder in folders:
        out += [(n[len(name) + 1:-4], os.path.join(folder, n)) for n in sorted(os.listdir(folder))
                if n.startswith(name + "_") and n.endswith(".zip")]
    return out


def convert(job) -> int:
    from ids.experiments.convert_veremi_nextgen import extract_features
    data, part, scenario, path = job
    z = zipfile.ZipFile(path.format(part=part))
    inner = [n for n in z.namelist() if part in n and n.endswith(".zip")]
    if inner:
        z = zipfile.ZipFile(io.BytesIO(z.read(inner[0])))
    rows = []
    for n in sorted(z.namelist()):
        if n.endswith(".json"):
            for msg in json.loads(z.read(n)):
                if scenario == "normal":
                    msg["attacker"] = 0
                rows.append(extract_features(msg, scenario))
    df = pd.DataFrame(rows)
    df["rcvTime"] = df.rcvTime.astype("int64")
    df["sender_id"] = df.sender_id.astype(str)
    df = dedupe_veremi(df).reset_index(drop=True)
    df.to_pickle(work(data, "messages", f"{part}_{scenario}.pkl"))
    return len(df)


def unlabelled_attackers(data: str, part: str, scenario: str) -> set[str]:
    """suddenConstantSpeed vehicles with a claimed speed more than 1 m/s off the benign file
    (the generator's own threshold; smaller changes are label 0 by definition) of which no
    message is labelled malicious."""
    from ids.experiments.heldout_map_report import SCS, mislabelled_vehicles
    if scenario != SCS:
        return set()
    return mislabelled_vehicles(pd.concat([load(data, part, SCS), load(data, part, "normal")]))


# ── features ─────────────────────────────────────────────────────────────────

class OthersMap:
    """Road map that never contains the vehicle asking: one map per vehicle fold, built
    without that fold. Map features depend on the sender's own messages only, so one
    replay with `use(sender)` equals one replay per fold."""

    def __init__(self, data: str, part: str):
        normal = load(data, part, "normal")
        fold = normal.sender_id.map(fold_of)
        self.maps = [build_veremi_road_map(normal[fold != k]) for k in range(FOLDS)]
        self.query = self.maps[0].query

    def use(self, sender: str) -> None:
        self.query = self.maps[fold_of(sender)].query


def features(job) -> int:
    data, part, scenario, m = job
    df = load(data, part, scenario).sort_values("rcvTime", kind="stable")
    road_map = OthersMap(data, part) if m == "others" else None
    ext = FeatureExtractor(road_map=road_map)
    X = np.empty((len(df), len(WINDOW_FEATURES)), dtype=np.float32)
    for i, row in enumerate(df.itertuples(index=False)):
        if road_map:
            road_map.use(row.sender_id)
        X[i] = ext.process(veremi_row_to_bsm(row)).window
    np.savez(work(data, "features", f"{m}_{part}_{scenario}.npz"), X=X, y=df.label.values.astype(np.int8),
             sender=df.sender_id.values.astype(str))
    return len(X)


def load_features(data: str, m: str, parts=PARTS):
    out = []
    for part in parts:
        for sc in scenarios(data):
            d = np.load(work(data, "features", f"{m}_{part}_{sc}.npz"), allow_pickle=True)   # our own cache
            out.append((np.full(len(d["y"]), part), d["X"], d["y"], d["sender"].astype(str), np.full(len(d["y"]), sc)))
    return [np.concatenate(c) for c in zip(*out)]


# ── training and classifier test ─────────────────────────────────────────────

def unseen_vehicles(data: str) -> set[str]:
    v = {p: set(load(data, p, "normal").sender_id) for p in PARTS}
    return v["Test"] - v["Train"] - v["Validation"]


def load_model(data: str, m: str, threads: int = 0, seed: int = 0):
    import xgboost as xgb
    b = xgb.Booster()
    b.load_model(work(data, f"model_{m}{seed or ''}.json"))
    b.set_param({"nthread": threads})
    return b, json.load(open(work(data, f"model_{m}{seed or ''}_meta.json"), encoding="utf-8"))["threshold"]


def train(data: str, m: str, seed: int = 0) -> None:
    import xgboost as xgb
    part, X, y, sender, scenario = load_features(data, m, ("Train", "Validation"))
    tr, va = part == "Train", part == "Validation"
    model = xgb.XGBClassifier(n_estimators=800, max_depth=8, learning_rate=0.08, subsample=0.8, colsample_bytree=0.7,
                              min_child_weight=2, tree_method="hist", eval_metric="logloss",
                              early_stopping_rounds=50, random_state=seed, n_jobs=-1)
    model.fit(X[tr], y[tr], sample_weight=balanced_weights(y[tr], scenario[tr]), eval_set=[(X[va], y[va])],
              sample_weight_eval_set=[balanced_weights(y[va], scenario[va])], verbose=False)
    trees = model.best_iteration + 1
    thr = oof_threshold(X, y, sender, scenario, tr | va, trees, seed, 0.01)
    model.get_booster()[:trees].save_model(work(data, f"model_{m}{seed or ''}.json"))
    with open(work(data, f"model_{m}{seed or ''}_meta.json"), "w", encoding="utf-8") as fh:
        json.dump({"threshold": thr, "trees": trees, "feature_names": WINDOW_FEATURES}, fh)


def classifier_test(data: str, m: str, model_data: str, unseen: set[str], fixed: dict[str, set],
                    seed: int = 0) -> dict:
    booster, thr = load_model(model_data, m, seed=seed)
    _, X, y, sender, scenario = load_features(data, m, ("Test",))
    p = booster.inplace_predict(X)
    veh = vehicle_scores(p, y, sender, scenario)
    sc, name = (veh.index.str.split("|", n=1).str[i] for i in (0, 1))
    new = name.isin(unseen) | ((sc == SYBIL_SCENARIO) & (veh.y == 1))
    corrected = veh.assign(y=[int(a or v in fixed[s]) for a, s, v in zip(veh.y, sc, name)])
    res = {"threshold": thr, "trained_on": model_data, "message_level": metrics(y, p, thr),
           "all_test_vehicles": non_sybil_metrics(veh, thr, 0),
           "unseen_test_vehicles": non_sybil_metrics(veh[new], thr, 0),
           "all_corrected_labels": non_sybil_metrics(corrected, thr, 0),
           "unseen_corrected_labels": non_sybil_metrics(corrected[new], thr, 0),
           "per_attack": {s: {"attackers": int(g.y.sum()),
                              "detected": float((g.p[g.y == 1] >= thr).mean()) if g.y.any() else None,
                              "false_alarms": float((g.p[g.y == 0] >= thr).mean())} for s, g in veh.groupby(sc)}}
    for k in ("all_test_vehicles", "unseen_test_vehicles", "all_corrected_labels", "unseen_corrected_labels"):
        r = res[k]
        ci = lambda c: "-".join(f"{100 * v:.1f}" for v in r[c + "_ci95"])  # noqa: E731,B023
        print(f"classifier {data:<8}seed {seed} model {model_data:<8}map {m:<7}{k:<24} {r['unique_vehicles']} vehicles {r['attackers']} attackers | "
              f"detected {100 * r['detection_rate']:.1f} [{ci('detection_rate')}] FAR {100 * r['false_alarm_rate']:.1f} "
              f"[{ci('false_alarm_rate')}] AUC {r['auc']:.3f} Sybil {100 * r['sybil_detection_rate']:.1f}", flush=True)
    return res


def seeds_test(data: str, n: int, unseen: set[str], fixed: dict[str, set]) -> dict:
    """The same split with `n` training seeds: how much of a result is training noise."""
    runs = []
    for seed in range(n):
        if not os.path.exists(work(data, f"model_others{seed or ''}.json")):
            train(data, "others", seed)
        runs.append(classifier_test(data, "others", data, unseen, fixed, seed))
    out = {}
    for k in ("all_test_vehicles", "unseen_test_vehicles", "all_corrected_labels", "unseen_corrected_labels"):
        out[k] = {c: {"mean": float(np.mean([r[k][c] for r in runs])), "std": float(np.std([r[k][c] for r in runs], ddof=1)),
                      "runs": [r[k][c] for r in runs]}
                  for c in ("detection_rate", "false_alarm_rate", "auc", "sybil_detection_rate")}
        print(f"{n} seeds {data:<8}{k:<24} " + "  ".join(f"{c} {100 * v['mean']:.1f}+-{100 * v['std']:.1f}" for c, v in out[k].items()), flush=True)
    return out


# ── complete pipeline ────────────────────────────────────────────────────────

class Detector:
    """The trained model with its test scores computed in one batch: the pipeline looks
    each window up by its bytes and falls back to the model if it is not there."""
    name = "xgboost"

    def __init__(self, data: str, scenario: str, m: str, model_data: str, seed: int = 0):
        self.booster, self.threshold = load_model(model_data, m, threads=1, seed=seed)
        X = np.load(work(data, "features", f"{m}_Test_{scenario}.npz"))["X"]
        self.scores = {x.tobytes(): float(p) for x, p in zip(X, self.booster.inplace_predict(X))}
        self.road_map = OthersMap(data, "Test") if m == "others" else None
        self.misses = 0

    def score(self, window) -> float:
        x = window.astype(np.float32)
        p = self.scores.get(x.tobytes())
        if p is None:
            self.misses += 1
            p = float(self.booster.inplace_predict(x.reshape(1, -1))[0])
        return p


VARIANTS = {"rules": None, "none": ("none", None), "others": ("others", None), "highway_model": ("others", "highway")}


def replay(job) -> tuple[list[dict], int]:
    from ids.experiments.revocation_rules import RULES, revocations
    from ids.layers.l0_crypto import CRLCache
    from ids.service import IDSPipeline
    logging.getLogger().setLevel(logging.ERROR)
    data, variant, scenario = job
    v = VARIANTS[variant]
    det = None if v is None else Detector(data, scenario, v[0], v[1] or data)
    pipe = IDSPipeline(crl=CRLCache(), detector=det)
    part = load(data, "Test", scenario).sort_values("rcvTime", kind="stable")
    first, alerts = {}, []
    for row in part.itertuples(index=False):
        bsm = veremi_row_to_bsm(row)
        first.setdefault(bsm.sender_id, bsm.recv_time)
        if det is not None and det.road_map:
            det.road_map.use(bsm.sender_id)
        alerts += pipe.process_bsm(bsm)
    if pipe.ml_errors:
        raise RuntimeError(f"{job}: {pipe.ml_errors} ML errors")
    revoked, alerted = revocations(alerts, next(iter(RULES.values()))), {a["vehicle_id"] for a in alerts}
    return [{"variant": variant, "scenario": scenario, "vehicle": s, "attacker": int(a), "alerted": int(s in alerted),
             "revoked": int(s in revoked), "time_to_revoke_s": revoked[s] - first[s] if s in revoked else None}
            for s, a in part.groupby("sender_id").label.max().items()], det.misses if det else 0


def run_pipeline(data: str, workers: int, out_dir: str) -> None:
    variants = [v for v, (_, src) in ((k, x or (None, None)) for k, x in VARIANTS.items()) if src != data]
    jobs = [(data, v, sc) for sc in reversed(scenarios(data)) for v in variants]     # Sybil, the largest, early
    with ProcessPoolExecutor(workers) as pool:
        done = list(pool.map(replay, jobs))
    print("windows scored outside the batch:", sum(n for _, n in done))
    pd.DataFrame([r for rows, _ in done for r in rows]).to_csv(os.path.join(out_dir, "pipeline_vehicles.csv"), index=False)


def pipeline_results(data: str, out_dir: str, unseen: set[str], fixed: dict[str, set]) -> dict:
    from ids.experiments.heldout_map_report import pipeline_summary
    v = pd.read_csv(os.path.join(out_dir, "pipeline_vehicles.csv"), dtype={"vehicle": str})
    v["attacker_corrected"] = [int(a or s in fixed[sc]) for a, s, sc in zip(v.attacker, v.vehicle, v.scenario)]
    v.to_csv(os.path.join(out_dir, "pipeline_vehicles.csv"), index=False)
    out = {}
    for name, g in v.groupby("variant"):
        c = g.assign(attacker=g.attacker_corrected)
        out[name] = {"all_test_vehicles": pipeline_summary(g),
                     "unseen_test_vehicles": pipeline_summary(g[g.vehicle.isin(unseen)]),
                     "all_corrected_labels": pipeline_summary(c),
                     "unseen_corrected_labels": pipeline_summary(c[c.vehicle.isin(unseen)])}
        for k, s in out[name].items():
            print(f"pipeline {data:<8}{name:<14}{k:<24} detected {s['detected_pct']} {s['detected_ci95']} revoked "
                  f"{s['revoked_pct']} {s['revoked_ci95']} of {s['attackers']} | honest cars alerted {s['unique_honest_alerted']}/"
                  f"{s['unique_honest']}, revoked {len(s['honest_revoked_vehicles'])}")
    return out


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--data", choices=list(DATA), required=True)
    ap.add_argument("--step", choices=["all", "convert", "features", "train", "test", "seeds", "pipeline", "summary"], default="all")
    ap.add_argument("--seeds", type=int, default=5, help="training seeds of --step seeds")
    ap.add_argument("--workers", type=int, default=5)
    args = ap.parse_args()
    data, out_dir = args.data, os.path.join(RESULTS_DIR, "official_split", args.data)
    for d in (work(data, "messages"), work(data, "features"), out_dir):
        os.makedirs(d, exist_ok=True)
    run = lambda s: args.step in ("all", s)  # noqa: E731
    if run("convert"):
        jobs = [(data, p, sc, path) for p in PARTS for sc, path in sources(data)]
        with ProcessPoolExecutor(min(3, args.workers)) as pool:             # ~1 GB per urban worker
            n = list(pool.map(convert, jobs))
        print({p: sum(k for k, j in zip(n, jobs) if j[1] == p) for p in PARTS}, "messages", flush=True)
    if run("features"):
        jobs = [(data, p, sc, m) for p in PARTS for sc in scenarios(data) for m in MAPS]
        with ProcessPoolExecutor(args.workers) as pool:
            print("features", sum(pool.map(features, jobs)), flush=True)
    if run("train"):
        for m in MAPS:
            train(data, m)
    if not (run("test") or args.step == "seeds" or run("pipeline") or run("summary")):
        return
    unseen = unseen_vehicles(data)
    fixed = {sc: unlabelled_attackers(data, "Test", sc) for sc in scenarios(data)}
    if run("test"):
        res = {m: classifier_test(data, m, data, unseen, fixed) for m in MAPS}
        if data != "highway":
            res["highway_model"] = classifier_test(data, "others", "highway", unseen, fixed)
        res["unlabelled_attackers"] = {k: sorted(v) for k, v in fixed.items() if v}
        with open(os.path.join(out_dir, "classifier.json"), "w", encoding="utf-8") as fh:
            json.dump(res, fh, indent=2)
    if args.step == "seeds":            # not part of "all": trains 4 more models (highway ~4 min, urban ~35 min)
        with open(os.path.join(out_dir, "classifier_seeds.json"), "w", encoding="utf-8") as fh:
            json.dump(seeds_test(data, args.seeds, unseen, fixed), fh, indent=2)
    if run("pipeline"):
        run_pipeline(data, args.workers, out_dir)
    if run("pipeline") or run("summary"):
        res = pipeline_results(data, out_dir, unseen, fixed)
        with open(os.path.join(out_dir, "pipeline.json"), "w", encoding="utf-8") as fh:
            json.dump(res, fh, indent=2)


if __name__ == "__main__":
    main()
