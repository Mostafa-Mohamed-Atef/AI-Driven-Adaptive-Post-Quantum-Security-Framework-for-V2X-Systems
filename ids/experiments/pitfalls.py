#!/usr/bin/env python3
"""
What does each pitfall of VeReMi NextGen do to a result? (Section VI of the paper)

Each variant makes one mistake and leaves the rest of the protocol of official_split.py
(highway, road map `others`) as it is. Two numbers per variant:

  reported   what the author of the mistake would see: their own test data and labels
  actual     the same model on the official Test partition, each broadcast once, with
             the per-message labels

  clean              no mistake
  duplicates         both receptions of a broadcast are kept (training and own test)
  scenario labels    every message of an attack file counts as malicious
  units              headings read as radians, receive times (ns) read as seconds
  row split          own test = a random 20 % of the Train + Validation messages
  file split         own test = 20 % of the (file, vehicle) traces, so a test vehicle was
                     seen in training through another file
  all                duplicates + scenario labels + units + row split
  ..., unweighted    without the weights that balance the attack types. With scenario labels
                     94 % of the messages count as malicious, so a detector that always says
                     "attack" already reaches F1 0.97 ("always_attack_f1")

    python -m ids.experiments.pitfalls --step features       # ~8 min
    python -m ids.experiments.pitfalls --step train          # 3 training seeds
"""

from __future__ import annotations

import argparse
import json
import os
from concurrent.futures import ProcessPoolExecutor
from types import SimpleNamespace

import numpy as np
import pandas as pd
from sklearn.metrics import f1_score, roc_auc_score

from ids.core.features import WINDOW_FEATURES, FeatureExtractor, veremi_row_to_bsm
from ids.experiments.official_split import PARTS, OthersMap, load, scenarios, sources, work
from ids.experiments.train import RESULTS_DIR, SYBIL_SCENARIO, balanced_weights, vehicle_scores

DATA = "highway"
VARIANTS = {   # name -> (feature set, mistakes)
    "clean": ("clean", ()), "duplicates": ("dup", ()), "scenario labels": ("clean", ("labels",)), "units": ("units", ()),
    "row split": ("clean", ("rows",)), "file split": ("clean", ("files",)), "all": ("dup_units", ("labels", "rows")),
    "scenario labels, unweighted": ("clean", ("labels", "unweighted")), "all, unweighted": ("dup_units", ("labels", "rows", "unweighted"))}


def wrong_units(row):
    """The angle taken as radians and the nanosecond clock as seconds (the latency column is in seconds)."""
    return SimpleNamespace(**{**row._asdict(), "hed": np.degrees(row.hed), "rcvTime": row.rcvTime * 1e9})


def raw(part: str, scenario: str) -> pd.DataFrame:
    """official_split.convert without the deduplication."""
    import io
    import zipfile
    from ids.experiments.convert_veremi_nextgen import extract_features
    z = zipfile.ZipFile(dict(sources(DATA))[scenario].format(part=part))
    inner = [n for n in z.namelist() if part in n and n.endswith(".zip")]
    if inner:
        z = zipfile.ZipFile(io.BytesIO(z.read(inner[0])))
    df = pd.DataFrame([extract_features(m, scenario) for n in sorted(z.namelist()) if n.endswith(".json") for m in json.loads(z.read(n))])
    if scenario == "normal":
        df["label"] = 0
    return df.assign(rcvTime=df.rcvTime.astype("int64"), sender_id=df.sender_id.astype(str)).reset_index(drop=True)


def features(job) -> int:
    part, scenario, kind = job
    out = work(DATA, "pitfalls", f"{kind}_{part}_{scenario}.npz")
    if os.path.exists(out):
        return 0
    df = (raw if kind.startswith("dup") else lambda p, s: load(DATA, p, s))(part, scenario).sort_values("rcvTime", kind="stable")
    road_map = OthersMap(DATA, part)
    ext = FeatureExtractor(road_map=road_map)
    X = np.empty((len(df), len(WINDOW_FEATURES)), dtype=np.float32)
    for i, row in enumerate(df.itertuples(index=False)):
        road_map.use(row.sender_id)
        X[i] = ext.process(veremi_row_to_bsm(wrong_units(row) if kind.endswith("units") else row)).window
    np.savez(out, X=X, y=df.label.values.astype(np.int8), sender=df.sender_id.values.astype(str))
    return len(X)


def load_set(kind: str, parts) -> tuple:
    out = []
    for part in parts:
        for sc in scenarios(DATA):
            path = work(DATA, "features", f"others_{part}_{sc}.npz") if kind == "clean" else work(DATA, "pitfalls", f"{kind}_{part}_{sc}.npz")
            d = np.load(path, allow_pickle=True)          # our own cache
            n = len(d["y"])
            out.append((np.full(n, part), d["X"], d["y"], d["sender"].astype(str), np.full(n, sc)))
    return tuple(np.concatenate(c) for c in zip(*out))


def scores(p, y, sender, scenario) -> dict:
    v = vehicle_scores(p, y, sender, scenario)
    v = v[~v.index.str.startswith(SYBIL_SCENARIO + "|")]
    honest = np.sort(v.p[v.y == 0].values)
    limit = honest[len(honest) - int(0.01 * len(honest)) - 1]          # at most 1 % of honest traces above
    return {"message_f1": float(f1_score(y, p >= 0.5)), "always_attack_f1": float(2 * y.mean() / (1 + y.mean())), "message_auc": float(roc_auc_score(y, p)),
            "vehicle_auc": float(roc_auc_score(v.y, v.p)), "vehicle_detection_at_1pct_far": float((v.p[v.y == 1] > limit).mean())}


def run(name: str, seed: int, threads: int) -> dict:
    import xgboost as xgb
    kind, mistakes = VARIANTS[name]
    rng = np.random.default_rng(seed)
    part, X, y, sender, scenario = load_set(kind, ("Train", "Validation"))
    label = lambda y, sc: (sc != "normal").astype(np.int8) if "labels" in mistakes else y  # noqa: E731
    t = label(y, scenario)
    own = np.zeros(len(y), bool)
    if "rows" in mistakes:
        own = rng.random(len(y)) < 0.2
        va = ~own & (rng.random(len(y)) < 0.125)
    elif "files" in mistakes:
        trace = pd.factorize(pd.Series(scenario) + "|" + pd.Series(sender))[0]
        u = rng.random(trace.max() + 1)[trace]
        own, va = u < 0.2, (u >= 0.2) & (u < 0.3)
    else:
        va = part == "Validation"
    tr = ~own & ~va
    model = xgb.XGBClassifier(n_estimators=800, max_depth=8, learning_rate=0.08, subsample=0.8, colsample_bytree=0.7,
                              min_child_weight=2, tree_method="hist", eval_metric="logloss", early_stopping_rounds=50,
                              random_state=seed, n_jobs=threads)
    weights = lambda m: np.ones(m.sum()) if "unweighted" in mistakes else balanced_weights(t[m], scenario[m])  # noqa: E731
    model.fit(X[tr], t[tr], sample_weight=weights(tr), eval_set=[(X[va], t[va])], sample_weight_eval_set=[weights(va)], verbose=False)
    booster = model.get_booster()[: model.best_iteration + 1]
    if own.any():
        reported = scores(booster.inplace_predict(X[own]), t[own], sender[own], scenario[own])
    else:
        _, Xo, yo, so, sco = load_set(kind, ("Test",))
        reported = scores(booster.inplace_predict(Xo), label(yo, sco), so, sco)
    del X
    _, Xt, yt, st, sct = load_set({"dup": "clean", "dup_units": "units"}.get(kind, kind), ("Test",))
    res = {"variant": name, "seed": seed, "trees": model.best_iteration + 1, "reported": reported,
           "actual": scores(booster.inplace_predict(Xt), yt, st, sct)}
    print(json.dumps(res), flush=True)
    return res


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--step", choices=["all", "features", "train"], default="all")
    ap.add_argument("--seeds", type=int, default=3)
    ap.add_argument("--workers", type=int, default=3)
    args = ap.parse_args()
    os.makedirs(work(DATA, "pitfalls"), exist_ok=True)
    if args.step in ("all", "features"):
        jobs = [(p, sc, k) for p in PARTS for sc in scenarios(DATA) for k in ("dup", "dup_units", "units")]
        with ProcessPoolExecutor(args.workers) as pool:
            print("features", sum(pool.map(features, jobs)), flush=True)
    if args.step in ("all", "train"):
        path = os.path.join(RESULTS_DIR, "official_split", DATA, "pitfalls.json")
        done = json.load(open(path, encoding="utf-8"))["runs"] if os.path.exists(path) else []
        jobs = [(name, seed) for seed in range(args.seeds) for name in VARIANTS
                if not any(r["variant"] == name and r["seed"] == seed for r in done)]      # delete the file to retrain
        with ProcessPoolExecutor(2) as pool:                      # 16 GB machine: two training sets in memory at once
            runs = done + (list(pool.map(run, *zip(*jobs), [4] * len(jobs))) if jobs else [])
        out = {"data": "highway, official partitions, road map from other vehicles", "runs": runs, "summary": {}}
        for name in VARIANTS:
            g = [r for r in runs if r["variant"] == name]
            out["summary"][name] = {w: {k: {"mean": round(float(np.mean([r[w][k] for r in g])), 4), "std": round(float(np.std([r[w][k] for r in g], ddof=1)), 4)}
                                        for k in g[0][w]} for w in ("reported", "actual")}
            print(f"{name:<16}" + " | ".join(f"{w} " + "  ".join(f"{k} {v['mean']:.3f}+-{v['std']:.3f}" for k, v in out["summary"][name][w].items())
                                             for w in ("reported", "actual")), flush=True)
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(out, fh, indent=2)


if __name__ == "__main__":
    main()
