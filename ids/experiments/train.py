#!/usr/bin/env python3
"""
Train and evaluate the L2 XGBoost detector on VeReMi NextGen.

Protocol (fixes the notebook problems in ids/docs/audit.md §N):
  * duplicate receptions removed; labels = per-message attacker flag
  * vehicle-ID split: a sender is in train, validation or test, never two of them
    (stratified by "ever an attacker"); 70 / 10 / 20 % of senders
  * road map (--map-source): "reference" = the RSU's road geometry, learned from the
    attack-free reference run (`normal` scenario, all vehicles; no speed profile);
    "train" = strict ablation, benign messages of TRAIN senders only (unmapped roads
    used only by test vehicles then look off-road);
    "separate" = benign traffic in --map-csv (another time window of the same road),
    without any vehicle that also occurs in --csv, so no evaluated vehicle shapes the map;
    "none" = ablation without road-map features
  * features from ids.core.features.extract_veremi (same code as the live service),
    one sample per message (window over the history so far)
  * every attack type weighs the same in training (Sybil's 18k one-message
    ghosts would otherwise dominate and teach "a first message is an attack")
  * operating threshold: the lowest score at which at most --max-far of benign
    vehicle traces would be alerted, measured on out-of-fold scores of all
    train+validation vehicles (4-fold, grouped by vehicle). Benign traces of one
    vehicle repeat across the 15 scenario files, so the validation split alone
    (~40 vehicles) gives a very noisy threshold.
  * repeated over --seeds different splits → mean ± std

    python -m ids.experiments.train --csv dataset/veremi_ng_train.csv --seeds 5
"""

from __future__ import annotations

import argparse
import json
import os
import time
from concurrent.futures import ProcessPoolExecutor
from datetime import datetime, timezone

import numpy as np
import pandas as pd
import xgboost as xgb
from sklearn.metrics import (accuracy_score, f1_score, matthews_corrcoef, precision_recall_curve,
                             precision_score, recall_score, roc_auc_score)
from sklearn.model_selection import GroupKFold, train_test_split

from ids import __version__, config
from ids.core.features import WINDOW_FEATURES, build_veremi_road_map, dedupe_veremi, extract_veremi
from ids.core.roadmap import RoadMap

RESULTS_DIR = os.path.join(os.path.dirname(__file__), "results")
FEATURE_VERSION = f"v5-{len(WINDOW_FEATURES)}"   # bump when features.py or roadmap.py change (v5: dedupe by send time)
DEDUP_FILE = "veremi_dedup_v5.pkl"


def split_senders(df: pd.DataFrame, seed: int) -> dict[str, list[str]]:
    attacker = df.groupby(df.sender_id.astype(str))["label"].max()
    senders, strat = attacker.index.values, attacker.values
    tv, test = train_test_split(senders, test_size=0.2, random_state=seed, stratify=strat)
    train, val = train_test_split(tv, test_size=0.125, random_state=seed, stratify=attacker.loc[tv].values)
    return {"train": sorted(train), "val": sorted(val), "test": sorted(test)}


def separate_road_map(map_csv: str, exclude: set[str]) -> RoadMap:
    """Road map from the benign traffic of `map_csv`, without the `exclude` vehicles."""
    df = dedupe_veremi(pd.read_csv(map_csv))
    df = df[(df.label == 0) & ~df.sender_id.astype(str).isin(exclude)]
    return build_veremi_road_map(df)


def prepare_seed(args) -> str:
    """Worker: split, build the road map from train senders, extract features. Cached."""
    dedup_path, seed, cache_dir, map_source, map_csv = args
    out = os.path.join(cache_dir, f"seed{seed}_{FEATURE_VERSION}_{map_source}.npz")
    if os.path.exists(out):
        return out
    df = pd.read_pickle(dedup_path)
    split = split_senders(df, seed)
    first = os.path.join(cache_dir, f"seed0_{FEATURE_VERSION}_{map_source}.npz")
    if map_source != "train" and seed != 0 and os.path.exists(first):
        # the map, and so the features, do not depend on the split: reuse seed 0's
        d = dict(np.load(first, allow_pickle=True))
        np.savez_compressed(out, **dict(d, split=json.dumps(split)))
        return out
    if map_source == "reference":
        road_map = build_veremi_road_map(df[df.attack_type == "normal"])
    elif map_source == "separate":
        road_map = separate_road_map(map_csv, set(df.sender_id.astype(str)))
    elif map_source == "none":
        road_map = None
    else:
        road_map = build_veremi_road_map(df, split["train"])
    X, y, meta = extract_veremi(df, dedupe=False, road_map=road_map)
    map_path = out.replace(".npz", "_map.npz")
    if road_map is None:
        map_path = ""
    else:
        road_map.save(map_path)
    np.savez_compressed(out, X=X, y=y, sender_id=meta.sender_id.values.astype(str),
                        scenario=meta.scenario.values.astype(str), feature_names=np.array(WINDOW_FEATURES),
                        split=json.dumps(split), map_path=map_path)
    return out


def metrics(y_true, score, thr) -> dict:
    pred = (score >= thr).astype(int)
    tn = int(((pred == 0) & (y_true == 0)).sum())
    fp = int(((pred == 1) & (y_true == 0)).sum())
    return {
        "accuracy": accuracy_score(y_true, pred), "precision": precision_score(y_true, pred, zero_division=0),
        "recall": recall_score(y_true, pred, zero_division=0), "f1": f1_score(y_true, pred, zero_division=0),
        "roc_auc": roc_auc_score(y_true, score) if len(set(y_true)) > 1 else None,
        "mcc": matthews_corrcoef(y_true, pred), "specificity": tn / max(tn + fp, 1),
        "n": int(len(y_true)), "positives": int(y_true.sum()),
    }


def balanced_weights(y: np.ndarray, scenario: np.ndarray) -> np.ndarray:
    """Benign messages weigh 1; each attack scenario's attacker messages together
    weigh (benign total / number of attack scenarios)."""
    w = np.ones(len(y), dtype=np.float32)
    attack_sc = sorted(set(scenario[y == 1]))
    share = (y == 0).sum() / max(len(attack_sc), 1)
    for sc in attack_sc:
        m = (y == 1) & (scenario == sc)
        w[m] = share / m.sum()
    return w


def vehicle_scores(score, y, sender, scenario) -> pd.DataFrame:
    """One row per vehicle trace (sender within a scenario): attacker flag and max score."""
    df = pd.DataFrame({"p": score, "y": y, "veh": pd.Series(scenario).str.cat(pd.Series(sender), sep="|")})
    return df.groupby("veh").agg(y=("y", "max"), p=("p", "max"))


SYBIL_SCENARIO = "trafficCongestionSybil"


def non_sybil_metrics(v: pd.DataFrame, thr: float, seed: int, resamples: int = 5000) -> dict:
    """Vehicle-level metrics without the Sybil scenario, whose one-message ghosts are
    ~94 % of all attacker traces. The 95 % intervals resample *vehicles*, because one
    vehicle has a trace in every scenario file."""
    scen_veh = v.index.str.split("|", n=1)
    v = pd.DataFrame({"y": v.y.values, "p": v.p.values, "veh": scen_veh.str[1], "sc": scen_veh.str[0]})
    sybil = v[(v.sc == SYBIL_SCENARIO) & (v.y == 1)]
    v = v[v.sc != SYBIL_SCENARIO]
    hit, att = v.p >= thr, v.y == 1
    counts = pd.DataFrame({"veh": v.veh, "a": att, "ah": att & hit, "b": ~att, "bh": ~att & hit}) \
        .groupby("veh").sum().values
    idx = np.random.default_rng(seed).integers(0, len(counts), (resamples, len(counts)))
    a, ah, b, bh = counts[idx].sum(axis=1).T
    ci = lambda x: [float(q) for q in np.nanpercentile(x, [2.5, 97.5])]  # noqa: E731
    return {"traces": int(len(v)), "attackers": int(att.sum()), "unique_vehicles": int(v.veh.nunique()),
            "unique_attackers": int(v.veh[att].nunique()),
            "detection_rate": float(hit[att].mean()), "detection_rate_ci95": ci(ah / a),
            "false_alarm_rate": float(hit[~att].mean()), "false_alarm_rate_ci95": ci(bh / b),
            "auc": float(roc_auc_score(v.y, v.p)),
            "sybil_detection_rate": float((sybil.p >= thr).mean()) if len(sybil) else None}


def far_threshold(v: pd.DataFrame, max_far: float) -> float:
    """Lowest threshold whose benign-vehicle false-alarm rate is <= max_far."""
    benign = np.sort(v.p[v.y == 0].values)
    if len(benign) == 0:
        return 0.5
    k = int(np.floor(max_far * len(benign)))          # number of benign traces allowed above
    return float(np.nextafter(benign[len(benign) - k - 1], 1.0)) if k < len(benign) else 0.0


def oof_threshold(X, y, sender, scenario, pool: np.ndarray, n_trees: int, seed: int,
                  max_far: float, folds: int = 4) -> float:
    """Threshold from out-of-fold scores: each vehicle is scored by a model that
    never saw it (same hyper-parameters, `n_trees` = the main model's best iteration)."""
    idx = np.flatnonzero(pool)
    groups = sender[idx]
    oof = np.empty(len(idx), dtype=np.float32)
    for k, (fit, hold) in enumerate(GroupKFold(n_splits=folds).split(idx, groups=groups)):
        f, h = idx[fit], idx[hold]
        m = xgb.XGBClassifier(n_estimators=n_trees, max_depth=8, learning_rate=0.08, subsample=0.8,
                              colsample_bytree=0.7, min_child_weight=2, tree_method="hist",
                              random_state=seed * 10 + k, n_jobs=-1)
        m.fit(X[f], y[f], sample_weight=balanced_weights(y[f], scenario[f]))
        oof[hold] = m.get_booster().inplace_predict(X[h])
    return far_threshold(vehicle_scores(oof, y[idx], sender[idx], scenario[idx]), max_far)


def run_seed(cache_path: str, seed: int, max_far: float):
    d = np.load(cache_path, allow_pickle=True)  # our own cache; string columns are object arrays
    assert list(d["feature_names"]) == WINDOW_FEATURES, "stale feature cache — delete it"
    X, y = d["X"], d["y"]
    sender, scenario = d["sender_id"].astype(str), d["scenario"].astype(str)
    split = json.loads(str(d["split"]))
    tr, va, te = (np.isin(sender, split[k]) for k in ("train", "val", "test"))

    model = xgb.XGBClassifier(
        n_estimators=800, max_depth=8, learning_rate=0.08, subsample=0.8, colsample_bytree=0.7,
        min_child_weight=2, tree_method="hist", eval_metric="logloss", early_stopping_rounds=50,
        random_state=seed, n_jobs=-1,
    )
    t0 = time.perf_counter()
    model.fit(X[tr], y[tr], sample_weight=balanced_weights(y[tr], scenario[tr]),
              eval_set=[(X[va], y[va])], sample_weight_eval_set=[balanced_weights(y[va], scenario[va])],
              verbose=False)
    train_s = time.perf_counter() - t0

    # The deployed model must be exactly the one the threshold was tuned on:
    # cut the booster at the early-stopping best iteration and use it everywhere.
    booster = model.get_booster()[: model.best_iteration + 1]
    threshold = oof_threshold(X, y, sender, scenario, tr | va, model.best_iteration + 1, seed, max_far)

    p_te = booster.inplace_predict(X[te])
    sc_te = scenario[te]
    veh = vehicle_scores(p_te, y[te], sender[te], sc_te)
    veh["scenario"] = veh.index.str.split("|").str[0]
    per_scenario = {}
    for sc in sorted(set(scenario)):
        m = sc_te == sc
        yt, pred = y[te][m], p_te[m] >= threshold
        vs = veh[veh.scenario == sc]
        per_scenario[sc] = {
            "attack_messages": int(yt.sum()),
            "recall": float(pred[yt == 1].mean()) if yt.sum() else None,
            "benign_fpr": float(pred[yt == 0].mean()) if (yt == 0).any() else None,
            "vehicle_detection": float((vs.p[vs.y == 1] >= threshold).mean()) if (vs.y == 1).any() else None,
            "vehicle_far": float((vs.p[vs.y == 0] >= threshold).mean()) if (vs.y == 0).any() else None,
        }
    vehicle = {"traces": int(len(veh)), "attackers": int(veh.y.sum()),
               "detection_rate": float((veh.p[veh.y == 1] >= threshold).mean()),
               "false_alarm_rate": float((veh.p[veh.y == 0] >= threshold).mean()),
               "auc": float(roc_auc_score(veh.y, veh.p))}

    one = X[te][:1].astype(np.float32)
    t0 = time.perf_counter()
    for _ in range(500):
        booster.inplace_predict(one)
    latency_ms = (time.perf_counter() - t0) / 500 * 1000

    return booster, threshold, str(d["map_path"]), {
        "seed": seed, "threshold": threshold, "best_iteration": int(model.best_iteration),
        "train_seconds": round(train_s, 1), "inference_ms_per_message": round(latency_ms, 4),
        "test_senders": split["test"],
        "split": {"train_messages": int(tr.sum()), "val_messages": int(va.sum()), "test_messages": int(te.sum()),
                  "train_senders": len(split["train"]), "test_senders": len(split["test"])},
        "test": metrics(y[te], p_te, threshold), "test_vehicle": vehicle,
        "test_vehicle_non_sybil": non_sybil_metrics(veh, threshold, seed), "per_scenario": per_scenario,
    }


def summarize(runs: list[dict]) -> dict:
    keys = ["accuracy", "precision", "recall", "f1", "roc_auc", "mcc", "specificity"]
    out = {k: {"mean": float(np.mean([r["test"][k] for r in runs])),
               "std": float(np.std([r["test"][k] for r in runs]))} for k in keys}
    veh = {k: {"mean": float(np.mean([r["test_vehicle"][k] for r in runs])),
               "std": float(np.std([r["test_vehicle"][k] for r in runs]))}
           for k in ("detection_rate", "false_alarm_rate", "auc")}

    ns = {k: {"mean": float(np.mean(x)), "std": float(np.std(x))}
          for k in ("detection_rate", "false_alarm_rate", "auc", "sybil_detection_rate", "unique_vehicles")
          if None not in (x := [r["test_vehicle_non_sybil"][k] for r in runs])}

    def agg(sc, key):
        vals = [r["per_scenario"][sc][key] for r in runs if r["per_scenario"][sc][key] is not None]
        return (float(np.mean(vals)), float(np.std(vals))) if vals else (None, None)

    scen = {}
    for sc in runs[0]["per_scenario"]:
        rec, fpr, vdr, vfar = agg(sc, "recall"), agg(sc, "benign_fpr"), agg(sc, "vehicle_detection"), agg(sc, "vehicle_far")
        scen[sc] = {"recall_mean": rec[0], "recall_std": rec[1], "benign_fpr_mean": fpr[0],
                    "vehicle_detection_mean": vdr[0], "vehicle_detection_std": vdr[1],
                    "vehicle_far_mean": vfar[0]}
    return {"overall": out, "vehicle": veh, "vehicle_non_sybil": ns, "per_scenario": scen}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--csv", required=True)
    ap.add_argument("--seeds", type=int, default=5)
    ap.add_argument("--cache-dir", default="dataset/cache")
    ap.add_argument("--workers", type=int, default=min(5, os.cpu_count() or 1))
    ap.add_argument("--map-source", choices=["reference", "train", "separate", "none"],
                    default="reference")
    ap.add_argument("--map-csv", default="dataset/veremi_ng_validation_normal.csv",
                    help="benign traffic for --map-source separate (convert_veremi_nextgen --baseline Validation)")
    ap.add_argument("--max-far", type=float, default=0.01,
                    help="target share of benign vehicle traces with an ML alert (chosen on validation)")
    ap.add_argument("--out", default=os.path.join(RESULTS_DIR, "xgb_veremi.json"))
    ap.add_argument("--model-dir", default=os.path.join(RESULTS_DIR, "models", "xgb"))
    args = ap.parse_args()

    t0 = time.perf_counter()
    os.makedirs(args.cache_dir, exist_ok=True)
    dedup_path = os.path.join(args.cache_dir, DEDUP_FILE)
    if not os.path.exists(dedup_path):
        dedupe_veremi(pd.read_csv(args.csv)).to_pickle(dedup_path)
    with ProcessPoolExecutor(max_workers=args.workers) as pool:
        jobs = [(dedup_path, s, args.cache_dir, args.map_source, args.map_csv) for s in range(args.seeds)]
        caches = list(pool.map(prepare_seed, jobs[:1])) + list(pool.map(prepare_seed, jobs[1:]))
    print(f"features ready for {args.seeds} splits [{time.perf_counter() - t0:.0f}s]")

    runs, first = [], None
    for seed, cache in enumerate(caches):
        model, thr, map_path, r = run_seed(cache, seed, args.max_far)
        runs.append(r)
        first = first or (model, thr, map_path, r)
        t, v = r["test"], r["test_vehicle"]
        print(f"seed {seed}: msg F1 {t['f1']:.4f} AUC {t['roc_auc']:.4f} MCC {t['mcc']:.4f} spec {t['specificity']:.4f} | "
              f"vehicle DR {v['detection_rate']:.4f} FAR {v['false_alarm_rate']:.4f} | thr {thr:.4f}", flush=True)

    summary = summarize(runs)
    model, thr, map_path, r0 = first
    imp = model.get_score(importance_type="gain")
    top = sorted(((WINDOW_FEATURES[int(k[1:])] if k.startswith("f") and k[1:].isdigit() else k, v)
                  for k, v in imp.items()), key=lambda kv: -kv[1])[:15]

    os.makedirs(args.model_dir, exist_ok=True)
    model.save_model(os.path.join(args.model_dir, "xgb_model.json"))   # booster cut at best iteration
    if map_path:
        RoadMap.load(map_path).save(os.path.join(args.model_dir, "road_map.npz"))
    manifest = {
        "model": "xgboost", "file": "xgb_model.json", "road_map": "road_map.npz" if map_path else None,
        "feature_names": WINDOW_FEATURES, "window_size": config.WINDOW_SIZE, "threshold": thr,
        "trained_on": f"{os.path.basename(args.csv)} (deduplicated, vehicle-ID split, seed 0)",
        "map_source": args.map_source,
        "max_vehicle_far_target": args.max_far,
        "created": datetime.now(timezone.utc).isoformat(), "ids_version": __version__,
        "metrics": r0["test"],
    }
    with open(os.path.join(args.model_dir, "manifest.json"), "w", encoding="utf-8") as fh:
        json.dump(manifest, fh, indent=2)
    # vehicles this model never saw — the only fair set for pipeline-level evaluation
    with open(os.path.join(args.model_dir, "test_senders.json"), "w", encoding="utf-8") as fh:
        json.dump(r0["test_senders"], fh)

    result = {"experiment": "xgb_veremi", "feature_version": FEATURE_VERSION, "ids_version": __version__,
              "map_source": args.map_source, "max_vehicle_far_target": args.max_far,
              "seeds": args.seeds, "summary": summary,
              "runs": [{k: v for k, v in r.items() if k != "test_senders"} for r in runs],
              "top_features_gain": top, "created": datetime.now(timezone.utc).isoformat()}
    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as fh:
        json.dump(result, fh, indent=2)

    o = summary["overall"]
    print("\nmessage level, mean +- std: " + "  ".join(f"{k} {v['mean']:.4f}+-{v['std']:.4f}" for k, v in o.items()))
    print("vehicle level, mean +- std: " + "  ".join(f"{k} {v['mean']:.4f}+-{v['std']:.4f}"
                                                     for k, v in summary["vehicle"].items()))
    fmt = lambda x, p=3: "-" if x is None else f"{x:.{p}f}"  # noqa: E731
    print(f"{'scenario':<28}{'msg recall':>11}{'msg FPR':>9}{'veh DR':>8}{'veh FAR':>9}")
    for sc, v in summary["per_scenario"].items():
        print(f"{sc:<28}{fmt(v['recall_mean']):>11}{fmt(v['benign_fpr_mean'], 4):>9}"
              f"{fmt(v['vehicle_detection_mean']):>8}{fmt(v['vehicle_far_mean'], 4):>9}")
    print("top features:", ", ".join(f for f, _ in top[:10]))
    print(f"wrote {args.out} and model to {args.model_dir}  [{time.perf_counter() - t0:.0f}s total]")


if __name__ == "__main__":
    main()
