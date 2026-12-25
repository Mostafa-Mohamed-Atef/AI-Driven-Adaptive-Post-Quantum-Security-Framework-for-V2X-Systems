#!/usr/bin/env python3
"""
Which rule should the Misbehavior Authority use to revoke?

The live rule (scms/misbehavior_authority.py) revokes on two reports from two
detection layers, or on three reports. The layers are not independent: one glitch
in an honest vehicle's motion fires the physics checks and stays in the
classifier's 20-message window, so a second, ML-only report follows by itself.

  1. crossfit  5 vehicle-disjoint folds: every one of the 482 vehicles (and every
               Sybil ghost) is scored by a model that never saw it.
  2. replay    all VeReMi traffic through the live pipeline with those models,
               recording the alerts (the rule does not influence the alerts).
  3. rules     the recorded alerts under each rule. The rule is chosen on one half
               of the vehicles and confirmed on the other half.
  sensitivity  the replay again with looser ML thresholds, and with the split-0 model
               that revoked an honest vehicle in heldout_map/.
  4. drift     the same rules on simulator traffic whose sensors degrade.

    python -m ids.experiments.revocation_rules            # all steps, cached
    python -m ids.experiments.revocation_rules --step rules
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import pickle
import random
from concurrent.futures import ProcessPoolExecutor

import numpy as np
import pandas as pd

from ids.experiments.train import (DEDUP_FILE, FEATURE_VERSION, RESULTS_DIR, SYBIL_SCENARIO, balanced_weights,
                                   oof_threshold)

CACHE = "dataset/cache"
WORK = os.path.join(CACHE, f"crossfit_{FEATURE_VERSION}_separate")
FEATURES = os.path.join(CACHE, f"seed0_{FEATURE_VERSION}_separate.npz")      # train.py --map-source separate
ROAD_MAP = os.path.join(CACHE, f"seed0_{FEATURE_VERSION}_separate_map.npz")
OUT = os.path.join(RESULTS_DIR, "revocation_rules")
FOLDS = 5
WINDOW_S = 120.0                # the MA's evidence window
ML = "ml"


# ── rules: list of reports (oldest first, within WINDOW_S) -> revoke? ────────

def _layers(reports):
    return {layer for r in reports for layer in r["layers"]}


def _non_ml(reports):
    """Reports that carry physics or cryptographic evidence. Fusion clears its window
    after every alert, so two such reports are two separate observations."""
    return sum(any(layer != ML for layer in r["layers"]) for r in reports)


def two_layers(reports):
    return len(reports) >= 2 and len(_layers(reports)) >= 2


def two_layers_fresh(reports):
    return two_layers(reports) and _non_ml(reports) >= 2


def two_layers_each(reports):
    return sum(len(r["layers"]) >= 2 for r in reports) >= 2


RULES = {
    "current: 2 reports from 2 layers, or 3 reports": lambda r: two_layers(r) or len(r) >= 3,
    "2 layers with physics in 2 reports, or 3 reports": lambda r: two_layers_fresh(r) or len(r) >= 3,
    "2 layers with physics in 2 reports, or 4 reports": lambda r: two_layers_fresh(r) or len(r) >= 4,
    "2 reports each from 2 layers, or 3 reports": lambda r: two_layers_each(r) or len(r) >= 3,
    "3 reports": lambda r: len(r) >= 3,
    "4 reports": lambda r: len(r) >= 4,
    "2 layers only": two_layers,
    "2 layers with physics in 2 reports only": two_layers_fresh,
}


def alert_time(alert: dict) -> float:
    """When the IDS raised the alert (its newest evidence), i.e. when the MA gets the report."""
    return max(e["recv_time"] for e in alert["evidence"]) if "evidence" in alert else alert["time"]


def revocations(alerts: list[dict], rule) -> dict[str, float]:
    """vehicle -> revocation time, one certificate per vehicle."""
    reports, revoked = {}, {}
    for t, a in sorted(((alert_time(a), a) for a in alerts), key=lambda x: x[0]):
        v = a["vehicle_id"]
        if v in revoked:
            continue
        q = [(s, r) for s, r in reports.get(v, []) if t - s <= WINDOW_S] + [(t, a)]
        reports[v] = q
        if rule([r for _, r in q]):
            revoked[v] = t
    return revoked


# ── 1. cross-fitting ─────────────────────────────────────────────────────────

def fit_fold(k: int) -> dict:
    import xgboost as xgb
    from sklearn.model_selection import StratifiedKFold, train_test_split
    model_path, meta_path = os.path.join(WORK, f"fold{k}.json"), os.path.join(WORK, f"fold{k}_meta.json")
    if os.path.exists(meta_path):
        return json.load(open(meta_path, encoding="utf-8"))
    d = np.load(FEATURES, allow_pickle=True)
    X, y, sender, scenario = d["X"], d["y"], d["sender_id"].astype(str), d["scenario"].astype(str)
    ids = pd.DataFrame({"s": sender, "y": y, "ghost": scenario == SYBIL_SCENARIO}).groupby("s").agg(
        y=("y", "max"), ghost=("ghost", "min"))
    strata = ids.y + 2 * ids.ghost
    fit, test = list(StratifiedKFold(FOLDS, shuffle=True, random_state=0).split(ids.index, strata))[k]
    tr_ids, va_ids = train_test_split(ids.index[fit], test_size=0.125, random_state=0, stratify=strata.iloc[fit])
    tr, va = np.isin(sender, tr_ids), np.isin(sender, va_ids)
    model = xgb.XGBClassifier(n_estimators=800, max_depth=8, learning_rate=0.08, subsample=0.8, colsample_bytree=0.7,
                              min_child_weight=2, tree_method="hist", eval_metric="logloss",
                              early_stopping_rounds=50, random_state=k, n_jobs=-1)
    model.fit(X[tr], y[tr], sample_weight=balanced_weights(y[tr], scenario[tr]), eval_set=[(X[va], y[va])],
              sample_weight_eval_set=[balanced_weights(y[va], scenario[va])], verbose=False)
    thr = oof_threshold(X, y, sender, scenario, tr | va, model.best_iteration + 1, k, 0.01)
    model.get_booster()[: model.best_iteration + 1].save_model(model_path)
    meta = {"fold": k, "threshold": thr, "trees": model.best_iteration + 1, "test": list(ids.index[test])}
    json.dump(meta, open(meta_path, "w", encoding="utf-8"))
    print(f"fold {k}: threshold {thr:.4f}, {meta['trees']} trees", flush=True)
    return meta


class CrossFitDetector:
    """Scores a vehicle with the model of the fold that held it out."""
    name = "xgboost"

    def __init__(self, metas):
        import xgboost as xgb
        from ids.core.roadmap import RoadMap
        self.road_map = RoadMap.load(ROAD_MAP)
        self.fold = {s: m["fold"] for m in metas for s in m["test"]}
        self.thresholds = {m["fold"]: m["threshold"] for m in metas}
        self.models = {}
        for m in metas:
            b = xgb.Booster()
            b.load_model(m.get("model") or os.path.join(WORK, f"fold{m['fold']}.json"))
            self.models[m["fold"]] = b
        self.current = 0

    def select(self, sender: str) -> None:
        # a split-0 replay has one model and also streams vehicles outside its test set (not counted)
        self.current = self.fold[sender] if len(self.models) > 1 else next(iter(self.models))

    @property
    def threshold(self) -> float:
        return self.thresholds[self.current]

    def score(self, window) -> float:
        return float(self.models[self.current].inplace_predict(window.reshape(1, -1).astype(np.float32))[0])


# ── 2. replay ────────────────────────────────────────────────────────────────

def replay(job):
    from ids.core.features import veremi_row_to_bsm
    from ids.layers.l0_crypto import CRLCache
    from ids.service import IDSPipeline
    logging.getLogger().setLevel(logging.ERROR)
    scenario, part, metas = job
    det = CrossFitDetector(metas)
    pipe = IDSPipeline(crl=CRLCache(), detector=det)
    first, alerts = {}, []
    for row in part.sort_values("rcvTime", kind="stable").itertuples(index=False):
        bsm = veremi_row_to_bsm(row)
        first.setdefault(bsm.sender_id, bsm.recv_time)
        det.select(bsm.sender_id)
        for a in pipe.process_bsm(bsm):
            alerts.append({"vehicle_id": a["vehicle_id"], "time": alert_time(a), "layers": a["layers"],
                           "kinds": a["kinds"], "first_evidence_time": a["first_evidence_time"]})
    if pipe.ml_errors:
        raise RuntimeError(f"{scenario}: {pipe.ml_errors} ML errors")
    label = part[part.sender_id.isin({s for m in metas for s in m["test"]})].groupby("sender_id")["label"].max()
    return scenario, {"alerts": alerts, "first": first, "attacker": {str(s): int(v) for s, v in label.items()}}


# ── 3. rules on VeReMi ───────────────────────────────────────────────────────

def outcome_table(data: dict, mislabelled: set[str]) -> pd.DataFrame:
    rows = []
    for scenario, d in data.items():
        if scenario == SYBIL_SCENARIO:      # each ghost has its own identity and one message: never revocable here
            d = dict(d, attacker={s: a for s, a in d["attacker"].items() if not a})
        by_rule = {name: revocations(d["alerts"], rule) for name, rule in RULES.items()}
        alerted = {a["vehicle_id"] for a in d["alerts"]}
        for s, a in d["attacker"].items():
            if scenario == "suddenConstantSpeed" and s in mislabelled:
                a = 1
            rows.append({"scenario": scenario, "vehicle": s, "attacker": a, "alerted": s in alerted,
                         **{name: by_rule[name].get(s, np.nan) - d["first"][s] for name in RULES}})
    return pd.DataFrame(rows)


def summarise(t: pd.DataFrame, seed: int = 0, resamples: int = 5000) -> dict:
    out, rng = {}, np.random.default_rng(seed)
    att, hon = t[t.attacker == 1], t[t.attacker == 0]
    for name in RULES:
        a = att.assign(r=att[name].notna()).groupby("vehicle").r.agg(["size", "sum"]).values
        h = hon.assign(r=hon[name].notna()).groupby("vehicle").r.max()
        s = a[rng.integers(0, len(a), (resamples, len(a)))].sum(axis=1)
        out[name] = {
            "attacker_traces": len(att), "attackers_revoked": int(att[name].notna().sum()),
            "attackers_revoked_pct": round(100 * att[name].notna().mean(), 1),
            "attackers_revoked_ci95": [round(float(q), 1) for q in np.percentile(100 * s[:, 1] / s[:, 0], [2.5, 97.5])],
            "honest_vehicles": int(len(h)), "honest_vehicles_revoked": int(h.sum()),
            "honest_traces": len(hon), "honest_traces_revoked": int(hon[name].notna().sum()),
            "median_time_to_revoke_s": round(float(att[name].median()), 1),
        }
    return out


# ── sensitivity: is the result a matter of one model and one threshold? ──────

THRESHOLDS = (0.9732921719551086, 0.95, 0.90)    # the split-0 model's threshold, then two looser ones


def sensitivity(workers: int, df: pd.DataFrame, metas: list[dict], mislabelled: set[str]) -> dict:
    """The Sybil file is left out: its honest traffic is the same as in the other files."""
    df = df[df.attack_type != SYBIL_SCENARIO]
    split0 = os.path.join(RESULTS_DIR, "models", "xgb_map_separate")
    manifest = json.load(open(os.path.join(split0, "manifest.json"), encoding="utf-8"))
    test = json.load(open(os.path.join(split0, "test_senders.json"), encoding="utf-8"))
    test = [str(s) for s in (test["senders"] if isinstance(test, dict) else test)]
    variants = {f"cross-fitted, threshold {t:.3f}": ([dict(m, threshold=t) for m in metas], df) for t in THRESHOLDS}
    variants["split-0 model, its own test vehicles"] = (
        [{"fold": 0, "threshold": manifest["threshold"], "test": test, "model": os.path.join(split0, manifest["file"])}],
        df)     # every vehicle is replayed (neighbour features), only the test vehicles are counted
    jobs = [((name, sc), (sc, part, m)) for name, (m, d) in variants.items()
            for sc, part in d.groupby("attack_type", sort=True)]
    with ProcessPoolExecutor(workers) as pool:
        done = list(pool.map(replay, [j for _, j in jobs]))
    out = {}
    for name in variants:
        t = outcome_table({sc: d for ((n, _), _), (sc, d) in zip(jobs, done) if n == name}, mislabelled)
        hon = t[t.attacker == 0]
        res = summarise(t)
        for rule in RULES:
            res[rule]["honest_revoked"] = {v: int(n) for v, n in hon[hon[rule].notna()].groupby("vehicle").size().items()}
        out[name] = {"honest_vehicles_alerted": int(hon[hon.alerted].vehicle.nunique()), "rules": res}
    return out


# ── 4. drift ─────────────────────────────────────────────────────────────────

def drift(job) -> dict:
    from ids.experiments import adaptation_eval as ae
    logging.getLogger().setLevel(logging.ERROR)
    seed, adaptive = job
    detector, reference = ae.load_detector("ids/artifacts"), ae.Reference.load("ids/artifacts")
    plan, rng = ae.plan_traffic(5400.0, 8.0, 0.0, seed), random.Random(seed)
    attacks = {p["id"]: rng.choice(ae.MIXED_ATTACKS) for p in plan if rng.random() < 0.05}
    policies = {name: (lambda alerts, rule=rule: revocations(alerts, rule)) for name, rule in RULES.items()}
    r = ae.run(plan, attacks, detector, reference, adaptive, 5400.0, 1800.0, (0.6, 0.3, 10.0), policies=policies)
    keep = ("benign_vehicles", "benign_alerted", "benign_revoked", "attackers", "attackers_revoked", "by_policy")
    return {"seed": seed, "adaptive": adaptive,
            **{p: {k: r[p][k] for k in keep} for p in ("phase_1", "phase_2")}}


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--step", choices=["all", "crossfit", "replay", "rules", "sensitivity", "drift"], default="all")
    ap.add_argument("--workers", type=int, default=3)
    args = ap.parse_args()
    os.makedirs(WORK, exist_ok=True)
    os.makedirs(OUT, exist_ok=True)
    run = lambda s: args.step in ("all", s)  # noqa: E731
    alerts_path = os.path.join(WORK, "alerts.pkl")

    if run("crossfit"):
        with ProcessPoolExecutor(2) as pool:
            list(pool.map(fit_fold, range(FOLDS)))
    if run("replay"):
        metas = [json.load(open(os.path.join(WORK, f"fold{k}_meta.json"), encoding="utf-8")) for k in range(FOLDS)]
        df = pd.read_pickle(os.path.join(CACHE, DEDUP_FILE))
        jobs = [(sc, part, metas) for sc, part in df.groupby("attack_type", sort=True)]
        with ProcessPoolExecutor(args.workers) as pool:
            data = dict(pool.map(replay, jobs))
        pickle.dump(data, open(alerts_path, "wb"))
    if run("rules"):
        from ids.experiments.heldout_map_report import mislabelled_vehicles
        df = pd.read_pickle(os.path.join(CACHE, DEDUP_FILE))
        t = outcome_table(pickle.load(open(alerts_path, "rb")), mislabelled_vehicles(df))
        t.to_csv(os.path.join(OUT, "vehicles.csv"), index=False)
        vehicles = np.array(sorted(t.vehicle.unique()))
        half = set(np.random.default_rng(0).permutation(vehicles)[: len(vehicles) // 2])
        res = {"labels": "suddenConstantSpeed labels corrected; Sybil ghosts excluded",
               "honest_traces_alerted": int(t[(t.attacker == 0)].alerted.sum()),
               "all": summarise(t), "choose_half": summarise(t[t.vehicle.isin(half)]),
               "confirm_half": summarise(t[~t.vehicle.isin(half)]),
               "revoked_pct_per_attack": {n: (100 * t[t.attacker == 1].groupby("scenario")[n].count()
                                              / t[t.attacker == 1].groupby("scenario").size()).round(1).to_dict()
                                          for n in RULES}}
        json.dump(res, open(os.path.join(OUT, "veremi.json"), "w", encoding="utf-8"), indent=2)
        for part in ("all", "choose_half", "confirm_half"):
            print(f"\n{part}")
            print(pd.DataFrame(res[part]).T.drop(columns=["attacker_traces", "honest_traces"]).to_string())
    if run("sensitivity"):
        from ids.experiments.heldout_map_report import mislabelled_vehicles
        metas = [json.load(open(os.path.join(WORK, f"fold{k}_meta.json"), encoding="utf-8")) for k in range(FOLDS)]
        df = pd.read_pickle(os.path.join(CACHE, DEDUP_FILE))
        res = sensitivity(args.workers, df, metas, mislabelled_vehicles(df))
        json.dump(res, open(os.path.join(OUT, "sensitivity.json"), "w", encoding="utf-8"), indent=2)
        for name, v in res.items():
            print(f"\n{name}: honest vehicles alerted {v['honest_vehicles_alerted']}")
            for n, x in v["rules"].items():
                print(f"   {n:<50} attackers {x['attackers_revoked']}/{x['attacker_traces']} {x['attackers_revoked_pct']}%"
                      f"  honest {x['honest_vehicles_revoked']}/{x['honest_vehicles']} {x['honest_revoked']}")
    if run("drift"):
        jobs = [(s, a) for s in (11, 12, 13) for a in (False, True)]
        with ProcessPoolExecutor(args.workers) as pool:
            rows = list(pool.map(drift, jobs))
        json.dump(rows, open(os.path.join(OUT, "drift.json"), "w", encoding="utf-8"), indent=2)
        for r in rows:
            print(r["seed"], "adaptive" if r["adaptive"] else "static", "honest", r["phase_2"]["benign_vehicles"],
                  "attackers", r["phase_2"]["attackers"], "stored rule", r["phase_2"]["benign_revoked"])
            for n, x in r["phase_2"]["by_policy"].items():
                print(f"   {n:<52} honest revoked {x['benign_revoked']:>4}  attackers revoked {x['attackers_revoked']:>3}")


if __name__ == "__main__":
    main()
