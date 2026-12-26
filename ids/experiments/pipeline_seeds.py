#!/usr/bin/env python3
"""
The complete pipeline and the fusion ablation with every trained classifier.

separate_map.py replays the pipeline with training seed 0 only. Here the same replay is
done with the classifiers of all five training seeds, so that the pipeline results are a
mean over training runs as well. Road map, thresholds and messages are the same.

Seed 0 is repeated as a check: it must give the stored result for every vehicle.
Finished seeds are kept. Needs a finished run of separate_map.py (features and models).

    python -m ids.experiments.pipeline_seeds                  # both roads, ~40 min
    python -m ids.experiments.pipeline_seeds --data highway

Output: results/official_split/separate_map/separate/seeds/<data>_seed<k>.json and
pipeline_seeds.json (mean, standard deviation and every run).
"""

from __future__ import annotations

import argparse
import os

import numpy as np
import pandas as pd

from ids.experiments import fusion_ablation, official_split as o, separate_map as sm
from ids.experiments.heldout_map_report import pipeline_summary
from ids.experiments.train import SYBIL_SCENARIO

SRC = os.path.join(sm.OUT, "separate")
OUT = os.path.join(SRC, "seeds")
KEYS = ("detected_pct", "revoked_pct", "unique_honest_alerted", "honest_revoked_vehicles", "median_of_scenario_median_time_to_revoke_s")


def job(args) -> tuple[list[dict], int]:
    data, scenario, limits, seed = args
    sm.set_limits(limits)
    det = sm.MapDetector(data, scenario, "separate", data, seed)
    rows = fusion_ablation.run_policies(data, scenario, det)
    sm.set_limits(None)
    return rows, det.misses


def check_seed_0(data: str, v: pd.DataFrame) -> None:
    stored = pd.read_csv(os.path.join(SRC, f"pipeline_vehicles_{data}.csv"), dtype={"vehicle": str})
    stored = stored[stored.variant == sm.main_variant(sm.read_json(os.path.join(SRC, f"pipeline_{data}.json")))]
    both = v[(v.policy == "fusion") & (v.layers == "rules + ML")].merge(stored, on=["scenario", "vehicle"],
                                                                      suffixes=("", "_stored"), validate="1:1")
    if len(both) != len(stored) or (both.alerted != both.alerted_stored).any() or (both.revoked != both.revoked_stored).any():
        raise SystemExit(f"{data}: seed 0 does not reproduce the stored pipeline results")
    sm.log(f"{data} seed 0: all {len(both):,} (file, vehicle) pairs equal the stored result")


def run(data: str, seed: int, workers: int) -> dict:
    limits = sm.read_json(os.path.join(SRC, "urban_thresholds.json"))["limits"] if data == "urban" else None
    jobs = sorted(((data, sc, limits, seed) for sc in o.scenarios(data)), key=lambda j: j[1] != SYBIL_SCENARIO)
    with sm.ProcessPoolExecutor(workers) as pool:
        done = list(pool.map(job, jobs))
    v = pd.DataFrame([r for rows, _ in done for r in rows])
    if seed == 0:
        check_seed_0(data, v)
    unseen = o.unseen_vehicles(data)
    system = v[(v.policy == "fusion") & (v.layers == "rules + ML")]
    out = {"seed": seed, "threshold": o.load_model(data, "separate", seed=seed)[1],
           "windows_scored_outside_the_batch": sum(n for _, n in done),
           "all_test_vehicles": pipeline_summary(system), "unseen_test_vehicles": pipeline_summary(system[system.vehicle.isin(unseen)])}
    out["fusion"] = fusion_ablation.summarise(data, v)                    # also corrects the labels in v
    system = v[(v.policy == "fusion") & (v.layers == "rules + ML")]
    out["all_corrected_labels"] = pipeline_summary(system)
    out["unseen_corrected_labels"] = pipeline_summary(system[system.vehicle.isin(unseen)])
    return out


def combine(runs: list[dict]) -> dict:
    def stats(rows: list[dict]) -> dict:
        res = {}
        for k in KEYS:
            x = [len(r[k]) if isinstance(r[k], dict) else r[k] for r in rows]
            res["unique_honest_revoked" if k == "honest_revoked_vehicles" else k] = {
                "mean": float(np.mean(x)), "std": float(np.std(x, ddof=1)) if len(x) > 1 else None, "runs": x}
        res["unique_honest"] = rows[0]["unique_honest"]
        res["honest_revoked_in_any_run"] = len(set().union(*(r["honest_revoked_vehicles"] for r in rows)))
        return res
    out = {"seeds": [r["seed"] for r in runs]}
    for k in ("all_test_vehicles", "unseen_test_vehicles", "all_corrected_labels", "unseen_corrected_labels"):
        out[k] = stats([r[k] for r in runs])
    out["fusion"] = {layers: {p: stats([r["fusion"][layers][p] for r in runs]) for p in runs[0]["fusion"][layers]}
                     for layers in ("rules + ML", "rules only")}
    for name in ("detected_pct_per_attack", "revoked_pct_per_attack"):
        t = pd.DataFrame([r["fusion"]["rules + ML"]["fusion"][name] for r in runs])
        out[name] = {a: {"mean": float(t[a].mean()), "std": float(t[a].std()), "runs": t[a].tolist()} for a in t}
    return out


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--data", choices=["highway", "urban"], help="default: both")
    ap.add_argument("--seeds", type=int, default=5)
    ap.add_argument("--workers", type=int, default=2, help="2 is safe with 16 GB of memory")
    args = ap.parse_args()
    for data in [args.data] if args.data else ["highway", "urban"]:
        for seed in range(args.seeds):
            path = os.path.join(OUT, f"{data}_seed{seed}.json")
            if not os.path.exists(path):
                sm.log(f"{data}, training seed {seed}")
                sm.write_json(path, run(data, seed, args.workers))
    res = {}
    for data in ("highway", "urban"):
        paths = [os.path.join(OUT, f"{data}_seed{s}.json") for s in range(args.seeds)]
        if all(map(os.path.exists, paths)):
            res[data] = combine([sm.read_json(p) for p in paths])
            c = res[data]["all_corrected_labels"]
            sm.log(data, {k: (round(x["mean"], 2), round(x["std"], 2), x["runs"]) for k, x in c.items() if isinstance(x, dict)})
    sm.write_json(os.path.join(SRC, "pipeline_seeds.json"), res)
    sm.log("finished")


if __name__ == "__main__":
    main()
