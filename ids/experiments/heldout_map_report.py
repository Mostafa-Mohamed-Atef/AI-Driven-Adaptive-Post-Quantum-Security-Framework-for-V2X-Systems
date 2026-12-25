#!/usr/bin/env python3
"""
Summary of the separate-traffic road-map experiment (results/heldout_map/):

  * physics thresholds: how often each L1 rule fires on benign traffic of vehicles
    that are in none of our training or test data (Validation partition);
  * pipeline results per variant, with 95 % intervals that resample vehicles, for
    the official labels and with the mislabelled suddenConstantSpeed attackers
    counted as attackers (claimed speed > 1 m/s off the benign replay, label 0).

Inputs: evaluate.py --vehicles-out CSVs, see ids/docs/paper2_changes_for_editor.md.

    python -m ids.experiments.heldout_map_report
"""

from __future__ import annotations

import json
import os

import numpy as np
import pandas as pd

from ids.core.features import FeatureExtractor, dedupe_veremi, veremi_row_to_bsm
from ids.experiments.train import RESULTS_DIR, SYBIL_SCENARIO
from ids.layers.l1_plausibility import PlausibilityChecker

OUT = os.path.join(RESULTS_DIR, "heldout_map")
SCS = "suddenConstantSpeed"
LABEL_THRESHOLD_MPS = 1.0       # the dataset generator's significance threshold for this attack


def rule_rates(df: pd.DataFrame) -> dict:
    ext, chk, fired = FeatureExtractor(), PlausibilityChecker(), {}
    for row in df.sort_values("rcvTime", kind="stable").itertuples(index=False):
        bsm = veremi_row_to_bsm(row)
        for kind in {e.kind for e in chk.check(bsm, ext.process(bsm))}:
            fired[kind] = fired.get(kind, 0) + 1
    return {"messages": len(df), "vehicles": int(df.sender_id.nunique()),
            "fires_pct_of_messages": {k: round(100 * n / len(df), 3) for k, n in sorted(fired.items())}}


def mislabelled_vehicles(df: pd.DataFrame) -> set[str]:
    """Vehicles with an altered speed but not one message labelled malicious."""
    scs, normal = df[df.attack_type == SCS], df[df.attack_type == "normal"]
    m = scs.merge(normal[["sender_id", "rcvTime", "spd"]], on=["sender_id", "rcvTime"], suffixes=("", "_true"))
    wrong = m[((m.spd - m.spd_true).abs() > LABEL_THRESHOLD_MPS) & (m.label == 0)]
    return set(wrong.sender_id) - set(scs[scs.label == 1].sender_id)


def pipeline_summary(v: pd.DataFrame, resamples: int = 5000) -> dict:
    att = v[(v.scenario != SYBIL_SCENARIO) & (v.attacker == 1)]
    honest = v[v.attacker == 0]
    c = att.groupby("vehicle")[["attacker", "alerted", "revoked"]].sum().values
    s = c[np.random.default_rng(0).integers(0, len(c), (resamples, len(c)))].sum(axis=1)
    ci = lambda k: [round(float(q), 1) for q in np.percentile(100 * s[:, k] / s[:, 0], [2.5, 97.5])]  # noqa: E731
    per_scenario = att[att.revoked == 1].groupby("scenario").time_to_revoke_s.median()
    return {
        "attackers": len(att), "unique_attackers": len(c),
        "detected": int(att.alerted.sum()), "detected_pct": round(100 * att.alerted.mean(), 1), "detected_ci95": ci(1),
        "revoked": int(att.revoked.sum()), "revoked_pct": round(100 * att.revoked.mean(), 1), "revoked_ci95": ci(2),
        "median_of_scenario_median_time_to_revoke_s": round(float(per_scenario.median()), 1),
        "honest_traces": len(honest), "unique_honest": int(honest.vehicle.nunique()),
        "honest_alerted": int(honest.alerted.sum()),
        "unique_honest_alerted": int(honest[honest.alerted == 1].vehicle.nunique()),
        "honest_revoked": int(honest.revoked.sum()),
        "honest_revoked_vehicles": {k: int(n) for k, n in honest[honest.revoked == 1].groupby("vehicle").size().items()},
    }


def main() -> None:
    df = dedupe_veremi(pd.read_csv("dataset/veremi_ng_train.csv"))
    sep = dedupe_veremi(pd.read_csv("dataset/veremi_ng_validation_normal.csv"))
    sep = sep[~sep.sender_id.isin(set(df.sender_id))]
    wrong = mislabelled_vehicles(df)
    out = {"physics_rules": {"separate_vehicles": rule_rates(sep), "our_data": rule_rates(df[df.attack_type == "normal"])},
           "mislabelled_vehicles": sorted(wrong), "pipeline": {}}
    for name in ("rules", "map_separate", "map_none"):
        v = pd.read_csv(os.path.join(OUT, f"pipeline_{name}_vehicles.csv"))
        fixed = v.assign(attacker=v.attacker.where(~((v.scenario == SCS) & v.vehicle.isin(wrong)), 1))
        out["pipeline"][name] = {"official_labels": pipeline_summary(v), "corrected_labels": pipeline_summary(fixed)}
    path = os.path.join(OUT, "summary.json")
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(out, fh, indent=2)
    print(json.dumps(out, indent=2))
    print(f"wrote {path}")


if __name__ == "__main__":
    main()
