#!/usr/bin/env python3
"""
What does the fusion stage (L3) contribute? One replay of the official Test traffic,
with the same evidence given to several ways of turning evidence into reports. The
MA's rule (2 reports from 2 layers, or 3 reports, in 120 s) stays the same.

  fusion          the live stage
  strong only     weak evidence is ignored, so nothing is ever combined or sustained
  no weighting    any single piece of evidence raises the alert (one per vehicle per 10 s)
  no fusion       every piece of evidence is a report of its own

Each with all layers and with the rules only (no classifier). `fusion` must reproduce
official_split.py's pipeline results; the script checks this vehicle by vehicle.
Needs the caches of official_split.py.

    python -m ids.experiments.fusion_ablation --data highway       # ~2 min; urban ~8 min
"""

from __future__ import annotations

import argparse
import json
import logging
import os
from concurrent.futures import ProcessPoolExecutor

import pandas as pd

from ids import config
from ids.core.evidence import STRONG, WEAK
from ids.core.features import veremi_row_to_bsm
from ids.experiments.heldout_map_report import pipeline_summary
from ids.experiments.official_split import Detector, load, scenarios, unlabelled_attackers, work
from ids.experiments.revocation_rules import RULES, revocations
from ids.experiments.train import RESULTS_DIR, SYBIL_SCENARIO
from ids.layers.l3_fusion import EvidenceFusion


class NoFusion:
    def add(self, bsm, evidence, count=True):
        return [{"vehicle_id": bsm.sender_id, "time": bsm.recv_time, "layers": [ev.layer]} for ev in evidence]


class Fused:
    def __init__(self, min_weight: float = 0.0, alert_score: float = config.ALERT_SCORE):
        self.stage, self.min_weight = EvidenceFusion(alert_score=alert_score), min_weight

    def add(self, bsm, evidence, count=True):
        a = self.stage.add(bsm, [ev for ev in evidence if ev.weight >= self.min_weight])
        return [{"vehicle_id": a["vehicle_id"], "time": max(e["recv_time"] for e in a["evidence"]),
                 "layers": a["layers"]}] if a else []


POLICIES = {"fusion": Fused, "strong only": lambda: Fused(min_weight=STRONG),
            "no weighting": lambda: Fused(alert_score=WEAK), "no fusion": NoFusion}


class AllPolicies:
    """Stands in for the pipeline's fusion stage and feeds every policy the same evidence."""

    def __init__(self):
        self.runs = {(p, layers): (make(), []) for p, make in POLICIES.items() for layers in ("rules + ML", "rules only")}

    def add(self, bsm, evidence, count=True):
        rules = [ev for ev in evidence if ev.layer != "ml"]
        for (_, layers), (stage, alerts) in self.runs.items():
            alerts += stage.add(bsm, evidence if layers == "rules + ML" else rules)
        return None


def replay(job) -> list[dict]:
    data, scenario = job
    return run_policies(data, scenario, Detector(data, scenario, "others", data))


def run_policies(data: str, scenario: str, det) -> list[dict]:
    from ids.layers.l0_crypto import CRLCache
    from ids.service import IDSPipeline
    logging.getLogger().setLevel(logging.ERROR)
    pipe = IDSPipeline(crl=CRLCache(), detector=det)
    pipe.fusion = AllPolicies()
    part = load(data, "Test", scenario).sort_values("rcvTime", kind="stable")
    first = {}
    for row in part.itertuples(index=False):
        bsm = veremi_row_to_bsm(row)
        first.setdefault(bsm.sender_id, bsm.recv_time)
        if hasattr(det.road_map, "use"):               # one map per vehicle fold
            det.road_map.use(bsm.sender_id)
        pipe.process_bsm(bsm)
    if pipe.ml_errors:
        raise RuntimeError(f"{job}: {pipe.ml_errors} ML errors")
    attacker, out = part.groupby("sender_id").label.max(), []
    for (policy, layers), (_, alerts) in pipe.fusion.runs.items():
        revoked = revocations(alerts, next(iter(RULES.values())))
        reports = pd.Series([a["vehicle_id"] for a in alerts], dtype=object).value_counts()
        out += [{"policy": policy, "layers": layers, "scenario": scenario, "vehicle": s, "attacker": int(a),
                 "alerted": int(s in reports.index), "reports": int(reports.get(s, 0)), "revoked": int(s in revoked),
                 "time_to_revoke_s": revoked[s] - first[s] if s in revoked else None} for s, a in attacker.items()]
    return out


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--data", choices=["highway", "urban"], required=True)
    ap.add_argument("--workers", type=int, default=5)
    args = ap.parse_args()
    data, out_dir = args.data, os.path.join(RESULTS_DIR, "official_split", args.data)
    jobs = sorted(((data, sc) for sc in scenarios(data)), key=lambda j: j[1] != SYBIL_SCENARIO)
    with ProcessPoolExecutor(args.workers) as pool:
        v = pd.DataFrame([r for rows in pool.map(replay, jobs) for r in rows])

    stored = pd.read_csv(os.path.join(out_dir, "pipeline_vehicles.csv"), dtype={"vehicle": str})
    for layers, variant in (("rules + ML", "others"), ("rules only", "rules")):
        m = v[(v.policy == "fusion") & (v.layers == layers)].merge(
            stored[stored.variant == variant], on=["scenario", "vehicle"], suffixes=("", "_stored"), validate="1:1")
        assert len(m) == (stored.variant == variant).sum()
        diff = int(((m.alerted != m.alerted_stored) | (m.revoked != m.revoked_stored)).sum())
        print(f"check {layers}: {diff} of {len(m)} vehicles differ from official_split.py")
        if diff:
            raise SystemExit("the replay does not reproduce the stored pipeline results")

    with open(os.path.join(out_dir, "fusion_ablation.json"), "w", encoding="utf-8") as fh:
        json.dump(summarise(data, v), fh, indent=2)


def summarise(data: str, v: pd.DataFrame) -> dict:
    fixed = {sc: unlabelled_attackers(data, "Test", sc) for sc in scenarios(data)}
    v["attacker"] = [int(a or s in fixed[sc]) for a, s, sc in zip(v.attacker, v.vehicle, v.scenario)]
    res = {"labels": "corrected", "attackers": "Sybil excluded"}
    for (layers, policy), g in v.groupby(["layers", "policy"], sort=False):
        s = pipeline_summary(g)
        honest = g[g.attacker == 0]
        s["reports_per_honest_trace"] = round(float(honest.reports.mean()), 3)
        s["reports_per_attacker_trace"] = round(float(g[(g.attacker == 1) & (g.scenario != SYBIL_SCENARIO)].reports.mean()), 1)
        s["honest_revoked_in_benign_file"] = int(honest[honest.scenario == "normal"].revoked.sum())
        s["revoked_pct_per_attack"] = g[g.attacker == 1].groupby("scenario").revoked.mean().mul(100).round(1).to_dict()
        s["detected_pct_per_attack"] = g[g.attacker == 1].groupby("scenario").alerted.mean().mul(100).round(1).to_dict()
        res.setdefault(layers, {})[policy] = s
        print(f"{data:<8}{layers:<11}{policy:<13} detected {s['detected_pct']} revoked {s['revoked_pct']} {s['revoked_ci95']} "
              f"median {s['median_of_scenario_median_time_to_revoke_s']} s | honest alerted {s['unique_honest_alerted']}/{s['unique_honest']} "
              f"revoked {len(s['honest_revoked_vehicles'])} | reports per honest trace {s['reports_per_honest_trace']}, "
              f"per attacker {s['reports_per_attacker_trace']}")
    return res


if __name__ == "__main__":
    main()
