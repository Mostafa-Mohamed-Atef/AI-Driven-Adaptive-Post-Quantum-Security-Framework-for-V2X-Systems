#!/usr/bin/env python3
"""
Replay VeReMi NextGen through the live IDSPipeline and report vehicle-level
results per scenario: the share of benign vehicles that received any alert
(false alarm rate), the share of attacker vehicles detected, the time from
an attacker's first message to its first alert, and — replaying each vehicle's
alerts through the Misbehavior Authority's policy (scms/misbehavior_authority.py)
— the share of benign and attacker vehicles that would be revoked.

Labels come from the per-message attacker flag; duplicate receptions are
removed (see features.dedupe_veremi).

    python -m ids.experiments.evaluate --csv dataset/veremi_ng_train.csv
    python -m ids.experiments.evaluate --csv ... --out ids/experiments/results/pipeline_rules.json
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import platform
import time
from datetime import datetime, timezone

import pandas as pd

from ids import __version__, config
from ids.layers.l0_crypto import CRLCache
from ids.layers.l2_ml import load_detector
from ids.core.features import dedupe_veremi, veremi_row_to_bsm
from ids.service import IDSPipeline
from scms import misbehavior_authority
from scms.misbehavior_authority import EvidenceStore

misbehavior_authority._notify_pca = lambda cert: None   # offline replay: no PCA


def revoked_vehicles(alerts: list[dict]) -> dict:
    """vehicle -> revocation time under the MA policy, one certificate per vehicle."""
    store, revoked = EvidenceStore(), {}
    for a in sorted(alerts, key=lambda a: a["first_evidence_time"]):
        v = a["vehicle_id"]
        if v in revoked:
            continue
        report = dict(a, certificate_id=f"cert-{v}", reporter="ids-1")
        if store.add_report(report, now=a["first_evidence_time"])["decision"] == "revoked":
            revoked[v] = a["first_evidence_time"]
    return revoked


def evaluate(df: pd.DataFrame, artifact_dir: str | None, only_senders: set[str] | None = None) -> dict:
    """All messages are replayed (neighbour features need every vehicle), but
    only `only_senders` are counted — pass the model's test vehicles so the
    ML layer is never scored on vehicles it was trained on."""
    df = dedupe_veremi(df)
    detector = load_detector(artifact_dir) if artifact_dir else None
    per_scenario, totals = {}, {"benign": 0, "benign_alerted": 0, "attackers": 0, "attackers_detected": 0,
                                "benign_revoked": 0, "attackers_revoked": 0}
    t_start = time.perf_counter()
    n_msgs = 0

    for scenario, part in df.groupby("attack_type", sort=True):
        pipe = IDSPipeline(crl=CRLCache(), detector=detector)
        part = part.sort_values("rcvTime", kind="stable")
        is_attacker = part.groupby("sender_id")["label"].max().astype(bool).to_dict()
        if only_senders is not None:
            is_attacker = {s: a for s, a in is_attacker.items() if str(s) in only_senders}
        first_msg, first_alert, alerts = {}, {}, []
        for row in part.itertuples(index=False):
            bsm = veremi_row_to_bsm(row)
            first_msg.setdefault(bsm.sender_id, bsm.recv_time)
            for alert in pipe.process_bsm(bsm):
                first_alert.setdefault(alert["vehicle_id"], alert["first_evidence_time"])
                alerts.append(alert)
        n_msgs += len(part)
        revoked = revoked_vehicles(alerts)

        benign = [v for v, a in is_attacker.items() if not a]
        attackers = [v for v, a in is_attacker.items() if a]
        ttd = [first_alert[v] - first_msg[v] for v in attackers if v in first_alert]
        res = {
            "messages": int(len(part)),
            "benign_vehicles": len(benign),
            "benign_alerted": sum(v in first_alert for v in benign),
            "attacker_vehicles": len(attackers),
            "attackers_detected": len(ttd),
            "median_time_to_detect_s": float(pd.Series(ttd).median()) if ttd else None,
            "benign_revoked": sum(v in revoked for v in benign),
            "attackers_revoked": sum(v in revoked for v in attackers),
            "median_time_to_revoke_s": float(pd.Series([revoked[v] - first_msg[v] for v in attackers
                                                        if v in revoked]).median())
            if any(v in revoked for v in attackers) else None,
            "evidence_counts": dict(pipe.evidence_counts),
        }
        res["false_alarm_rate"] = res["benign_alerted"] / max(len(benign), 1)
        res["detection_rate"] = res["attackers_detected"] / max(len(attackers), 1) if attackers else None
        per_scenario[scenario] = res
        totals["benign"] += len(benign)
        totals["benign_alerted"] += res["benign_alerted"]
        totals["attackers"] += len(attackers)
        totals["attackers_detected"] += len(ttd)
        totals["benign_revoked"] += res["benign_revoked"]
        totals["attackers_revoked"] += res["attackers_revoked"]

    elapsed = time.perf_counter() - t_start
    return {
        "experiment": "pipeline_veremi",
        "evaluated_senders": "all" if only_senders is None else f"{len(only_senders)} held-out senders",
        "ids_version": __version__,
        "ml": detector.manifest.raw if detector else None,
        "config": {k: getattr(config, k) for k in dir(config) if k.isupper() and not k.startswith("_")
                   and isinstance(getattr(config, k), (int, float))},
        "overall": {
            "false_alarm_rate": totals["benign_alerted"] / max(totals["benign"], 1),
            "detection_rate": totals["attackers_detected"] / max(totals["attackers"], 1),
            **totals,
        },
        "per_scenario": per_scenario,
        "throughput_msgs_per_s": n_msgs / elapsed,
        "created": datetime.now(timezone.utc).isoformat(),
        "host": platform.platform(),
    }


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--csv", required=True)
    ap.add_argument("--artifacts", default=None, help="ML artifact dir (default: rules only)")
    ap.add_argument("--senders", default=None,
                    help="JSON list of sender ids to score (e.g. a model's test_senders.json)")
    ap.add_argument("--out", default=None, help="write JSON results here")
    args = ap.parse_args()
    logging.basicConfig(level=logging.ERROR)

    only = None
    if args.senders:
        with open(args.senders, encoding="utf-8") as fh:
            only = set(map(str, json.load(fh)))
    result = evaluate(pd.read_csv(args.csv), args.artifacts, only)
    o = result["overall"]
    print(f"overall: false alarms {o['benign_alerted']}/{o['benign']} benign vehicles "
          f"({o['false_alarm_rate']:.1%}), detected {o['attackers_detected']}/{o['attackers']} "
          f"attackers ({o['detection_rate']:.1%}), {result['throughput_msgs_per_s']:.0f} msg/s")
    print(f"revoked: {o['benign_revoked']}/{o['benign']} benign, {o['attackers_revoked']}/{o['attackers']} attackers")
    print(f"{'scenario':<28}{'FAR':>8}{'DR':>8}{'TTD s':>8}{'b.rev':>7}{'a.rev':>8}")
    for sc, r in result["per_scenario"].items():
        dr = "-" if r["detection_rate"] is None else f"{r['detection_rate']:.1%}"
        ttd = "-" if r["median_time_to_detect_s"] is None else f"{r['median_time_to_detect_s']:.1f}"
        arev = f"{r['attackers_revoked']}/{r['attacker_vehicles']}"
        print(f"{sc:<28}{r['false_alarm_rate']:>8.1%}{dr:>8}{ttd:>8}{r['benign_revoked']:>7}{arev:>8}")
    if args.out:
        os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
        with open(args.out, "w", encoding="utf-8") as fh:
            json.dump(result, fh, indent=2)
        print(f"wrote {args.out}")


if __name__ == "__main__":
    main()
