"""
Every simulated attack against the complete IDS and the MA's revocation rule, with and
without the classifier, on identical traffic in simulated time: many attackers per
attack instead of the single live run of e2e_revocation.py.

Per attack: 25 min of traffic, about 30 cars on the road, 1 Hz, nominal sensors, 25 %
attackers, all running that attack. Counted are attackers that stay at least 60 s after
their first false message; times are seconds from that message.

The MA and the CRL are part of the run: a certificate revoked by the MA's rule reaches
the IDS with its next CRL refresh (every 10 s), as in the live system.

    python -m ids.experiments.attack_table      # ~3 min
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import sys
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

os.environ.setdefault("OMP_NUM_THREADS", "1")

import numpy as np  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "vehicles"))

from ids.experiments import live_model as lm  # noqa: E402

OUT = "ids/experiments/results/attack_table.json"
SECONDS, STAY_S, SEED, CRL_REFRESH_S = 1500.0, 60.0, 3000, 10.0


def run(job) -> dict:
    attack, detector_name, number, seed, revoked_as_neighbours = job
    logging.disable(logging.CRITICAL)
    import ids_vehicle as sim
    from ids import config
    from ids.adaptation.manager import AdaptationManager
    from ids.adaptation.reference import Reference
    from ids.core.schema import parse_message
    from ids.experiments.evaluate import alert_time
    from ids.experiments.sim_dataset import plan_traffic
    from ids.layers.l0_crypto import CRLCache
    from ids.layers.l2_ml import load_detector
    from ids.service import IDSPipeline
    from scms.misbehavior_authority import EvidenceStore
    lm.fast_signatures(sim)
    plan = plan_traffic(SECONDS, 4.0, 0.25, seed + number, (1.0, 1.0), f"t{number}_", (90, 240))
    for p in plan:
        p["hz"], p["attack"] = 1, attack if p["attacker"] else "none"
    det = load_detector("ids/artifacts") if detector_name == "rules + ML" else None
    crl, ma, revoked_certs, next_refresh = CRLCache(), EvidenceStore(), {}, 0.0
    pipe = IDSPipeline(crl=crl, detector=det, max_beacon_hz=config.MAX_BEACON_HZ, seed=0,
                       adaptation=AdaptationManager(det, Reference.load("ids/artifacts")) if det else None)
    if revoked_as_neighbours:       # as before the fix of 2026-12-25
        process = pipe.extractor.process
        pipe.extractor.process = lambda b, as_neighbour=True: process(b)
        pipe.extractor.hide = lambda sender_id: None
    alerts, first_lie, last = [], {}, {}
    for now, p, v, msg, bad in lm.stream(plan, SECONDS):
        last[p["id"]] = now
        if bad:
            first_lie.setdefault(p["id"], now)
        if now >= next_refresh:
            crl.set_revoked(set(revoked_certs))
            next_refresh = now + CRL_REFRESH_S
        for a in pipe.process_bsm(parse_message(msg, recv_time=now + 0.0015)):
            alerts.append(a)
            if a["certificate_id"] not in revoked_certs and \
                    ma.add_report(dict(a, reporter="ids-1"), now=now)["decision"] == "revoked":
                revoked_certs[a["certificate_id"]] = now
    owner = lambda s: s.split("-ghost")[0]  # noqa: E731
    alerted, revoked, kinds = {}, {}, {}
    for a in alerts:
        alerted.setdefault(owner(a["vehicle_id"]), alert_time(a))
    for cert, t in revoked_certs.items():
        revoked[cert.removeprefix("local_cert_")] = t
    honest = [p["id"] for p in plan if p["id"] in last and not p["attacker"]]
    bad = [c for c, t in first_lie.items() if last[c] - t >= STAY_S]
    for a in alerts:
        if owner(a["vehicle_id"]) in first_lie:
            for k in a["kinds"]:
                kinds.setdefault(k, set()).add(owner(a["vehicle_id"]))
    q = lambda xs: [round(float(x), 1) for x in np.percentile(xs, [50, 0, 100])] if xs else None  # noqa: E731
    return {"attack": attack, "detector": detector_name, "attackers": len(bad),
            "alerted": sum(c in alerted for c in bad), "revoked": sum(c in revoked for c in bad),
            "revoked_after_s_median_min_max": q([revoked[c] - first_lie[c] for c in bad if c in revoked]),
            "alerted_after_s_median_min_max": q([alerted[c] - first_lie[c] for c in bad if c in alerted]),
            "honest": len(honest), "honest_alerted": sum(c in alerted for c in honest),
            "honest_revoked": sum(c in revoked for c in honest),
            "attackers_by_kind": {k: len(v) for k, v in sorted(kinds.items(), key=lambda kv: -len(kv[1]))}}


def main() -> None:
    import ids_vehicle as sim
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--workers", type=int, default=6)
    ap.add_argument("--attacks", default=",".join(a for a in sim.ATTACKS if a not in ("none", "tamper")))
    ap.add_argument("--detectors", default="rules + ML,rules only")
    ap.add_argument("--seed", type=int, default=SEED)
    ap.add_argument("--revoked-as-neighbours", action="store_true",
                    help="ablation: revoked vehicles still count when their neighbours are judged")
    ap.add_argument("--out", default=OUT)
    args = ap.parse_args()
    known = [a for a in sim.ATTACKS if a != "none"]
    jobs = [(a, d, known.index(a), args.seed, args.revoked_as_neighbours)
            for a in args.attacks.split(",") for d in args.detectors.split(",")]
    with ProcessPoolExecutor(args.workers) as pool:
        rows = []
        for r in pool.map(run, jobs):
            rows.append(r)
            print({k: v for k, v in r.items()}, flush=True)
    with open(args.out, "w", encoding="utf-8") as fh:
        json.dump(rows, fh, indent=1)


if __name__ == "__main__":
    main()
