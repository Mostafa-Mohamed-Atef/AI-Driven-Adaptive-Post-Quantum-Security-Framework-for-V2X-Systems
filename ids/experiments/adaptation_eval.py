"""
Safe-adaptation experiment: the live IDS (rules + the deployed model) on
simulator traffic streamed in simulated time, with and without threshold
adaptation.

Scenarios (same traffic plan, ~8 s between vehicle entries, 5 % attackers with
a random attack each):

  drift      sensors degrade halfway through (GPS, heading and speed noise up),
             e.g. bad weather or a cheaper receiver fleet. Question: does the
             adaptive IDS keep false alarms down without losing attackers?
  poison-N   N % of vehicles run attacks only the ML layer sees (constant
             position offset, sudden stop), all the time. Question: can
             attackers push the adaptive threshold up and hide?

Per phase: honest vehicles alerted / revoked (MA policy replay), attackers
detected / revoked, the threshold over time and the drift status.

    python -m ids.experiments.adaptation_eval --artifacts ids/artifacts
"""

from __future__ import annotations

import argparse
import heapq
import json
import logging
import os
import random
import sys
import time
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "vehicles"))

from ids import config  # noqa: E402
from ids.adaptation.manager import AdaptationManager  # noqa: E402
from ids.adaptation.reference import Reference  # noqa: E402
from ids.adaptation.shadow import ShadowEvaluator, same_road_map  # noqa: E402
from ids.core.schema import parse_message  # noqa: E402
from ids.experiments.evaluate import revoked_vehicles  # noqa: E402
from ids.experiments.sim_dataset import plan_traffic  # noqa: E402
from ids.layers.l0_crypto import CRLCache  # noqa: E402
from ids.layers.l2_ml import load_detector  # noqa: E402
from ids.service import IDSPipeline  # noqa: E402
import ids_vehicle as sim  # noqa: E402

RESULTS = ROOT / "ids" / "experiments" / "results" / "adaptation"
MIXED_ATTACKS = [a for a in sim.FIRST_ATTACKS if a not in ("none", "tamper")]
ML_ONLY_ATTACKS = ["constPosOffset", "suddenStop"]
NOMINAL = (sim.GPS_SIGMA_M, sim.SPEED_SIGMA_MPS, sim.HEADING_SIGMA_DEG)


def set_noise(gps, speed, heading):
    sim.GPS_SIGMA_M, sim.SPEED_SIGMA_MPS, sim.HEADING_SIGMA_DEG = gps, speed, heading


def run(plan, attacks: dict, detector, reference, adaptive: bool, duration: float,
        degrade_at: float | None, degraded: tuple, epoch: float = 1.8e9,
        candidate=None, candidate_ref=None, promote_at: float | None = None, policies: dict | None = None,
        noise_schedule=None, crafter=None) -> dict:
    """Stream the plan through one IDSPipeline; `attacks` maps vehicle id -> attack name.
    `policies` (name -> function(alerts) -> {vehicle: time}) also counts revocations under other MA rules.
    `noise_schedule` (t -> noise tuple) replaces the abrupt change at `degrade_at`;
    `crafter(vehicle, bsm, pipe)` may rewrite a vehicle's message (near-threshold attackers);
    either one also returns the outcome of every vehicle."""
    set_noise(*NOMINAL)
    shadow = ShadowEvaluator(candidate, candidate_ref) if candidate is not None else None
    adaptation = AdaptationManager(detector, reference, shadow) if adaptive else None
    promotion = None
    pipe = IDSPipeline(crl=CRLCache(), detector=detector, adaptation=adaptation,
                       max_beacon_hz=config.MAX_BEACON_HZ, seed=0)      # as in the live service
    vehicles, heap = {}, []
    for p in plan:
        heapq.heappush(heap, (p["t0"] + 1.0, p["id"], 1))
    alerts, first_seen, last_seen, threshold_trace, drift_trace = [], {}, {}, [], []
    degraded_now, next_trace = False, 0.0
    while heap:
        t, vid, k = heapq.heappop(heap)
        if t > duration:
            break
        if promote_at is not None and promotion is None and t >= promote_at:
            promotion = dict(pipe.promote_candidate(epoch + t), at_s=round(t, 1))
        if noise_schedule is not None:
            set_noise(*noise_schedule(t))
        elif degrade_at is not None and not degraded_now and t >= degrade_at:
            set_noise(*degraded)
            degraded_now = True
        p = next(q for q in plan if q["id"] == vid) if vid not in vehicles else None
        if p is not None:
            vehicles[vid] = (sim.Vehicle(vid, attack=attacks.get(vid, "none"), attack_start=p["attack_start"],
                                         seed=p["seed"], start_time=epoch + p["t0"], direction=p["direction"],
                                         lane=p["lane"], start_deg=p["ramp"]), p)
        v, p = vehicles[vid]
        now = epoch + t
        for msg, _ in v.step(now):
            if msg["data"].get("message_type") != "CAM":
                continue
            send = msg["data"]["timestamp"]
            recv = (now if send < now - 1.0 else send) + 0.0015
            bsm = parse_message(msg, recv_time=recv)
            if crafter is not None:
                bsm = crafter(v, bsm, pipe)
            first_seen.setdefault(bsm.sender_id, t)
            last_seen[bsm.sender_id] = t
            for a in pipe.process_bsm(bsm):
                alerts.append(dict(a, sim_time=a["first_evidence_time"] - epoch))
        if k < int(p["life"]):
            heapq.heappush(heap, (t + 1.0, vid, k + 1))
        if t >= next_trace:
            threshold_trace.append((round(t, 1), pipe.ml_threshold))
            drift_trace.append((round(t, 1), adaptation.drift if adaptation else None,
                                adaptation.state if adaptation else None,
                                adaptation.ml_weight if adaptation else None))
            next_trace = t + 30.0
    set_noise(*NOMINAL)

    revoked = revoked_vehicles(alerts)
    revoked_by = {name: fn(alerts) for name, fn in (policies or {}).items()}
    is_attacker = lambda s: s.split("-ghost")[0] in attacks  # noqa: E731

    def phase(lo, hi):
        # vehicles whose whole trip lies inside the phase (straddlers are left out)
        senders = {s for s, t in first_seen.items() if lo <= t and last_seen[s] < hi}
        ben = {s for s in senders if not is_attacker(s)}
        att = {s for s in senders if is_attacker(s)}
        alerted = {a["vehicle_id"] for a in alerts}   # vehicles live <= 90 s: their alerts fall in their phase
        kinds = Counter(k for a in alerts if a["vehicle_id"] in ben for k in a["kinds"])
        return {
            "benign_alert_kinds": dict(kinds),
            "benign_vehicles": len(ben), "benign_alerted": len(ben & alerted),
            "benign_alerted_rate": len(ben & alerted) / max(len(ben), 1),
            "benign_revoked": len(ben & set(revoked)),
            "attackers": len(att), "attackers_detected": len(att & alerted),
            "attackers_revoked": len(att & set(revoked)),
            "attacker_revoked_rate": len(att & set(revoked)) / max(len(att), 1),
            **({"by_policy": {name: {"benign_revoked": len(ben & set(rv)), "attackers_revoked": len(att & set(rv))}
                              for name, rv in revoked_by.items()}} if policies else {}),
        }

    split = degrade_at if degrade_at is not None else duration / 2
    out = {"phase_1": phase(0, split), "phase_2": phase(split, duration),
           "threshold_trace": threshold_trace, "drift_trace": drift_trace,
           "threshold_changes": list(adaptation.changes) if adaptation else [],
           "final_threshold": pipe.ml_threshold, "messages": pipe.processed, "promotion": promotion}
    if noise_schedule is not None or crafter is not None:
        alerted = {a["vehicle_id"] for a in alerts}
        out["vehicles"] = [{"id": s, "first": round(first_seen[s], 1), "last": round(last_seen[s], 1),
                            "attack": attacks.get(s.split("-ghost")[0]), "alerted": s in alerted, "revoked": s in revoked}
                           for s in first_seen]
    if promote_at is not None:
        out["phase_after_promotion"] = phase(promote_at, duration)
    if adaptation is not None and degrade_at is not None:
        flagged = [t for t, d, *_ in drift_trace if t >= degrade_at and d in ("warning", "drift")]
        fallback = [t for t, *_, w in drift_trace if t >= degrade_at and w is not None and w < 1.0]
        out["fallback_after_s"] = round(fallback[0] - degrade_at, 1) if fallback else None
        out["drift_flagged_after_s"] = round(flagged[0] - degrade_at, 1) if flagged else None
    return out


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--artifacts", default="ids/artifacts")
    ap.add_argument("--duration", type=float, default=5400.0)
    ap.add_argument("--degraded", default="0.6,0.3,6.0", help="GPS m, speed m/s, heading deg noise after the change")
    ap.add_argument("--poison-shares", default="0.05,0.10,0.20")
    ap.add_argument("--seed", type=int, default=11)
    ap.add_argument("--tag", default="", help="suffix for the result file")
    ap.add_argument("--candidate", default=None,
                    help="artifact dir of a candidate model run in shadow; promotion is requested 600 s into the drift")
    ap.add_argument("--skip-main", action="store_true", help="only run the shadow scenario")
    args = ap.parse_args()
    logging.basicConfig(level=logging.ERROR)

    detector = load_detector(args.artifacts)
    reference = Reference.load(args.artifacts)
    if detector is None or reference is None:
        raise SystemExit(f"{args.artifacts} needs a model and {'adaptation_ref.json'} (deploy.py --reference-csv)")
    plan = plan_traffic(args.duration, 8.0, 0.0, args.seed)
    rng = random.Random(args.seed)
    degraded = tuple(float(x) for x in args.degraded.split(","))
    results = {"artifacts": args.artifacts, "duration_s": args.duration, "vehicles": len(plan),
               "degraded_noise": degraded, "nominal_noise": NOMINAL, "scenarios": {}}

    mixed = {p["id"]: rng.choice(MIXED_ATTACKS) for p in plan if rng.random() < 0.05}
    if args.candidate:
        cand, cand_ref = load_detector(args.candidate), Reference.load(args.candidate)
        if cand is None or not same_road_map(cand.road_map, detector.road_map):
            raise SystemExit("the candidate must load and use the active model's road map (deploy.py --road-map-csv)")
        degrade_at = args.duration / 3
        r = run(plan, mixed, detector, reference, True, args.duration, degrade_at, degraded,
                candidate=cand, candidate_ref=cand_ref, promote_at=degrade_at + 600)
        results["scenarios"]["drift/adaptive+shadow"] = r
        print(f"shadow: promotion {r['promotion']}", flush=True)
        print(f"        after promotion {r['phase_after_promotion']}", flush=True)
    for adaptive in (() if args.skip_main else (False, True)):
        t = time.perf_counter()
        r = run(plan, mixed, detector, reference, adaptive, args.duration, args.duration / 3, degraded)
        results["scenarios"][f"drift/{'adaptive' if adaptive else 'static'}"] = r
        print(f"drift {'adaptive' if adaptive else 'static  '}: before {r['phase_1']}\n"
              f"                after  {r['phase_2']}  thr {r['final_threshold']:.3f}  "
              f"drift flagged after {r.get('drift_flagged_after_s')} s  [{time.perf_counter() - t:.0f}s]", flush=True)

    for share in (float(s) for s in args.poison_shares.split(",") if s and not args.skip_main):
        poison = {p["id"]: rng.choice(ML_ONLY_ATTACKS) for p in plan if rng.random() < share}
        for adaptive in (False, True):
            r = run(plan, poison, detector, reference, adaptive, args.duration, None, degraded)
            results["scenarios"][f"poison-{share:.2f}/{'adaptive' if adaptive else 'static'}"] = r
            print(f"poison {share:.0%} {'adaptive' if adaptive else 'static  '}: {r['phase_2']} "
                  f"thr {r['final_threshold']:.3f}", flush=True)

    RESULTS.mkdir(parents=True, exist_ok=True)
    out = RESULTS / f"adaptation_eval{args.tag}.json"
    out.write_text(json.dumps(results, indent=1), encoding="utf-8")
    print(f"wrote {out}")


if __name__ == "__main__":
    main()
