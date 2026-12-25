"""
Trains the classifier of the live service on simulated traffic of every density and
message rate it is meant for: 8 to 325 cars on the ring at once, each car sending
1, 2, 5 or 10 messages per second, with 1-4x sensor noise.

The earlier live model (sim_dataset.py + train.py) had seen only about 7 cars at a
time, all at 1 Hz, and flagged honest cars in dense traffic (load_test.py --offline).

  * features come from the live pipeline itself (IDSPipeline with max_beacon_hz = 10),
    so the model sees exactly the messages that are analysed in service
  * 25 % of the cars attack, each with one attack (not `replay`, whose copies are
    genuine messages, nor `tamper`, a signature matter)
  * every density weighs the same, and within it every attack type
  * threshold: at most 1 % of honest cars flagged in *each* density, on out-of-fold
    scores (grouped by car)
  * road map from other benign traffic (sim_ring_map.csv)
  * test: other traffic runs (other seeds, other cars), never used for training,
    early stopping or the threshold

    python -m ids.experiments.live_model            # ~17 min; traffic runs are cached
    python -m ids.experiments.live_model --compare ids/artifacts      # against the system before (~15 min)
"""

from __future__ import annotations

import argparse
import heapq
import json
import logging
import os
import sys
import time
from concurrent.futures import ProcessPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "vehicles"))

from ids import __version__, config  # noqa: E402
from ids.core.features import WINDOW_FEATURES  # noqa: E402

CACHE = "dataset/cache/live_model"
MODEL_DIR = "ids/experiments/results/models/xgb_live"
RESULT = "ids/experiments/results/live_model.json"
COMPARISON = "ids/experiments/results/live_model_comparison.json"
MAP_CSV = "dataset/sim/sim_ring_map.csv"
RATES = (1, 2, 5, 10)
NOISE = (1.0, 4.0)
# name: (mean seconds between entries, smallest gap at the ramp m, duration s); cars stay 20-240 s
DENSITIES = {"8 cars": (16.0, 80.0, 3600.0), "30 cars": (4.0, 80.0, 900.0), "100 cars": (1.3, 60.0, 500.0),
             "200 cars": (0.5, 40.0, 420.0), "325 cars": (0.2, 30.0, 420.0)}
TRAIN_SEEDS, TEST_SEEDS = (1000, 1001, 1002), (2000,)
PARAMS = dict(max_depth=8, learning_rate=0.08, subsample=0.8, colsample_bytree=0.7, min_child_weight=2,
              tree_method="hist", n_jobs=-1)


def road_map():
    from ids.experiments.train import separate_road_map
    return separate_road_map(MAP_CSV, set())


def fast_signatures(sim) -> None:
    """Nothing here checks signatures, only that they differ: skip the ECDSA work."""
    counter = iter(range(10**12))
    sim.Vehicle.sign_cam = lambda self, data: {"data": data, "signature": f"s{next(counter)}", "crypto": ""}


def stream(plan, duration: float, epoch: float = 1.7e9):
    """Drives the plan's cars at their own message rates; yields (time, car plan, vehicle, message, malicious)."""
    import ids_vehicle as sim
    cars, heap = {}, [(p["t0"] + 1.0 / p["hz"], i, 1) for i, p in enumerate(plan)]
    heapq.heapify(heap)
    while heap:
        t, i, k = heapq.heappop(heap)
        if t > duration:
            return
        p = plan[i]
        if i not in cars:
            cars[i] = sim.Vehicle(p["id"], attack=p["attack"], attack_start=p["attack_start"], seed=p["seed"],
                                  start_time=epoch + p["t0"], direction=p["direction"], lane=p["lane"],
                                  start_deg=p["ramp"], noise_scale=p["noise_scale"])
        v = cars[i]
        for msg, bad in v.step(epoch + t):
            if msg["data"]["message_type"] == "CAM":
                yield epoch + t, p, v, msg, bad
        if k < int(p["life"] * p["hz"]):
            heapq.heappush(heap, (p["t0"] + (k + 1) / p["hz"], i, k + 1))
        else:
            del cars[i]


def make_plan(density: str, seed: int, attacks, share: float, noise=NOISE, rates=RATES) -> list[dict]:
    import random
    from ids.experiments.sim_dataset import plan_traffic
    arrival, gap, duration = DENSITIES[density]
    plan = plan_traffic(duration, arrival, share, seed, noise, f"w{seed}_{density.split()[0]}_", (20, 240), gap)
    rng = random.Random(seed + 7)
    for p in plan:
        p["hz"] = rng.choice(rates)
        p["attack"] = rng.choice(attacks) if p["attacker"] else "none"
    return plan


def world(job) -> str:
    """One traffic run through the live pipeline without a model; caches what the model would have seen."""
    density, seed = job
    path = os.path.join(CACHE, f"{density.split()[0]}_{seed}.npz")
    if os.path.exists(path):
        return path
    logging.disable(logging.CRITICAL)
    import ids_vehicle as sim
    from ids.core.schema import parse_message
    from ids.layers.l0_crypto import CRLCache
    from ids.service import IDSPipeline
    fast_signatures(sim)
    attacks = [a for a in sim.FIRST_ATTACKS if a not in ("none", "tamper", "replay")]
    plan = make_plan(density, seed, attacks, 0.25)
    pipe = IDSPipeline(crl=CRLCache(), max_beacon_hz=max(RATES), seed=seed)
    from ids.core.features import FeatureExtractor
    pipe.extractor = FeatureExtractor(road_map=road_map())
    seen = []
    process = pipe.extractor.process
    pipe.extractor.process = lambda bsm: seen.append(process(bsm)) or seen[-1]
    X, y, car, attack, hz = [], [], [], [], []
    for now, p, v, msg, bad in stream(plan, DENSITIES[density][2]):
        seen.clear()
        pipe.process_bsm(parse_message(msg, recv_time=now + 0.0015))
        if seen and seen[0] is not None:
            is_attack = bool(bad) or v.attacking(now)
            X.append(seen[0].window), y.append(int(is_attack)), car.append(str(msg["data"]["vehicle_id"]))
            attack.append(p["attack"] if p["attack"] != "none" else "normal"), hz.append(p["hz"])
    X, y, car = np.asarray(X, dtype=np.float32), np.asarray(y, dtype=np.int8), np.array(car)
    # every message of an attacker is analysed once it looks suspicious: keep at most 100 per car
    rng, keep = np.random.default_rng(seed), y == 0
    for c in np.unique(car[y == 1]):
        idx = np.flatnonzero((car == c) & (y == 1))
        keep[rng.choice(idx, min(len(idx), 100), replace=False)] = True
    np.savez(path, X=X[keep], y=y[keep], car=car[keep], attack=np.array(attack)[keep], hz=np.array(hz)[keep],
             density=np.array([density] * int(keep.sum())))
    return path


def load(jobs) -> dict:
    parts = [np.load(world(j)) for j in jobs]
    return {k: np.concatenate([p[k] for p in parts]) for k in ("X", "y", "car", "attack", "hz", "density")}


def weights(d: dict, m: np.ndarray) -> np.ndarray:
    """Every density weighs the same; within one, honest messages together weigh as much as all
    attacks together, and every attack type the same."""
    from ids.experiments.train import balanced_weights
    w = np.zeros(m.sum(), dtype=np.float32)
    dens, y, att = d["density"][m], d["y"][m], d["attack"][m]
    for name in np.unique(dens):
        k = dens == name
        part = balanced_weights(y[k], att[k])
        w[k] = part / part.sum()
    return w * len(w) / w.sum()


def car_table(d, m, score):
    import pandas as pd
    t = pd.DataFrame({"p": score, "y": d["y"][m], "car": d["car"][m], "attack": d["attack"][m], "hz": d["hz"][m],
                      "density": d["density"][m]})
    return t.groupby("car").agg(p=("p", "max"), y=("y", "max"), attack=("attack", "first"), hz=("hz", "first"),
                                density=("density", "first"))


# ── old and new system on the same fresh traffic ─────────────────────────────

SYSTEMS = {"before": ("ids/experiments/results/before_rate_density_fix/artifacts", 1.0),
           "after": ("ids/artifacts", 10.0)}
COMPARE_SEEDS = {2001: (1.0, 1.0), 2002: NOISE}      # nominal sensors, 1-4x noise
COMPARE_SECONDS = 260.0


def system_run(job) -> dict:
    """The complete IDS (rules, model, fusion, adaptation) and the MA's revocation rule on one traffic run."""
    name, density, seed, folder = job
    logging.disable(logging.CRITICAL)
    import ids_vehicle as sim
    from ids.adaptation.manager import AdaptationManager
    from ids.adaptation.reference import Reference
    from ids.core.schema import parse_message
    from ids.experiments.evaluate import revoked_vehicles
    from ids.layers.l0_crypto import CRLCache
    from ids.layers.l2_ml import load_detector
    from ids.service import IDSPipeline
    fast_signatures(sim)
    attacks = [a for a in sim.FIRST_ATTACKS if a not in ("none", "tamper")]
    plan = make_plan(density, seed, attacks, 0.10, COMPARE_SEEDS[seed])
    det = load_detector(folder)
    pipe = IDSPipeline(crl=CRLCache(), detector=det, adaptation=AdaptationManager(det, Reference.load(folder)),
                       max_beacon_hz=SYSTEMS[name][1], seed=seed)
    alerts, seen = [], {}
    for now, p, v, msg, _ in stream(plan, min(DENSITIES[density][2], 1800.0 if density == "8 cars" else COMPARE_SECONDS)):
        seen[p["id"]] = p
        alerts += pipe.process_bsm(parse_message(msg, recv_time=now + 0.0015))
    alerted = {a["vehicle_id"].split("-ghost")[0] for a in alerts}
    revoked = {s.split("-ghost")[0] for s in revoked_vehicles(alerts)}
    cars = [{"attack": p["attack"], "hz": p["hz"], "alerted": c in alerted, "revoked": c in revoked} for c, p in seen.items()]
    return {"system": name, "density": density, "seed": seed, "cars": cars, "messages": pipe.processed,
            "final_ml_threshold": pipe.ml_threshold}


def compare(workers: int, folder: str) -> None:
    jobs = [(n, d, s, folder if n == "after" else SYSTEMS[n][0]) for d in reversed(DENSITIES) for n in SYSTEMS for s in COMPARE_SEEDS]
    with ProcessPoolExecutor(workers) as pool:
        runs = list(pool.map(system_run, jobs))
    out = {}
    for n in SYSTEMS:
        cars = [dict(c, density=r["density"], noise="nominal" if r["seed"] == 2001 else "1-4x")
                for r in runs if r["system"] == n for c in r["cars"]]
        count = lambda q: {"cars": len(q), "alerted": sum(c["alerted"] for c in q), "revoked": sum(c["revoked"] for c in q)}  # noqa: E731
        both = lambda q: {"honest": count([c for c in q if c["attack"] == "none"]),  # noqa: E731
                          "attackers": count([c for c in q if c["attack"] != "none"])}
        out[n] = {"all": both(cars),
                  **{key: {str(k): both([c for c in cars if c[key] == k]) for k in sorted({c[key] for c in cars}, key=str)}
                     for key in ("density", "hz", "noise")},
                  "attack": {a: count([c for c in cars if c["attack"] == a]) for a in sorted({c["attack"] for c in cars})},
                  "final_ml_threshold": {f"{r['density']}/{r['seed']}": r["final_ml_threshold"] for r in runs if r["system"] == n}}
    with open(COMPARISON, "w", encoding="utf-8") as fh:
        json.dump(out, fh, indent=1)
    for n in SYSTEMS:
        for key in ("density", "hz", "noise"):
            for k, v in out[n][key].items():
                print(n, key, k, v)
        print(n, "attack", out[n]["attack"], out[n]["final_ml_threshold"])


def main() -> None:
    import xgboost as xgb
    from sklearn.model_selection import GroupKFold
    from ids.experiments.train import far_threshold
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--workers", type=int, default=5)
    ap.add_argument("--max-far", type=float, default=0.01)
    ap.add_argument("--compare", default=None, metavar="ARTIFACTS",
                    help="compare the complete IDS using this model folder with the one before the change")
    args = ap.parse_args()
    if args.compare:
        return compare(args.workers, args.compare)
    os.makedirs(CACHE, exist_ok=True)
    t0 = time.perf_counter()
    train_jobs = [(n, s) for s in TRAIN_SEEDS for n in reversed(DENSITIES)]
    test_jobs = [(n, s) for s in TEST_SEEDS for n in reversed(DENSITIES)]
    with ProcessPoolExecutor(args.workers) as pool:
        for p in pool.map(world, train_jobs + test_jobs):
            print(f"{p} [{time.perf_counter() - t0:.0f}s]", flush=True)
    d, te = load(train_jobs), load(test_jobs)
    assert not set(d["car"]) & set(te["car"])
    cars = np.unique(d["car"])
    val_cars = np.random.default_rng(0).choice(cars, len(cars) // 8, replace=False)
    va = np.isin(d["car"], val_cars)
    model = xgb.XGBClassifier(n_estimators=800, eval_metric="logloss", early_stopping_rounds=50, random_state=0, **PARAMS)
    model.fit(d["X"][~va], d["y"][~va], sample_weight=weights(d, ~va), eval_set=[(d["X"][va], d["y"][va])],
              sample_weight_eval_set=[weights(d, va)], verbose=False)
    trees = model.best_iteration + 1
    booster = model.get_booster()[:trees]
    print(f"{len(d['y'])} training messages, {len(cars)} cars, {trees} trees [{time.perf_counter() - t0:.0f}s]", flush=True)

    oof = np.empty(len(d["y"]), dtype=np.float32)
    for k, (fit, hold) in enumerate(GroupKFold(4).split(oof, groups=d["car"])):
        m = np.zeros(len(oof), dtype=bool)
        m[fit] = True
        f = xgb.XGBClassifier(n_estimators=trees, random_state=k + 1, **PARAMS)
        f.fit(d["X"][m], d["y"][m], sample_weight=weights(d, m))
        oof[hold] = f.get_booster().inplace_predict(d["X"][hold])
    everything = np.ones(len(oof), dtype=bool)
    v = car_table(d, everything, oof)
    per_density = {n: far_threshold(v[v.density == n], args.max_far) for n in DENSITIES}
    threshold = max(per_density.values())
    print(f"thresholds {per_density} -> {threshold:.4f} [{time.perf_counter() - t0:.0f}s]", flush=True)

    t = car_table(te, np.ones(len(te["y"]), dtype=bool), booster.inplace_predict(te["X"]))
    rate = lambda q: {"cars": int(len(q)), "flagged": int((q.p >= threshold).sum()),  # noqa: E731
                      "share": round(float((q.p >= threshold).mean()), 4) if len(q) else None}
    honest, bad = t[t.y == 0], t[t.y == 1]
    test = {"honest": rate(honest), "attackers": rate(bad),
            "by_density": {n: {"honest": rate(honest[honest.density == n]), "attackers": rate(bad[bad.density == n])} for n in DENSITIES},
            "by_rate_hz": {str(h): {"honest": rate(honest[honest.hz == h]), "attackers": rate(bad[bad.hz == h])} for h in RATES},
            "by_attack": {a: rate(bad[bad.attack == a]) for a in sorted(bad.attack.unique())}}
    os.makedirs(MODEL_DIR, exist_ok=True)
    booster.save_model(os.path.join(MODEL_DIR, "xgb_model.json"))
    road_map().save(os.path.join(MODEL_DIR, "road_map.npz"))
    manifest = {"model": "xgboost", "file": "xgb_model.json", "road_map": "road_map.npz", "feature_names": WINDOW_FEATURES,
                "window_size": config.WINDOW_SIZE, "threshold": threshold,
                "trained_on": "simulated ring traffic, 8-325 cars at once, 1-10 Hz, 1-4x sensor noise (live_model.py)",
                "map_source": "separate", "max_vehicle_far_target": args.max_far,
                "created": datetime.now(timezone.utc).isoformat(), "ids_version": __version__, "metrics": test["by_density"]}
    with open(os.path.join(MODEL_DIR, "manifest.json"), "w", encoding="utf-8") as fh:
        json.dump(manifest, fh, indent=2)
    with open(RESULT, "w", encoding="utf-8") as fh:
        json.dump({"threshold": threshold, "threshold_per_density": per_density, "trees": trees,
                   "train_messages": len(d["y"]), "train_cars": len(cars), "test": test}, fh, indent=1)
    print(json.dumps(test, indent=1))
    print(f"wrote {MODEL_DIR} [{time.perf_counter() - t0:.0f}s]")


if __name__ == "__main__":
    main()
