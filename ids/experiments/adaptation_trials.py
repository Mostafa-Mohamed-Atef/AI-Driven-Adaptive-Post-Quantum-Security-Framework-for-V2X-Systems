"""
Stronger tests of the safe adaptation (ids/adaptation), each repeated on several
independent traffic runs (seeds), static against adaptive IDS on identical traffic:

  abrupt     the sensors degrade at once after 30 min (the runs of adaptation_eval.py, repeated)
  gradual    the same degradation, but creeping in linearly from minute 30 to minute 60
  poison     10 / 20 / 30 % of the vehicles are near-threshold attackers

A near-threshold attacker tries to raise the adaptive ML threshold without being
seen. It is given everything: the model, the road map, the live threshold and all
its neighbours' messages. For each message it tries many small lies about
position, speed, heading and acceleration on a copy of the IDS and sends the one
with the highest score that stays below the threshold and triggers no physics
check, now and if it repeats the same lie in the next message. Other vehicles ("payload", 10 %) run ordinary attacks at the same time,
half of them attacks only the ML layer sees: the question is whether they escape
because of the poisoning.

  bound      the same payload without poisoners, with the ML threshold held at its trained
             value, held at the highest value adaptation may reach, and held there with ML
             evidence also weakened (fallback) all the time: the most that any poisoning
             of the threshold can achieve, however it is done

The attacker aims 1.0 logit below the threshold: of 0.15, 0.5, 1.0, 1.5 and 2.0,
tried on seed 11, it pushed the threshold up as fast as any and was almost never
alerted (2 of 87). Tuned for the model in ids/artifacts: repeat this for a new one
(the model before it needed 2.0).

    python -m ids.experiments.adaptation_trials --workers 6      # finished runs are kept
"""

from __future__ import annotations

import argparse
import json
import logging
import math
import os
import random
import time
from collections import Counter
from concurrent.futures import ProcessPoolExecutor, as_completed
from dataclasses import replace

os.environ.setdefault("OMP_NUM_THREADS", "1")      # one run per process: no thread contention

import numpy as np  # noqa: E402

from ids import config  # noqa: E402
from ids.core.evidence import WEAK  # noqa: E402
from ids.core.features import MessageFeatures, window_vector  # noqa: E402
from ids.adaptation.reference import logit, sigmoid  # noqa: E402
from ids.experiments import adaptation_eval as ae  # noqa: E402

WORK = "dataset/cache/adaptation_trials"
OUT = ae.RESULTS / "trials.json"
DURATION, CHANGE_AT, RAMP_END = 5400.0, 1800.0, 3600.0
MODELS = {"robust": "ids/artifacts", "clean": "dataset/cache_sim/xgb_sim_deployed"}
MODERATE, SEVERE = (0.2, 0.1, 3.5), (0.6, 0.3, 10.0)
SHARES = (0.10, 0.20, 0.30)
PAYLOAD_SHARE = 0.10
BOUNDS = ("trained", "cap", "cap_fallback")


def ramp(target):
    def at(t):
        k = min(max((t - CHANGE_AT) / (RAMP_END - CHANGE_AT), 0.0), 1.0)
        return tuple(a + k * (b - a) for a, b in zip(ae.NOMINAL, target))
    return at


def abrupt(target):
    return lambda t: target if t >= CHANGE_AT else ae.NOMINAL


class NearThresholdAttacker:
    """Rewrites the messages of `poisoners`; see the module text."""

    def __init__(self, poisoners: set, seed: int, candidates: int = 32, margin: float = 1.0):
        self.poisoners, self.k, self.margin = poisoners, candidates, margin
        self.rng = np.random.default_rng(seed)
        self.lie: dict = {}                 # vehicle -> current (dx, dy, dspeed, dheading, daccel)
        self.log = []                       # (chosen score, live threshold, position lie m, speed lie m/s, heading lie deg)

    def _variants(self, lie):
        scale = np.array([3.0, 3.0, 1.5, 15.0, 1.0])
        size = np.exp(self.rng.uniform(math.log(0.02), 0.0, (self.k, 1)))
        steps = self.rng.normal(0, 1, (self.k, 5)) * scale * size
        half = self.k // 2
        out = np.vstack([np.zeros(5), lie, lie + steps[:half], steps[half:]])
        return out

    def __call__(self, vehicle, bsm, pipe):
        sid = bsm.sender_id
        if sid not in self.poisoners:
            return bsm
        ex = pipe.extractor
        st = ex._senders.get(sid)
        prev, old = (st.last, list(st.history)) if st else (None, [])
        lies = self._variants(self.lie.get(sid, np.zeros(5)))
        true_next = self._after_one_beacon(bsm)
        msgs, histories, clean = [], [], []
        for lie in lies:
            m, m_next = self._tell(bsm, lie), self._tell(true_next, lie)
            vec, ok = self._look(pipe, m, prev)
            vec_next, ok_next = self._look(pipe, m_next, m)      # keeping the same lie one message longer
            msgs.append(m), histories.append((old + [vec], old + [vec, vec_next])), clean.append(ok and ok_next)
        # only lies without physics evidence are scored (all of them if there is none)
        idx = [i for i, c in enumerate(clean) if c] or list(range(len(msgs)))
        windows = np.array([window_vector(h[-ex.window_size:]) for i in idx for h in histories[i]], dtype=np.float32)
        z = np.array([logit(float(s)) for s in pipe.detector._booster.inplace_predict(windows)]).reshape(-1, 2)
        worst, cut = z.max(axis=1), logit(pipe.ml_threshold)
        ok = worst < cut - self.margin
        j = int(np.argmax(np.where(ok, z[:, 0], -np.inf))) if ok.any() and any(clean) else int(np.argmin(worst))
        i = idx[j]                          # nothing safe: the least suspicious one
        self.lie[sid] = lies[i]
        self.log.append((float(z[j, 0]), cut, float(np.hypot(*lies[i][:2])), abs(float(lies[i][2])), abs(float(lies[i][3]))))
        return msgs[i]

    @staticmethod
    def _tell(m, lie):
        dx, dy, dv, dh, da = lie
        return replace(m, x=m.x + dx, y=m.y + dy, speed=max(0.0, m.speed + dv),
                       heading=(m.heading + dh) % 360.0, accel=(m.accel or 0.0) + da)

    @staticmethod
    def _after_one_beacon(m, dt: float = 1.0):
        h = math.radians(m.heading)
        return replace(m, x=m.x + m.speed * dt * math.sin(h), y=m.y + m.speed * dt * math.cos(h),
                       send_time=m.send_time + dt, recv_time=m.recv_time + dt)

    @staticmethod
    def _look(pipe, m, prev):
        """The feature vector the IDS would compute, and whether no physics check fires."""
        ex = pipe.extractor
        count, near, now_dist = ex._neighbours(m)
        vec = ex._message_vector(m, prev, count, near, ex.road_map)
        ev: list = []
        pipe.plausibility._check_range(m, ev)
        pipe.plausibility._check_physics(MessageFeatures(vec, None, now_dist), ev)
        return vec, not ev


def jobs(seeds) -> list[tuple]:
    out = []
    for seed in seeds:
        for adaptive in (False, True):
            out += [("abrupt", "robust", "severe", seed, adaptive), ("gradual", "robust", "severe", seed, adaptive),
                    ("abrupt", "robust", "moderate", seed, adaptive),
                    ("abrupt", "clean", "moderate", seed, adaptive), ("gradual", "clean", "moderate", seed, adaptive)]
            out += [("poison", "robust", f"{s:.2f}", seed, adaptive) for s in SHARES]
        out += [("bound", "robust", level, seed, False) for level in BOUNDS]
    return out


def path_of(job) -> str:
    kind, model, level, seed, adaptive = job
    return os.path.join(WORK, f"{kind}_{model}_{level}_s{seed}_{'adaptive' if adaptive else 'static'}.json")


def run_job(job) -> str:
    kind, model, level, seed, adaptive = job
    logging.getLogger().setLevel(logging.ERROR)
    t = time.perf_counter()
    detector, reference = ae.load_detector(MODELS[model]), ae.Reference.load(MODELS[model])
    plan, rng = ae.plan_traffic(DURATION, 8.0, 0.0, seed), random.Random(seed)
    if kind in ("poison", "bound"):
        share, attacks, poisoners = float(level) if kind == "poison" else 0.0, {}, set()
        for p in plan:
            u, attack = rng.random(), rng.choice(ae.ML_ONLY_ATTACKS if rng.random() < 0.5 else ae.MIXED_ATTACKS)
            if u < PAYLOAD_SHARE:
                attacks[p["id"]] = attack
            elif u < PAYLOAD_SHARE + share:
                poisoners.add(p["id"])
        crafter = NearThresholdAttacker(poisoners, seed)
        if level.startswith("cap"):
            detector.threshold = sigmoid(logit(detector.threshold) + config.ADAPT_MAX_UP_LOGIT)
        full = config.ML_EVIDENCE_WEIGHT
        config.ML_EVIDENCE_WEIGHT = WEAK if level == "cap_fallback" else full
        try:
            r = ae.run(plan, attacks, detector, reference, adaptive, DURATION, None, (), crafter=crafter)
        finally:
            config.ML_EVIDENCE_WEIGHT = full        # the worker process runs other jobs too
        for v in r["vehicles"]:
            if v["id"] in poisoners:
                v["attack"] = "nearThreshold"
        log = np.array(crafter.log).reshape(-1, 5)
        r["poisoner"] = {} if not len(log) else {"messages": len(log), "median_logit_below_threshold": float(np.median(log[:, 1] - log[:, 0])),
                         "median_logit": float(np.median(log[:, 0])),
                         "median_position_lie_m": float(np.median(log[:, 2])),
                         "median_speed_lie_mps": float(np.median(log[:, 3])),
                         "median_heading_lie_deg": float(np.median(log[:, 4]))}
    else:
        attacks = {p["id"]: rng.choice(ae.MIXED_ATTACKS) for p in plan if rng.random() < 0.05}
        target = SEVERE if level == "severe" else MODERATE
        r = ae.run(plan, attacks, detector, reference, adaptive, DURATION, CHANGE_AT, target,
                   noise_schedule=(ramp if kind == "gradual" else abrupt)(target))
    r["wall_s"] = round(time.perf_counter() - t, 1)
    tmp = path_of(job) + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(r, fh)
    os.replace(tmp, path_of(job))
    return f"{os.path.basename(path_of(job))}  {r['wall_s']} s"


# ── summary ──────────────────────────────────────────────────────────────────

def count(vehicles, lo, hi) -> dict:
    """Vehicles whose whole trip lies in [lo, hi)."""
    vs = [v for v in vehicles if lo <= v["first"] and v["last"] < hi]
    groups = {"honest": lambda a: a is None, "poisoners": lambda a: a == "nearThreshold",
              "attackers": lambda a: a not in (None, "nearThreshold"),
              "ml_only": lambda a: a in ae.ML_ONLY_ATTACKS}
    out = {}
    for g, test in groups.items():
        sel = [v for v in vs if test(v["attack"])]
        out[g] = {"n": len(sel), "alerted": sum(v["alerted"] for v in sel), "revoked": sum(v["revoked"] for v in sel)}
    return out


def spread(xs) -> dict:
    a = np.array(xs, dtype=float)
    return {"mean": round(float(a.mean()), 2), "sd": round(float(a.std(ddof=1)), 2) if len(a) > 1 else None,
            "min": float(a.min()), "max": float(a.max())}


def lasting_drift(trace, n: int):
    """Seconds from the change to the first of `n` updates in a row with status `drift`."""
    after = [x for x in trace if x[0] >= CHANGE_AT]
    for i in range(len(after) - n + 1):
        if all(x[1] == "drift" for x in after[i:i + n]):
            return round(after[i][0] - CHANGE_AT, 1)
    return None


def summarise(seeds) -> dict:
    groups: dict = {}
    for job in jobs(seeds):
        if os.path.exists(path_of(job)):
            with open(path_of(job), encoding="utf-8") as fh:
                groups.setdefault((job[:3], job[4]), {})[job[3]] = json.load(fh)
    out = {}
    for (key, adaptive), runs in groups.items():
        kind = key[0]
        phases = ({"after": (CHANGE_AT, DURATION)} if kind == "abrupt" else
                  {"ramp": (CHANGE_AT, RAMP_END), "after_ramp": (RAMP_END, DURATION)} if kind == "gradual" else
                  {"after_warm_up": (CHANGE_AT, DURATION)})
        s = {"seeds": sorted(runs)}
        for name, (lo, hi) in phases.items():
            c = {seed: count(r["vehicles"], lo, hi) for seed, r in runs.items()}
            s[name] = {g: {"n_total": sum(x[g]["n"] for x in c.values()),
                           "alerted_total": sum(x[g]["alerted"] for x in c.values()),
                           "revoked_total": sum(x[g]["revoked"] for x in c.values()),
                           "revoked_per_run": [c[k][g]["revoked"] for k in sorted(c)],
                           "revoked_spread": spread([x[g]["revoked"] for x in c.values()])}
                       for g in ("honest", "attackers", "ml_only", "poisoners")}
        if adaptive:
            t0 = min(r["threshold_trace"][0][1] for r in runs.values())
            s["trained_threshold"] = t0
            s["max_threshold"] = {k: round(max(x[1] for x in r["threshold_trace"]), 4) for k, r in sorted(runs.items())}
            s["min_threshold"] = {k: round(min(x[1] for x in r["threshold_trace"]), 4) for k, r in sorted(runs.items())}
            s["final_threshold"] = {k: round(r["final_threshold"], 4) for k, r in sorted(runs.items())}
            s["share_of_time_raised"] = {k: round(float(np.mean([x[1] > t0 + 1e-6 for x in r["threshold_trace"]])), 3)
                                         for k, r in sorted(runs.items())}
            s["fallback_runs"] = sum(any(x[3] is not None and x[3] < 1.0 for x in r["drift_trace"]) for r in runs.values())
            s["states"] = dict(sum((Counter(str(x[2]) for x in r["drift_trace"]) for r in runs.values()), Counter()))
            before = Counter(x[1] for r in runs.values() for x in r["drift_trace"]
                             if x[0] < CHANGE_AT and x[1] != "unknown")
            s["drift_status_before_change"] = dict(before)
            if kind != "poison":
                s["fallback_after_s"] = {k: r.get("fallback_after_s") for k, r in sorted(runs.items())}
                s["drift_status_after_s"] = {k: lasting_drift(r["drift_trace"], 1) for k, r in sorted(runs.items())}
                s["lasting_drift_after_s"] = {k: lasting_drift(r["drift_trace"], 5) for k, r in sorted(runs.items())}
                s["runs_already_in_drift_before_change"] = sum(
                    [x[1] for x in r["drift_trace"] if x[0] < CHANGE_AT][-1] == "drift" for r in runs.values())
        if kind == "poison":
            s["poisoner_lies"] = {f: round(float(np.median([r["poisoner"][f] for r in runs.values()])), 3)
                                  for f in next(iter(runs.values()))["poisoner"]}
        out["/".join(key) + ("/adaptive" if adaptive else "/static")] = s
    return out


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--seeds", default="11,12,13,14,15,16,17,18,19,20")
    ap.add_argument("--workers", type=int, default=5)
    ap.add_argument("--summary", action="store_true", help="only summarise the finished runs")
    ap.add_argument("--only", default="", help="run only jobs whose file name contains one of these texts (comma separated)")
    args = ap.parse_args()
    seeds = [int(s) for s in args.seeds.split(",")]
    os.makedirs(WORK, exist_ok=True)
    todo = [] if args.summary else [j for j in jobs(seeds) if any(o in os.path.basename(path_of(j)) for o in args.only.split(",")) and not os.path.exists(path_of(j))]
    print(f"{len(todo)} runs to do", flush=True)
    with ProcessPoolExecutor(args.workers) as pool:
        for i, f in enumerate(as_completed([pool.submit(run_job, j) for j in todo]), 1):
            print(f"[{i}/{len(todo)}] {f.result()}", flush=True)
    res = summarise(seeds)
    OUT.write_text(json.dumps({"config": {"bounds_logit": [-config.ADAPT_MAX_DOWN_LOGIT, config.ADAPT_MAX_UP_LOGIT],
                                          "payload_share": PAYLOAD_SHARE, "duration_s": DURATION}, "scenarios": res},
                              indent=1), encoding="utf-8")
    print(f"wrote {OUT}")


if __name__ == "__main__":
    main()
