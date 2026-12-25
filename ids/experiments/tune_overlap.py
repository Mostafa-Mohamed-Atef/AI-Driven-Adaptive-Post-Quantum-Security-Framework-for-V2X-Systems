#!/usr/bin/env python3
"""
Which distance should the `position_overlap` check use?

Until 2026-12-25 it compared a message with the *last reported* position of each
neighbour (up to 1.5 s old) and fired below 2.5 m. In city traffic most hits were cars
driving over the spot their leader had just left. Candidates, replayed through the live
checks and fusion on Train / Validation traffic only (never Test):

  stale t    the old distance
  aligned t  neighbours moved along their claimed velocity to the same instant
  both t     both distances below t
  off        no check

The ML scores come from the model of the *other* road type (highway model on urban
traffic and vice versa), so no vehicle is scored by a model trained on it.
Needs the caches of official_split.py (highway and urban).

    python -m ids.experiments.tune_overlap --parts Validation        # ~1 min
    python -m ids.experiments.tune_overlap --parts Train             # ~2 min
"""

from __future__ import annotations

import argparse
import json
import os
from concurrent.futures import ProcessPoolExecutor
from types import SimpleNamespace

import numpy as np
import pandas as pd

from ids import config
from ids.core.evidence import STRONG, WEAK, Evidence
from ids.core.features import MESSAGE_FEATURES
from ids.experiments.official_split import load, load_model, scenarios, unlabelled_attackers, work
from ids.experiments.revocation_rules import RULES, revocations
from ids.experiments.train import RESULTS_DIR, SYBIL_SCENARIO
from ids.layers.l1_plausibility import PlausibilityChecker
from ids.layers.l3_fusion import EvidenceFusion

VARIANTS = {"stale 2.5 (old)": ("stale", 2.5), "off": ("stale", -1.0),
            **{f"{k} {t}": (k, t) for t in (1.0, 1.5, 2.0) for k in ("aligned", "both")}}
IDX = {f: i for i, f in enumerate(MESSAGE_FEATURES)}
OUT = os.path.join(RESULTS_DIR, "official_split", "tune_overlap.json")


class Row:
    """The latest-message features of one cached window, read like MessageFeatures."""
    closest_now = float("inf")          # the overlap evidence is added per variant instead

    def __init__(self, values):
        self.values = values

    def __getitem__(self, name):
        return self.values[IDX[name]]


def distances(df: pd.DataFrame) -> dict[str, np.ndarray]:
    """Per message (sorted by rcvTime): closest neighbour by each definition, within 60 m."""
    recv = df.rcvTime.values / 1e9
    send, h = recv - df.inter_msg_gap.values, np.radians(df.hed.values)
    x, y, vx, vy = df.pos_x.values, df.pos_y.values, df.spd.values * np.sin(h), df.spd.values * np.cos(h)
    who, n = pd.factorize(df.sender_id)[0], len(df)
    superseded, last = np.full(n, n), {}        # index of the sender's next message
    for i in range(n - 1, -1, -1):
        superseded[i], last[who[i]] = last.get(who[i], n), i
    start, out = np.searchsorted(recv, recv - config.NEIGHBOR_RECENCY_S), np.full((n, 3), np.inf)
    for i in range(n):
        j = slice(start[i], i)
        dx, dy = x[j] - x[i], y[j] - y[i]
        m = (superseded[j] >= i) & (who[j] != who[i]) & (np.abs(dx) < 60) & (np.abs(dy) < 60)
        if m.any():
            dt = send[i] - send[j][m]
            stale = np.hypot(dx[m], dy[m])
            aligned = np.hypot(dx[m] + vx[j][m] * dt, dy[m] + vy[j][m] * dt)
            out[i] = stale.min(), aligned.min(), np.maximum(stale, aligned).min()
    return dict(zip(("stale", "aligned", "both"), out.T))


def replay(job) -> list[tuple]:
    data, part, scenario = job
    df = load(data, part, scenario).sort_values("rcvTime", kind="stable")
    dist = distances(df)
    X = np.load(work(data, "features", f"others_{part}_{scenario}.npz"))["X"]
    booster, thr = load_model("highway" if data == "urban" else "urban", "others", threads=1)
    flagged = booster.inplace_predict(X) >= thr
    checker, base = PlausibilityChecker(), []
    for r, latest in zip(df.itertuples(index=False), X[:, 3:-1:4].astype(float)):   # the `last` statistic
        recv = r.rcvTime / 1e9
        bsm = SimpleNamespace(sender_id=r.sender_id, certificate_id="", recv_time=recv, send_time=recv - r.inter_msg_gap,
                              signature="", has_kinematics=True, speed=r.spd, accel=r.acl)
        base.append((bsm, checker.check(bsm, Row(latest))))
    attacker, fixed = df.groupby("sender_id").label.max(), unlabelled_attackers(data, part, scenario)
    overlap, ml, rows = Evidence("position_overlap", WEAK, ""), Evidence("ml_anomaly", STRONG, "", layer="ml"), []
    for name, (kind, limit) in VARIANTS.items():
        hit = dist[kind] < limit
        for use_ml in (False, True):
            fusion, alerts = EvidenceFusion(), []
            for i, (bsm, ev) in enumerate(base):
                a = fusion.add(bsm, ev + [overlap] * bool(hit[i]) + [ml] * bool(use_ml and flagged[i]))
                if a:
                    alerts.append(a)
            revoked, alerted = revocations(alerts, next(iter(RULES.values()))), {a["vehicle_id"] for a in alerts}
            rows += [(data, part, scenario, use_ml, name, s, bool(a or s in fixed), s in alerted, s in revoked)
                     for s, a in attacker.items()]
    return rows


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--parts", nargs="+", choices=["Train", "Validation"], default=["Validation"])
    ap.add_argument("--data", nargs="+", choices=["highway", "urban"], default=["highway", "urban"])
    ap.add_argument("--workers", type=int, default=6)
    args = ap.parse_args()
    jobs = sorted(((d, p, sc) for d in args.data for p in args.parts for sc in scenarios(d)),
                  key=lambda j: (j[0] != "urban", j[1] != "Train", j[2] != SYBIL_SCENARIO))      # longest first
    with ProcessPoolExecutor(args.workers) as pool:
        rows = [r for part in pool.map(replay, jobs) for r in part]
    t = pd.DataFrame(rows, columns=["data", "part", "scenario", "ml", "variant", "vehicle", "attacker", "alerted", "revoked"])
    res = json.load(open(OUT, encoding="utf-8")) if os.path.exists(OUT) else {}
    for (data, part, ml, name), g in t.groupby(["data", "part", "ml", "variant"], sort=False):
        a, h = g[g.attacker & (g.scenario != SYBIL_SCENARIO)], g[~g.attacker]
        r = {"attackers_detected_pct": round(100 * a.alerted.mean(), 1), "attackers_revoked_pct": round(100 * a.revoked.mean(), 1),
             "honest_vehicles": int(h.vehicle.nunique()), "honest_alerted": int(h[h.alerted].vehicle.nunique()),
             "honest_revoked": int(h[h.revoked].vehicle.nunique())}
        res.setdefault(f"{data} {part}, {'rules + ML' if ml else 'rules only'}", {})[name] = r
        print(f"{data:<8}{part:<11}{'rules+ML' if ml else 'rules':<10}{name:<17}", *r.values(), sep="  ")
    with open(OUT, "w", encoding="utf-8") as fh:
        json.dump(res, fh, indent=2)


if __name__ == "__main__":
    main()
