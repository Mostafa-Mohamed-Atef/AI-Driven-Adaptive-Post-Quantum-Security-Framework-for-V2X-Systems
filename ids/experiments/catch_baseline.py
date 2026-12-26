#!/usr/bin/env python3
"""
CaTch, the published detector the VeReMi NextGen authors evaluate their dataset with, on
the official partitions, next to our classifier.

CaTch (Kamel et al., IEEE WCNC 2019) runs eight plausibility and consistency checks per
received message, each giving a factor in [0, 1] that takes the claimed sensor error into
account; a factor below 0.5 flags the message. This is a vectorised re-implementation of
the dataset authors' code (github.com/VeReMi-dataset/VeReMi-NextGen, Generator/MBD_systems,
Apache-2.0) with the parameters they optimised on each scenario's training partition.
Two of its properties are kept on purpose: the claimed errors are signed, and a check runs
per receiver, on what that one vehicle heard. It also gets two inputs our detector does not
use: the receiver's own position and the true distance to the road edge. The benign file
does not contain that distance, so both detectors are compared on the 15 attack files, whose
honest vehicles are the same.

  run      all receptions of Validation and Test, per receiver as published, and once more on
           the merged stream our detector sees (each broadcast once, all vehicles in range of
           the RSU), which gives CaTch the same history as ours. `check` compares the confusion counts per
           attack with the ones the authors publish (they do not round or resample, so a
           faithful implementation gives the same numbers).
  compare  both detectors on the same broadcasts (first reception of each).
           Message level: F1 against the per-message label.
           Vehicle level: CaTch has no vehicle decision, so two are tried: the share of a
           vehicle's messages that are flagged, and its lowest factor. The threshold alerts
           on at most 1 % of honest Validation vehicles; a second figure sets it on the Test
           vehicles themselves, for both detectors (a point of the ROC curve).

    python -m ids.experiments.catch_baseline --data highway      # ~1 min; urban ~10 min
"""

from __future__ import annotations

import argparse
import io
import json
import os
import zipfile
from concurrent.futures import ProcessPoolExecutor
from math import pi

import numpy as np
import pandas as pd

from ids.experiments.official_split import load, load_model, sources, unlabelled_attackers, unseen_vehicles, work
from ids.experiments.train import RESULTS_DIR, SYBIL_SCENARIO, far_threshold, non_sybil_metrics

PARAMS = {   # Documentation/Evaluation/Results/README.md, "Parameter Optimization"
    "urban": dict(mpr=336.568, mpdn=-1.793, mps=57.338, mpa=3.121, mpd=4.569, mdi=4.697, mtd=3.666, pht=1.415,
                  mmru=1.118, mmrd=2.584, mnrs=0.051, mhc=71.385),
    "highway": dict(mpr=309.270, mpdn=-2.742, mps=56.064, mpa=3.138, mpd=6.131, mdi=3.757, mtd=1.538, pht=1.837,
                    mmru=1.168, mmrd=2.902, mnrs=0.490, mhc=115.995)}
PUBLISHED = {   # same page: TP, TN, FP, FN on the Test partition
    "urban": {
        "timeDelayAttack": (2357, 334278, 8388, 61778), "constantPositionOffset": (64648, 318680, 7736, 15737),
        "randomPositionOffset": (76171, 321065, 8527, 1038), "positionMirroring": (9133, 321186, 7972, 68510),
        "constantSpeedOffset": (40817, 319536, 8003, 38445), "randomSpeedOffset": (59622, 318908, 7186, 21085),
        "zeroSpeedReport": (72573, 319494, 9339, 5395), "suddenStop": (796, 354318, 9917, 41770),
        "suddenConstantSpeed": (3348, 386606, 13923, 2924), "reversedHeading": (37642, 317618, 8382, 43159),
        "feignedBraking": (563, 366037, 10084, 30117), "accelerationMultiplication": (1082, 365405, 9565, 30749),
        "dosAttack": (57845, 315392, 8759, 203227), "trafficCongestionSybil": (56132, 396128, 10673, 309223),
        "dataReplay": (13246, 323114, 9026, 61415)},
    "highway": {
        "timeDelayAttack": (874, 31257, 4322, 7806), "constantPositionOffset": (6113, 31444, 4105, 2597),
        "randomPositionOffset": (8052, 31923, 4056, 228), "positionMirroring": (1426, 30351, 4290, 8192),
        "constantSpeedOffset": (4866, 31256, 4103, 4034), "randomSpeedOffset": (6160, 31899, 3966, 2234),
        "zeroSpeedReport": (7806, 31794, 4055, 604), "suddenStop": (851, 35502, 4817, 3089),
        "suddenConstantSpeed": (1269, 36939, 5749, 302), "reversedHeading": (4198, 31964, 4027, 4070),
        "feignedBraking": (289, 35856, 4907, 3207), "accelerationMultiplication": (538, 35494, 4658, 3569),
        "dosAttack": (9707, 31757, 4309, 14945), "trafficCongestionSybil": (10041, 39063, 5196, 29594),
        "dataReplay": (2142, 31048, 4468, 6601)}}
CHECKS = ("range", "road", "speed", "position_change", "speed_change", "position_speed", "position_heading", "overlap")
CAR = (5.0, 1.8)


# ── geometry (mdm_lib.py), on arrays ─────────────────────────────────────────

def acos(x):
    return np.arccos(np.clip(x, -1.0, 1.0))


def div(a, b):
    with np.errstate(all="ignore"):
        return np.divide(a, b)


def lens(r0, r1, d):
    """Area shared by two circles."""
    with np.errstate(all="ignore"):
        phi, theta = 2 * acos((r0 * r0 + d * d - r1 * r1) / (2 * r0 * d)), 2 * acos((r1 * r1 + d * d - r0 * r0) / (2 * r1 * d))
        area = 0.5 * r1 * r1 * (theta - np.sin(theta)) + 0.5 * r0 * r0 * (phi - np.sin(phi))
    inside = d <= np.abs(r0 - r1)
    return np.select([(r0 <= 0) | (r1 <= 0), d > r0 + r1, inside], [0.0, 0.0, pi * np.minimum(r0, r1) ** 2], area)


def segment(r, h):
    """Area of a circle's part up to height h."""
    with np.errstate(all="ignore"):
        low = lambda t: r * r * acos((r - t) / r) - (r - t) * np.sqrt(np.maximum(2 * r * t - t * t, 0))  # noqa: E731
        area = np.where(r > h, low(h), pi * r * r - low(2 * r - h))
    return np.select([(r <= 0) | (h <= 0), h > 2 * r], [0.0, pi * r * r], area)


def split_distance(d, r1, r2, total):
    """Position of the middle of the range between the two circles."""
    half = total / 2
    d1, d2 = div(r1 * r1 + d * d - r2 * r2, 2 * d), div(r2 * r2 + d * d - r1 * r1, 2 * d)
    d1, d2 = np.where(d > 0, d1, 0.0), np.where(d > 0, d2, 0.0)
    s = np.where((d > 0) & (d1 + r1 < half) & (d2 + r2 > half), half - (d1 + r1), 0.0)
    d1, d2 = d1 + s, d2 - s
    s = np.where((d > 0) & (d2 + r2 < half) & (d1 + r1 > half), half - (d2 + r2), 0.0)
    return d1 - s, d2 + s


def circle_circle(d, r1, r2, total):
    half = total / 2
    d1, d2 = split_distance(d, r1, r2, total)
    a1, a2 = lens(r1, half, d1), lens(r2, half, d2)
    return np.select([(r1 <= 0) & (r2 <= 0), r1 <= 0, r2 <= 0],
                     [(total >= d) * 1.0, np.where(half >= d1, div(a2, pi * r2 * r2), 0.0),
                      np.where(half >= d2, div(a1, pi * r1 * r1), 0.0)], div(a1 + a2, pi * (r1 * r1 + r2 * r2)))


def at_most(d, r1, r2, total):
    """one_sided_circle_segment_factor"""
    half = total / 2
    d1, d2 = split_distance(d, r1, r2, total)
    a1, a2 = segment(r1, half - (d1 - r1)), segment(r2, half - (d2 - r2))
    return np.select([total > d + r1 + r2, total < d - r1 - r2, (r1 <= 0) & (r2 <= 0), r1 <= 0, r2 <= 0],
                     [1.0, 0.0, (total >= d) * 1.0, np.where(half >= d1, div(a2, pi * r2 * r2), 0.0),
                      np.where(half >= d2, div(a1, pi * r1 * r1), 0.0)], div(a1 + a2, pi * (r1 * r1 + r2 * r2)))


def at_least(d, r1, r2, need):
    """one_sided_circle_segment_factor_minimum"""
    one = lambda r: np.where(d >= need - r, np.clip(div(d + r - need, 2 * r), 0, 1), 0.0)  # noqa: E731
    lo, hi = d - r1 - r2, d + r1 + r2
    base, k = div(hi - need, hi - lo), div(d - need, r1 + r2)
    w = np.where(k > 0, np.minimum(1, 0.5 + k), np.maximum(0, 0.5 + k))
    return np.select([lo >= need, hi <= need, (r1 <= 0) & (r2 <= 0), r1 <= 0, r2 <= 0],
                     [1.0, 0.0, (d >= need) * 1.0, one(r2), one(r1)], np.where(d > 0, base * w, base))


def segment_segment(d, r1, r2, total):
    half = total / 2
    d1, d2 = split_distance(d, r1, r2, total)
    part = lambda x, r: np.where(x - half < r, np.where(x - half > -r, half - (x - r), 2 * r), 0.0)  # noqa: E731
    return np.where((r1 == 0) & (r2 == 0), (d <= total) * 1.0, div(part(d1, r1) + part(d2, r2), 2 * r1 + 2 * r2))


def distance_range(v, u, t, p):
    """calculate_max_min_dist"""
    v, u = np.maximum(v, 0), np.maximum(u, 0)
    mean, dv = (v + u) / 2, np.abs(v - u)
    base, a = mean * t, div(dv, t)
    k = np.select([a < 1, a < 2.5, a < 5], [0.02, 0.03 + (a - 1) * 0.02, 0.05 + (a - 2.5) * 0.02], 0.10)
    k = base * k * np.select([mean > 30, mean > 20], [0.7, 0.85], 1.0)
    lo = np.maximum(0, base - np.minimum(k, 0.25 * p["mpd"] * t * t))
    hi = base + np.minimum(k, 0.25 * p["mpa"] * t * t)
    slack = np.select([dv < 1, dv < 3], [1.0, 2.0], np.inf)
    return np.maximum(lo, base - slack), np.minimum(hi, base + slack)


# ── overlap of two vehicles ──────────────────────────────────────────────────

def ellipse_overlap(dx, dy, w1, h1, a1, w2, h2, a2, n=400):
    """Shared area of two ellipses (axes w, h; rotated by a rad), centres (dx, dy) apart:
    the overlap of their vertical chords, integrated over x."""
    def shape(w, h, a):
        A, B, c, s = (w / 2) ** 2, (h / 2) ** 2, np.cos(a), np.sin(a)
        return A * c * c + B * s * s, (A - B) * s * c, A * B       # var x, cov, det
    (X1, C1, D1), (X2, C2, D2) = shape(w1, h1, a1), shape(w2, h2, a2)
    lo, hi = np.maximum(-np.sqrt(X1), dx - np.sqrt(X2)), np.minimum(np.sqrt(X1), dx + np.sqrt(X2))
    out = np.zeros(len(dx))
    ok = np.flatnonzero((hi > lo) & (D1 > 0) & (D2 > 0))
    x = lo[ok, None] + (hi - lo)[ok, None] * (np.arange(n) + 0.5) / n
    chord = lambda x, X, C, D: (C / X * x, np.sqrt(np.maximum(D / X * (1 - x * x / X), 0)))  # noqa: E731
    m1, s1 = chord(x, X1[ok, None], C1[ok, None], D1[ok, None])
    m2, s2 = chord(x - dx[ok, None], X2[ok, None], C2[ok, None], D2[ok, None])
    m2 = m2 + dy[ok, None]
    out[ok] = np.maximum(0, np.minimum(m1 + s1, m2 + s2) - np.maximum(m1 - s1, m2 - s2)).sum(1) * (hi - lo)[ok] / n
    return out


def gauss(x, sig):
    from math import erf, sqrt
    return 0.5 * (1 + erf(x / sig / sqrt(2)))


def importance(r1, r2, d):
    """importance_factor, for one pair"""
    over = r1 + r2 - d
    if d < 1e-10 or over < 0:
        return 0.0
    small = min(r1, r2) if r2 > r1 else r2
    if over < 2 * small:
        s1, e1, s2, e2 = -r1, -r1 + over, -r2, -r2 + over
    elif r2 > r1:
        s1, e1, s2, e2 = -r1, r1, -(d + r1), -(d - r1)
    else:
        s2, e2, s1, e1 = -r2, r2, -(d + r2), -(d - r2)

    def part(s, e, r):
        if s == -r:
            f = 1.0 if e == r else gauss(e, r / 3)
        else:
            f = gauss(e, r / 3) - gauss(s, r / 3)
        return f / ((e - s) / (2 * r))
    f1, f2 = part(s1, e1, r1), part(s2, e2, r2)
    return 2 * f1 * f2 / (f1 + f2) / d


def overlap_factor(m, i, j, p):
    """intersection_check of message i with j, the last message of another vehicle."""
    out = np.ones(len(i))
    wi, hi, wj, hj = (CAR[k] + 2 * m["px"][q] for q in (i, j) for k in (0, 1))
    dx, dy = m["x"][j] - m["x"][i], m["y"][j] - m["y"][i]
    d = np.hypot(dx, dy)
    near = d <= (np.hypot(wi, hi) + np.hypot(wj, hj)) / 2
    i, j, wi, hi, wj, hj, dx, dy, d = (a[near] for a in (i, j, wi, hi, wj, hj, dx, dy, d))
    ai, aj = (np.radians(np.trunc(m["hed"][q] / 0.01) * 0.01) for q in (i, j))
    shared = ellipse_overlap(dx, dy, np.abs(wi), np.abs(hi), ai, np.abs(wj), np.abs(hj), aj)
    union = pi * (wi * hi + wj * hj) / 4 - shared
    area = np.where(union > 0, div(shared, union), 0.0)
    time = (p["mdi"] - (m["send"][i] - m["send"][j])) / p["mdi"]
    f = np.zeros(len(i))
    centre = np.radians(np.degrees(np.arctan2(dx, dy)))
    fold = lambda a: np.where(a > pi / 2, a - pi, np.where(a < -pi / 2, a + pi, a))  # noqa: E731
    bi, bj = (fold(np.arctan2(np.sin(a - centre), np.cos(a - centre))) for a in (ai, aj))
    ri, rj = wi / 2 * np.sin(bi) + hi / 2 * np.cos(bi), wj / 2 * np.sin(bj) + hj / 2 * np.cos(bj)
    for k in np.flatnonzero(area > 0):
        try:
            f[k] = min(importance(ri[k], rj[k], d[k] or 1e-4) * area[k], area[k])
        except ZeroDivisionError:           # NaN there, never below 0.5
            f[k] = 0.0
    out[near] = np.clip(1.01 - f * time, 0, 1)
    return out


# ── the checks, for one receiver's log ───────────────────────────────────────

def checks(m: dict, p: dict) -> np.ndarray:
    """m: columns of one receiver's log in file order -> factor per message and check (1 = fine)."""
    n = len(m["x"])
    F = np.ones((n, len(CHECKS)))
    F[:, 0] = circle_circle(np.hypot(m["x"] - m["rx"], m["y"] - m["ry"]), m["px"], m["rpx"], np.full(n, p["mpr"]))
    r, e, lim = np.sqrt(m["px"] ** 2 + m["py"] ** 2 + m["pz"] ** 2), m["edge"], p["mpdn"]
    cap = lambda h: np.where(h >= r, 0.0, r * r * acos(div(h, r)) - h * np.sqrt(np.maximum(r * r - h * h, 0)))  # noqa: E731
    seg = div(cap(np.abs(lim - e)), pi * r * r)
    F[:, 1] = np.select([(np.maximum(m["v"] - m["pv"], 0) <= p["mnrs"]) & (e <= 0), r <= 0, e + r <= lim, e - r >= lim, e > lim, e < lim],
                        [1.0, (e >= lim) * 1.0, 0.0, 1.0, 1 - seg, seg], 1.0)
    v, c = np.abs(m["v"]), np.abs(m["pv"])
    F[:, 2] = np.select([v + c / 2 < p["mps"], v - c / 2 > p["mps"]], [1.0, 0.0], div(c / 2 + p["mps"] - v, c))

    # the sender's message with the latest earlier send time, anywhere in the log
    order = np.lexsort((np.arange(n), m["send_ns"], m["who"]))
    who, t = m["who"][order], m["send_ns"][order]
    new = np.r_[True, (who[1:] != who[:-1]) | (t[1:] != t[:-1])]
    run = np.flatnonzero(new)[np.cumsum(new) - 1]                 # first message with this sender and send time
    has = (run > 0) & (who[np.maximum(run - 1, 0)] == who)
    i, o = order[has], order[run[has] - 1]
    if len(i):
        dt = (m["send_ns"][i] - m["send_ns"][o]) / 1e9
        d = np.hypot(m["x"][i] - m["x"][o], m["y"][i] - m["y"][o])
        r1, r2, v, u, cv, cu = m["px"][i], m["px"][o], m["v"][i], m["v"][o], m["pv"][i], m["pv"][o]
        F[i, 3] = circle_circle(d, r1, r2, p["mps"] * dt)
        F[i, 4] = segment_segment(np.abs(v - u), cv, cu, np.where(v > u, p["mpa"], p["mpd"]) * dt)

        slow = (np.maximum(v, u) < 1) & (d - (r1 + r2) <= np.maximum(v, u) * dt)
        w = np.minimum(v, u)
        margin = np.maximum(0, p["mmrd"] + 0.3571 * w - 0.01694 * w * w)
        v2, u2 = v - cv, u + cu
        v2, u2 = np.where(v2 < u2, (v + u) / 2, v2), np.where(v2 < u2, (v + u) / 2, u2)
        (lo1, hi1), (lo2, hi2), (lo0, hi0) = (distance_range(a, b, dt, p) for a, b in ((v + cv, u - cu), (v2, u2), (v, u)))
        least = (1 - circle_circle(d, r1, r2, lo1) + at_least(d, r1, r2, lo2 - margin) + at_least(d, r1, r2, lo0 - margin)) / 3
        most = sum(at_most(d, r1, r2, h + p["mmru"]) for h in (hi0, hi1, hi2)) / 3
        F[i, 5] = np.where((dt >= p["mtd"]) | slow, 1.0, np.minimum(least, most))

        turn = np.abs(m["hed"][i] - np.degrees(np.arctan2(m["x"][i] - m["x"][o], m["y"][i] - m["y"][o])) % 360)
        turn = np.where(turn > 180, 360 - turn, turn)
        total = 0
        for a in (np.maximum(turn - m["ph"][i], 0), np.minimum(turn + m["ph"][i], 180)):
            along, exact = d * np.cos(np.radians(a)), (a <= p["mhc"]) * 1.0
            total = total + np.where(r1 == 0, exact, div(segment(r1, r1 + along), pi * r1 * r1)) \
                + np.where(r2 == 0, exact, 1 - div(segment(r2, r2 - along), pi * r2 * r2))
        F[i, 6] = np.where((dt >= p["pht"]) | (d < 1) | (v - cv < 1), 1.0, total / 4)

    # every other vehicle's last message, if received within mdi seconds
    later, last = np.full(n, n), {}
    for k in range(n - 1, -1, -1):
        later[k], last[m["who"][k]] = last.get(m["who"][k], n), k
    lag = int(p["mdi"] * 1e9)
    for a in range(0, n, 500):
        i = np.arange(a, min(a + 500, n))
        j = np.flatnonzero(m["rcv_ns"][: i[-1] + 1] >= m["rcv_ns"][i].min() - lag)
        ok = (j[None] < i[:, None]) & (later[j][None] >= i[:, None]) & (m["who"][j][None] != m["who"][i][:, None]) \
            & (m["rcv_ns"][i][:, None] - m["rcv_ns"][j][None] <= lag)
        ok &= (np.abs(m["x"][i][:, None] - m["x"][j][None]) < 60) & (np.abs(m["y"][i][:, None] - m["y"][j][None]) < 60)
        ii, jj = np.nonzero(ok)
        if len(ii):
            np.minimum.at(F[:, 7], i[ii], overlap_factor(m, i[ii], j[jj], p))
    return F


def columns(log: list[dict]) -> dict:
    num = lambda v: [float(x) for x in (v.split(",") if isinstance(v, str) else v)]  # noqa: E731
    s = [q["sender"] for q in log]
    pos, err = np.array([num(q["pos"]) for q in s]), np.array([num(q["pos_noise"]) for q in s])
    r = [q["receiver"] for q in log]
    rpos, rerr = np.array([num(q["pos"]) for q in r]), np.array([num(q["pos_noise"]) for q in r])
    f = lambda k: np.array([float(q[k]) for q in s])  # noqa: E731
    send, rcv = (np.array([int(q[k]) for q in log], dtype=np.int64) for k in ("sendTime", "rcvTime"))
    sender = np.array([str(q["sender_id"]) for q in log])
    return {"x": pos[:, 0], "y": pos[:, 1], "px": err[:, 0], "py": err[:, 1], "pz": err[:, 2], "rx": rpos[:, 0], "ry": rpos[:, 1],
            "rpx": rerr[:, 0], "v": f("spd"), "pv": f("spd_noise"), "hed": f("hed"), "ph": f("hed_noise"),
            "edge": f("distance_to_road_edge"), "send_ns": send, "rcv_ns": rcv, "send": send / 1e9, "sender": sender,
            "who": np.unique(sender, return_inverse=True)[1], "label": np.array([int(q.get("attacker", 0)) for q in log])}


def run(job) -> None:
    data, part, scenario, path, shard, shards = job
    z = zipfile.ZipFile(path.format(part=part))
    inner = [n for n in z.namelist() if part in n and n.endswith(".zip")]
    if inner:
        z = zipfile.ZipFile(io.BytesIO(z.read(inner[0])))
    out, logs = [], []
    for name in sorted(n for n in z.namelist() if n.endswith(".json"))[shard::shards]:
        log = json.loads(z.read(name))
        if not log:
            continue
        m = columns(log)
        F = checks(m, PARAMS[data]).astype(np.float32)
        logs.append(pd.DataFrame(m))
        out.append(pd.DataFrame({"sender": m["sender"], "send_ms": np.round(m["send_ns"] / 1e6).astype(np.int64), "rcv": m["rcv_ns"],
                                 "label": m["label"], **dict(zip(CHECKS, F.T))}))
    pd.concat(out, ignore_index=True).to_pickle(work(data, "catch", f"{part}_{scenario}_{shard}.pkl"))
    pd.concat(logs, ignore_index=True).to_pickle(work(data, "catch", f"log_{part}_{scenario}_{shard}.pkl"))


def run_merged(job) -> None:
    """All receivers' logs as one, each broadcast once (first reception)."""
    data, part, scenario = job
    m = read(data, f"log_{part}_{scenario}").sort_values("rcv_ns", kind="stable")
    m = m.assign(ms=(m.send_ns / 1e6).round()).drop_duplicates(["sender", "ms"])
    m["who"] = pd.factorize(m.sender)[0]
    F = checks({c: m[c].values for c in m.columns}, PARAMS[data]).astype(np.float32)
    pd.DataFrame({"sender": m.sender.values, "rcv": m.rcv_ns.values, "merged": np.fmin.reduce(F, axis=1)}).to_pickle(
        work(data, "catch", f"merged_{part}_{scenario}_0.pkl"))


def read(data: str, stem: str) -> pd.DataFrame:
    folder = work(data, "catch")
    return pd.concat([pd.read_pickle(os.path.join(folder, n)) for n in sorted(os.listdir(folder)) if n.rsplit("_", 1)[0] == stem],
                     ignore_index=True)


def predictions(data: str, part: str, scenario: str) -> pd.DataFrame:
    df = read(data, f"{part}_{scenario}")
    df["factor"] = df[list(CHECKS)].min(axis=1)           # NaN (a comparison that is never true) is skipped, as in the original
    return df


def check(data: str) -> dict:
    out = {}
    for sc, theirs in PUBLISHED[data].items():
        d = predictions(data, "Test", sc)
        hit, att = d.factor < 0.5, d.label == 1
        ours = tuple(int(x) for x in ((hit & att).sum(), (~hit & ~att).sum(), (hit & ~att).sum(), (~hit & att).sum()))
        f1 = lambda c: 2 * c[0] / (2 * c[0] + c[2] + c[3])  # noqa: E731
        out[sc] = {"ours": ours, "published": theirs, "f1": round(f1(ours), 3), "published_f1": round(f1(theirs), 3)}
        print(f"check {data:<8}{sc:<28} TP TN FP FN {ours} published {theirs}  F1 {f1(ours):.3f} / {f1(theirs):.3f}", flush=True)
    return out


# ── comparison ───────────────────────────────────────────────────────────────

def same_broadcasts(data: str, part: str, scenario: str, road_map: str = "others") -> pd.DataFrame:
    """Our stream (first reception of each broadcast) with CaTch's factor and our model's score."""
    ours = load(data, part, scenario)
    f = np.load(work(data, "features", f"{road_map}_{part}_{scenario}.npz"), allow_pickle=True)
    booster, _ = load_model(data, road_map)
    ours = ours.sort_values("rcvTime", kind="stable")            # the order of the feature file
    assert (f["y"] == ours.label.values).all() and (f["sender"].astype(str) == ours.sender_id.values).all()
    ours = pd.DataFrame({"sender": ours.sender_id.values, "rcv": ours.rcvTime.values, "label": ours.label.values,
                         "p": booster.inplace_predict(f["X"])})
    key = ["sender", "rcv"]
    c = predictions(data, part, scenario).drop_duplicates(key)[key + ["factor"]]
    m = ours.merge(c, on=key, how="left").merge(read(data, f"merged_{part}_{scenario}"), on=key, how="left")
    if len(m) != len(ours) or m[["factor", "merged"]].isna().any().any():
        raise RuntimeError(f"{data} {part} {scenario}: {m[['factor', 'merged']].isna().sum().to_dict()} broadcasts without a CaTch result")
    return m.assign(scenario=scenario)


def per_vehicle(m: pd.DataFrame) -> pd.DataFrame:
    m = m.assign(flag=m.factor < 0.5, low=1 - m.factor, flag_m=m.merged < 0.5, low_m=1 - m.merged)
    v = m.groupby(["scenario", "sender"]).agg(
        y=("label", "max"), ours=("p", "max"), share=("flag", "mean"), lowest=("low", "max"),
        share_merged=("flag_m", "mean"), lowest_merged=("low_m", "max")).reset_index()
    v.index = v.scenario + "|" + v.sender
    return v


def at_test_far(v: pd.DataFrame, far: float) -> float:
    """Detection with the threshold set so that at most `far` of these honest traces are alerted."""
    honest = np.sort(v.p[v.y == 0].values)
    return float((v.p[v.y == 1] > honest[len(honest) - int(far * len(honest)) - 1]).mean())


def f1_at(p, y, thr) -> dict:
    hit, y = p >= thr, y == 1
    tp, fp, fn = (hit & y).sum(), (hit & ~y).sum(), (~hit & y).sum()
    return {"precision": float(tp / max(tp + fp, 1)), "recall": float(tp / max(tp + fn, 1)), "f1": float(2 * tp / max(2 * tp + fp + fn, 1)),
            "false_positive_rate": float(fp / max((~y).sum(), 1))}


def compare(data: str, road_map: str = "others") -> dict:
    val, test = (pd.concat([same_broadcasts(data, part, sc, road_map) for sc in PUBLISHED[data]], ignore_index=True)
                 for part in ("Validation", "Test"))
    _, thr = load_model(data, road_map)
    grid = np.quantile(val.p[val.label == 1], np.linspace(0.001, 0.8, 400))
    best = float(max(grid, key=lambda t: f1_at(val.p.values, val.label.values, t)["f1"]))
    ways = {"CaTch": (lambda m: (m.factor < 0.5).values, 0.5), "CaTch, merged stream": (lambda m: (m.merged < 0.5).values, 0.5),
            "ours, vehicle threshold": (lambda m: m.p.values, thr), "ours, F1 threshold from Validation": (lambda m: m.p.values, best)}
    out = {"messages": len(test), "message_level": {}, "vehicle_level": {}}
    for name, (score, limit) in ways.items():
        per = {sc: round(f1_at(score(g).astype(float), g.label.values, limit)["f1"], 3) for sc, g in test.groupby("scenario")}
        r = {**f1_at(score(test).astype(float), test.label.values, limit), "mean_f1_over_attacks": float(np.mean(list(per.values()))), "f1_per_attack": per}
        out["message_level"][name] = r
        print(f"{data:<8}messages {name:<36}" + "  ".join(f"{k} {v:.3f}" for k, v in r.items() if k != "f1_per_attack"), flush=True)
    v, t, unseen = per_vehicle(val), per_vehicle(test), unseen_vehicles(data)
    v = v[v.scenario != SYBIL_SCENARIO]
    fixed = {sc: unlabelled_attackers(data, "Test", sc) for sc in PUBLISHED[data]}
    for name in ("share", "lowest", "share_merged", "lowest_merged", "ours"):
        vv = v.rename(columns={name: "p"})
        limit = thr if name == "ours" else far_threshold(vv, 0.01)
        s = t.rename(columns={name: "p"})[["y", "p", "scenario", "sender"]]
        corrected = s.assign(y=[int(a or n in fixed[sc]) for a, n, sc in zip(s.y, s.sender, s.scenario)])
        new = s.sender.isin(unseen) | ((s.scenario == SYBIL_SCENARIO) & (s.y == 1))
        r = {"threshold": float(limit), "validation_false_alarms": float((vv.p[vv.y == 0] >= limit).mean()),
             "all": non_sybil_metrics(s, limit, 0), "corrected": non_sybil_metrics(corrected, limit, 0),
             "unseen": non_sybil_metrics(s[new], limit, 0),
             "detection_at_test_far": {f: at_test_far(s[s.scenario != SYBIL_SCENARIO], f) for f in (0.01, 0.05, 0.10)},
             "per_attack": (s.p >= limit)[s.y == 1].groupby(s.scenario[s.y == 1]).mean().round(3).to_dict()}
        out["vehicle_level"][name] = r
        a = r["all"]
        print(f"{data:<8}vehicles {name:<15} detected {a['detection_rate']:.3f} FAR {a['false_alarm_rate']:.3f} (validation {r['validation_false_alarms']:.3f}) "
              f"AUC {a['auc']:.3f} Sybil {a['sybil_detection_rate']:.3f} at test FAR {({k: round(x, 3) for k, x in r['detection_at_test_far'].items()})}", flush=True)
    honest = (t.y == 0) & (t.scenario != SYBIL_SCENARIO)
    out["honest traces with a flagged message"] = {"CaTch": float((t.share[honest] > 0).mean()), "CaTch, merged stream": float((t.share_merged[honest] > 0).mean())}
    print(out["honest traces with a flagged message"])
    return out


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--data", choices=list(PARAMS), required=True)
    ap.add_argument("--step", choices=["all", "run", "merged", "check", "compare"], default="all")
    ap.add_argument("--only", help="one attack (with --step run)")
    ap.add_argument("--workers", type=int, default=5)
    args = ap.parse_args()
    data, out_dir = args.data, os.path.join(RESULTS_DIR, "official_split", args.data)
    os.makedirs(work(data, "catch"), exist_ok=True)
    if args.step in ("all", "run"):
        shards = 4 if data == "urban" else 1
        jobs = [(data, part, sc, path, k, shards) for part in ("Test", "Validation") for sc, path in sources(data)
                for k in range(shards) if sc in PUBLISHED[data] and args.only in (None, sc)]
        with ProcessPoolExecutor(args.workers) as pool:
            list(pool.map(run, jobs))
    if args.step in ("all", "merged"):
        with ProcessPoolExecutor(args.workers) as pool:
            list(pool.map(run_merged, [(data, part, sc) for part in ("Test", "Validation") for sc in PUBLISHED[data]]))
    path = os.path.join(out_dir, "catch.json")
    res = json.load(open(path, encoding="utf-8")) if os.path.exists(path) else {}
    if args.step in ("all", "check"):
        res["check_against_published_counts"] = check(data)
    if args.step in ("all", "compare"):
        res["comparison"] = compare(data)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(res, fh, indent=2)


if __name__ == "__main__":
    main()
