#!/usr/bin/env python3
"""
Two open points of the Paper 2 review, on VeReMi NextGen's own partitions:

  1. Road map from separate traffic. official_split.py builds the map of the test area
     from the benign traffic of the test partition itself (other vehicles). Here it comes
     from another recording of the same roads: the benign 7 AM traffic. Vehicles that also
     occur in the 2 AM data are removed. Features, model and threshold are rebuilt with
     that map, so training and test see the same kind of map.
  2. Physics thresholds for urban traffic. They were set on highway traffic. Here four of
     them (kinematic error, speed, heading and acceleration mismatch) are set on urban
     Train and Validation traffic only. The Test partition is replayed once, at the end.

How the urban thresholds are chosen (fixed here, before any test result):
  * candidates: the present values, and the values at which each rule fires on at most
    0.3 / 0.1 / 0.03 / 0.01 % of the benign urban Train + Validation messages;
  * the acceleration limit never goes below its present value: in VeReMi the claimed
    acceleration matches the speed change up to rounding, so the shares above would give
    limits near 0.002 m/s2, which no real sensor could meet;
  * every candidate is replayed through the checks and the fusion on Train + Validation,
    with ML scores of the *highway* model, so no vehicle is scored by a model that saw it;
  * of the candidates that revoke at most 1 percentage point fewer attackers than the
    present values, take the one with the fewest honest vehicles revoked, then the fewest
    alerted, then the most attackers revoked.

With the separate map it also repeats the two other tables that use this map, the fusion
ablation and the comparison with CaTch (if catch_baseline.py was run before), and writes
summary.md: every main number next to the one with the map of official_split.py.

Needs, besides what official_split.py needs, the benign 7 AM archives from
https://doi.org/10.5281/zenodo.19665762 (only these two files):
    dataset/InTAS_highway_7.zip   (833 MB)
    dataset/InTAS_urban_7.zip     (965 MB)

    python -m ids.experiments.separate_map                    # everything
    python -m ids.experiments.separate_map --map others       # point 2 only, no download needed

Finished steps are kept and skipped when the script is started again (--force repeats
them). It never overwrites a result of official_split.py. At the end it writes
separate_map_results.zip (or thresholds_results.zip): send that file back.
"""

from __future__ import annotations

import argparse
import glob
import json
import logging
import os
import platform
import shutil
import sys
import tempfile
import time
import zipfile
from concurrent.futures import ProcessPoolExecutor as _Pool
from multiprocessing import get_context
from types import SimpleNamespace

import numpy as np
import pandas as pd

from ids import config
from ids.core.evidence import STRONG, Evidence
from ids.core.features import MESSAGE_FEATURES, WINDOW_FEATURES, FeatureExtractor, veremi_row_to_bsm
from ids.core.roadmap import RoadMap
from ids.experiments import catch_baseline, fusion_ablation, official_split as o
from ids.experiments.heldout_map_report import pipeline_summary
from ids.experiments.revocation_rules import RULES, revocations
from ids.experiments.train import RESULTS_DIR, SYBIL_SCENARIO
from ids.experiments.tune_overlap import Row, distances
from ids.layers.l1_plausibility import PlausibilityChecker
from ids.layers.l3_fusion import EvidenceFusion

MAP_ZIPS = {"highway": "dataset/InTAS_highway_7.zip", "urban": "dataset/InTAS_urban_7.zip"}
OUT = os.path.join(RESULTS_DIR, "official_split", "separate_map")
MIN_COVERAGE = 0.90                                   # of benign Test messages that lie on the separate map
SHARES = (0.003, 0.001, 0.0003, 0.0001)               # candidate firing shares per rule
MAX_LOSS_PP = 1.0
CURRENT = "present values"
IDX = {f: i for i, f in enumerate(MESSAGE_FEATURES)}
FLOOR = ("MAX_ACCEL_INCONSISTENCY",)                  # limits that are never set below their present value
# config name -> message feature it limits
LIMITS = {"MAX_KINEMATIC_ERR_M": "kinematic_error", "MAX_SPEED_INCONSISTENCY": "speed_consistency",
          "MAX_HEADING_INCONSISTENCY_DEG": "heading_consistency", "MAX_ACCEL_INCONSISTENCY": "accel_consistency"}


def ProcessPoolExecutor(workers: int):  # noqa: N802
    """Fresh processes on every system: a process forked after xgboost ran hangs."""
    return _Pool(workers, mp_context=get_context("spawn"))


def log(*a) -> None:
    print(time.strftime("%H:%M:%S"), *a, flush=True)


def write_json(path: str, data) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path + ".tmp", "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2)
    os.replace(path + ".tmp", path)


def read_json(path: str):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def map_path(data: str) -> str:
    return o.work(data, "road_map_7am.npz")


# ── 1. road map from the 7 AM traffic ────────────────────────────────────────

def json_members(path: str, tmp: str):
    """(name, bytes) of every message log in a zip file, however deeply the zips are nested."""
    with zipfile.ZipFile(path) as z:
        for name in sorted(z.namelist()):
            low = name.lower()
            if low.endswith(".json") and "ground" not in low:
                yield name, z.read(name)
            elif low.endswith(".zip"):
                fd, inner = tempfile.mkstemp(suffix=".zip", dir=tmp)
                with os.fdopen(fd, "wb") as dst, z.open(name) as src:
                    shutil.copyfileobj(src, dst, 1 << 20)
                try:
                    for n, b in json_members(inner, tmp):
                        yield f"{name}/{n}", b
                finally:
                    os.remove(inner)


def read_benign(path: str) -> dict[str, np.ndarray]:
    """Position, heading and speed of every broadcast (first reception), in order of reception."""
    from ids.experiments.convert_veremi_nextgen import extract_features
    codes: dict[str, int] = {}
    parts, files = [], 0
    tmp = tempfile.mkdtemp(prefix="veremi7_", dir="dataset")
    try:
        for name, raw in json_members(path, tmp):
            msgs = json.loads(raw)
            if not isinstance(msgs, list):
                continue
            rows = []
            for msg in msgs:
                if not isinstance(msg, dict) or "sender" not in msg or int(msg.get("attacker", 0) or 0):
                    continue
                f = extract_features(msg)
                sender = codes.setdefault(str(f["sender_id"]), len(codes))
                rcv = int(f["rcvTime"])
                rows.append((f["pos_x"], f["pos_y"], f["hed"] % 360.0, f["spd"], sender, rcv,
                             round((rcv - f["inter_msg_gap"] * 1e9) / 1e6)))
            if rows:
                num = np.array([r[:4] for r in rows], dtype=np.float64)
                key = np.array([r[4:] for r in rows], dtype=np.int64)
                parts.append((num, key))
            files += 1
            if files % 500 == 0:
                log(f"  {files} logs, {sum(len(k) for _, k in parts):,} receptions")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    if not parts:
        raise SystemExit(f"no messages found in {path}")
    num, key = np.concatenate([p[0] for p in parts]), np.concatenate([p[1] for p in parts])
    order = np.argsort(key[:, 1], kind="stable")
    num, key = num[order], key[order]
    _, first = np.unique(key[:, [0, 2]], axis=0, return_index=True)       # one row per (sender, send time)
    first.sort()
    names = np.array(sorted(codes, key=codes.get))
    log(f"  {files} logs, {len(key):,} receptions, {len(first):,} messages, {len(names):,} vehicles")
    return {"num": num[first], "sender": key[first, 0], "names": names}


def build_map(data: str, zip_path: str) -> None:
    log(f"road map {data}: reading {zip_path}")
    d = read_benign(zip_path)
    ours = set().union(*(set(o.load(data, p, "normal").sender_id) for p in o.PARTS))
    shared = np.isin(d["names"], sorted(ours))
    keep = ~shared[d["sender"]]
    num, sender = d["num"][keep], d["sender"][keep]
    first = np.zeros(len(sender), dtype=bool)
    first[np.unique(sender, return_index=True)[1]] = True
    road = RoadMap(5.0)
    for (x, y, h, s), f in zip(num.tolist(), first.tolist()):
        road.add(x, y, h, s, f)
    road.save(map_path(data))
    res = {"source": os.path.basename(zip_path), "messages": int(len(num)), "vehicles": int(len(np.unique(sender))),
           "vehicles_removed_because_in_2am_data": int(shared.sum()), "cells": len(road), "coverage": {}}
    for part in o.PARTS:
        n = o.load(data, part, "normal")
        q = np.array([road.query(x, y, h) for x, y, h in zip(n.pos_x, n.pos_y, n.hed % 360.0)])
        res["coverage"][part] = {"on_map": float((q[:, 0] > 0).mean()), "usual_direction": float((q[:, 1] == 0).mean())}
        log(f"  {data} {part}: {100 * res['coverage'][part]['on_map']:.1f} % of benign messages on the map, "
            f"{100 * res['coverage'][part]['usual_direction']:.1f} % in a usual direction")
    write_json(os.path.join(OUT, f"map_{data}.json"), res)


def check_coverage(data: str, accept: bool) -> None:
    c = read_json(os.path.join(OUT, f"map_{data}.json"))["coverage"]
    low = {p: round(v["on_map"], 3) for p, v in c.items() if v["on_map"] < MIN_COVERAGE}
    if low and not accept:
        raise SystemExit(f"The 7 AM traffic covers too little of the {data} 2 AM roads: {low}. "
                         f"Please send {os.path.join(OUT, f'map_{data}.json')} back before going on "
                         "(--accept-coverage continues anyway).")


def features(job) -> int:
    """official_split.features with the separate map, the same for every vehicle."""
    data, part, scenario = job
    df = o.load(data, part, scenario).sort_values("rcvTime", kind="stable")
    ext = FeatureExtractor(road_map=RoadMap.load(map_path(data)))
    X = np.empty((len(df), len(WINDOW_FEATURES)), dtype=np.float32)
    for i, row in enumerate(df.itertuples(index=False)):
        X[i] = ext.process(veremi_row_to_bsm(row)).window
    path = o.work(data, "features", f"separate_{part}_{scenario}.npz")
    np.savez(path + ".tmp.npz", X=X, y=df.label.values.astype(np.int8), sender=df.sender_id.values.astype(str))
    os.replace(path + ".tmp.npz", path)
    return len(X)


def classifier(data: str, m: str, n_seeds: int, unseen, fixed) -> dict:
    runs = []
    for seed in range(n_seeds):
        if not os.path.exists(o.work(data, f"model_{m}{seed or ''}_meta.json")):
            log(f"training {data}, seed {seed}")
            o.train(data, m, seed)
        runs.append(o.classifier_test(data, m, data, unseen, fixed, seed))
    out = {"seed_0": runs[0], "seeds": {}}
    for k in ("all_test_vehicles", "unseen_test_vehicles", "all_corrected_labels", "unseen_corrected_labels"):
        out["seeds"][k] = {c: {"mean": float(np.mean([r[k][c] for r in runs])),
                               "std": float(np.std([r[k][c] for r in runs], ddof=1)) if n_seeds > 1 else None,
                               "runs": [r[k][c] for r in runs]}
                           for c in ("detection_rate", "false_alarm_rate", "auc", "sybil_detection_rate")}
    if data == "urban":
        out["highway_model"] = o.classifier_test(data, m, "highway", unseen, fixed)
    return out


# ── 2. physics thresholds for urban traffic (Train and Validation only) ──────

def set_limits(limits: dict | None) -> None:
    """The checks read ids.config at every message, so this changes them in this process."""
    for k, v in (limits or PRESENT).items():
        setattr(config, k, float(v))


PRESENT = {k: float(getattr(config, k)) for k in LIMITS}


def candidates(m: str) -> dict[str, dict]:
    """Limits at which each rule fires on at most the given share of benign urban messages."""
    X = np.concatenate([np.load(o.work("urban", "features", f"{m}_{p}_normal.npz"))["X"] for p in ("Train", "Validation")])
    last = X[:, 3:-1:4].astype(float)                                     # features of the latest message
    f = lambda n: last[:, IDX[n]]                                         # noqa: E731
    usable = (f("has_prev") > 0) & (f("beacon_interval") <= config.FRESH_PREV_S)
    out = {CURRENT: dict(PRESENT)}
    for share in SHARES:
        allowed = int(np.floor(share * len(last)))
        limits = {}
        for name, feat in LIMITS.items():
            ok = usable & (f("displacement") >= config.MIN_DISPLACEMENT_FOR_HEADING_M) if feat == "heading_consistency" else usable
            v = np.sort(f(feat)[ok])[::-1]
            limits[name] = float(v[allowed]) if len(v) > allowed else 0.0  # the rule fires above the limit
            if name in FLOOR:
                limits[name] = max(limits[name], PRESENT[name])
        out[f"{100 * share:g} % of benign messages"] = limits
    rates = {n: {k: float((usable & (f(feat) > c[k]) & ((feat != "heading_consistency") |
                                                        (f("displacement") >= config.MIN_DISPLACEMENT_FOR_HEADING_M))).mean())
                 for k, feat in LIMITS.items()} for n, c in out.items()}
    return {n: {"limits": c, "share_of_benign_messages_flagged": rates[n]} for n, c in out.items()}


def replay_candidates(job) -> list[tuple]:
    """One scenario through L1 and L3 for every candidate; messages and scores are read once."""
    part, scenario, m, cands = job
    df = o.load("urban", part, scenario).sort_values("rcvTime", kind="stable")
    X = np.load(o.work("urban", "features", f"{m}_{part}_{scenario}.npz"))["X"]
    booster, thr = o.load_model("highway", m, threads=1)
    flagged = booster.inplace_predict(X) >= thr
    closest = distances(df)["aligned"]
    msgs = []
    for i, (r, latest) in enumerate(zip(df.itertuples(index=False), X[:, 3:-1:4].astype(float))):
        recv, row = r.rcvTime / 1e9, Row(latest)
        row.closest_now = closest[i]
        msgs.append((SimpleNamespace(sender_id=str(r.sender_id), certificate_id="", recv_time=recv,
                                     send_time=recv - r.inter_msg_gap, signature="", has_kinematics=True,
                                     speed=r.spd, accel=r.acl), row))
    attacker, fixed = df.groupby("sender_id").label.max(), o.unlabelled_attackers("urban", part, scenario)
    ml, rows = Evidence("ml_anomaly", STRONG, "", layer="ml"), []
    for name, limits in cands.items():
        set_limits(limits)
        checker = PlausibilityChecker()
        ev = [checker.check(b, row) for b, row in msgs]
        for use_ml in (False, True):
            fusion, alerts = EvidenceFusion(), []
            for i, (b, _) in enumerate(msgs):
                a = fusion.add(b, ev[i] + [ml] * bool(use_ml and flagged[i]))
                if a:
                    alerts.append(a)
            revoked, alerted = revocations(alerts, next(iter(RULES.values()))), {a["vehicle_id"] for a in alerts}
            rows += [(part, scenario, use_ml, name, s, bool(a or s in fixed), s in alerted, s in revoked)
                     for s, a in attacker.items()]
    set_limits(None)
    return rows


def calibrate(m: str, workers: int) -> dict:
    cands = candidates(m)
    for n, c in cands.items():
        log(f"candidate {n}: " + ", ".join(f"{k} {v:.2f}" for k, v in c["limits"].items()))
    jobs = [(p, sc, m, {n: c["limits"] for n, c in cands.items()}) for p in ("Train", "Validation") for sc in o.scenarios("urban")]
    jobs.sort(key=lambda j: j[1] != SYBIL_SCENARIO)                       # the largest first
    with ProcessPoolExecutor(workers) as pool:
        rows = [r for part in pool.map(replay_candidates, jobs) for r in part]
    t = pd.DataFrame(rows, columns=["part", "scenario", "ml", "candidate", "vehicle", "attacker", "alerted", "revoked"])
    table = {}
    for (ml, name), g in t.groupby(["ml", "candidate"], sort=False):
        a, h = g[g.attacker & (g.scenario != SYBIL_SCENARIO)], g[~g.attacker]
        table.setdefault("rules + ML" if ml else "rules only", {})[name] = {
            "attackers": int(len(a)), "attackers_detected_pct": 100 * float(a.alerted.mean()),
            "attackers_revoked_pct": 100 * float(a.revoked.mean()), "honest_vehicles": int(h.vehicle.nunique()),
            "honest_alerted": int(h[h.alerted].vehicle.nunique()), "honest_revoked": int(h[h.revoked].vehicle.nunique())}
    r = table["rules + ML"]
    allowed = [n for n in r if r[n]["attackers_revoked_pct"] >= r[CURRENT]["attackers_revoked_pct"] - MAX_LOSS_PP]
    chosen = min(allowed, key=lambda n: (r[n]["honest_revoked"], r[n]["honest_alerted"], -r[n]["attackers_revoked_pct"]))
    for kind, rows_ in table.items():
        for n, v in rows_.items():
            log(f"{kind:<11}{n:<28} attackers revoked {v['attackers_revoked_pct']:.1f} %, honest alerted {v['honest_alerted']}, "
                f"revoked {v['honest_revoked']} of {v['honest_vehicles']}{'   <- chosen' if n == chosen and kind == 'rules + ML' else ''}")
    return {"traffic": "urban Train + Validation", "ml_scores": "highway model", "max_loss_pp": MAX_LOSS_PP,
            "candidates": cands, "results": table, "chosen": chosen, "limits": cands[chosen]["limits"]}


# ── 3. complete pipeline on Test ─────────────────────────────────────────────

class MapDetector(o.Detector):
    """official_split.Detector with the separate map."""

    def __init__(self, data: str, scenario: str, m: str, model_data: str, seed: int = 0):
        super().__init__(data, scenario, m, model_data, seed)
        if m == "separate":
            self.road_map = RoadMap.load(map_path(data))


def replay_test(job) -> tuple[list[dict], int]:
    from ids.layers.l0_crypto import CRLCache
    from ids.service import IDSPipeline
    logging.getLogger().setLevel(logging.ERROR)
    data, variant, scenario, m, model_data, limits = job
    set_limits(limits)
    det = MapDetector(data, scenario, m, model_data) if model_data else None
    pipe = IDSPipeline(crl=CRLCache(), detector=det)
    part = o.load(data, "Test", scenario).sort_values("rcvTime", kind="stable")
    first, alerts = {}, []
    for row in part.itertuples(index=False):
        bsm = veremi_row_to_bsm(row)
        first.setdefault(bsm.sender_id, bsm.recv_time)
        if det is not None and m == "others":
            det.road_map.use(bsm.sender_id)
        alerts += pipe.process_bsm(bsm)
    set_limits(None)
    if pipe.ml_errors:
        raise RuntimeError(f"{job}: {pipe.ml_errors} ML errors")
    revoked, alerted = revocations(alerts, next(iter(RULES.values()))), {a["vehicle_id"] for a in alerts}
    return [{"variant": variant, "scenario": scenario, "vehicle": s, "attacker": int(a), "alerted": int(s in alerted),
             "revoked": int(s in revoked), "time_to_revoke_s": revoked[s] - first[s] if s in revoked else None}
            for s, a in part.groupby("sender_id").label.max().items()], det.misses if det else 0


def test_pipeline(data: str, m: str, limits: dict | None, workers: int, unseen, fixed, out_dir: str) -> dict:
    variants = {} if m == "others" else {f"{m} map": (data, None)}        # 'others' with present values: official_split.py
    if data == "urban":
        variants[f"{m} map, urban thresholds"] = (data, limits)
        variants["rules only, urban thresholds"] = (None, limits)
        if m == "separate":
            variants["separate map, highway model"] = ("highway", None)
    same = data == "urban" and limits == PRESENT                          # nothing to replay twice
    if same and m == "separate":
        del variants["separate map, urban thresholds"]
    jobs = [(data, v, sc, m, model, lim) for sc in reversed(o.scenarios(data)) for v, (model, lim) in variants.items()]
    with ProcessPoolExecutor(workers) as pool:
        done = list(pool.map(replay_test, jobs))
    v = pd.DataFrame([r for rows, _ in done for r in rows])
    v["attacker_corrected"] = [int(a or s in fixed[sc]) for a, s, sc in zip(v.attacker, v.vehicle, v.scenario)]
    v.to_csv(os.path.join(out_dir, f"pipeline_vehicles_{data}.csv"), index=False)
    out = {"windows_scored_outside_the_batch": int(sum(n for _, n in done)), "urban_thresholds_equal_present_values": same}
    for name, g in v.groupby("variant", sort=False):
        c = g.assign(attacker=g.attacker_corrected)
        out[name] = {"all_test_vehicles": pipeline_summary(g), "unseen_test_vehicles": pipeline_summary(g[g.vehicle.isin(unseen)]),
                     "all_corrected_labels": pipeline_summary(c), "unseen_corrected_labels": pipeline_summary(c[c.vehicle.isin(unseen)])}
        s = out[name]["all_corrected_labels"]
        log(f"TEST {data}, {name}: attackers detected {s['detected_pct']} %, revoked {s['revoked_pct']} % | honest alerted "
            f"{s['unique_honest_alerted']}/{s['unique_honest']}, revoked {len(s['honest_revoked_vehicles'])} (corrected labels)")
    return out


# ── 4. the other tables that use the map, and a summary ──────────────────────

def fusion_job(job) -> list[dict]:
    data, scenario, m, limits = job
    set_limits(limits)
    rows = fusion_ablation.run_policies(data, scenario, MapDetector(data, scenario, m, data))
    set_limits(None)
    return rows


def main_variant(pipeline: dict) -> str:
    """The system the paper reports: separate map, and the urban thresholds where they differ."""
    return "separate map, urban thresholds" if "separate map, urban thresholds" in pipeline else "separate map"


def fusion(data: str, limits: dict | None, workers: int, out_dir: str) -> dict:
    jobs = sorted(((data, sc, "separate", limits) for sc in o.scenarios(data)), key=lambda j: j[1] != SYBIL_SCENARIO)
    with ProcessPoolExecutor(workers) as pool:
        v = pd.DataFrame([r for rows in pool.map(fusion_job, jobs) for r in rows])
    stored = pd.read_csv(os.path.join(out_dir, f"pipeline_vehicles_{data}.csv"), dtype={"vehicle": str})
    stored = stored[stored.variant == main_variant(read_json(os.path.join(out_dir, f"pipeline_{data}.json")))]
    both = v[(v.policy == "fusion") & (v.layers == "rules + ML")].merge(stored, on=["scenario", "vehicle"],
                                                                      suffixes=("", "_stored"), validate="1:1")
    if len(both) != len(stored) or (both.alerted != both.alerted_stored).any() or (both.revoked != both.revoked_stored).any():
        raise SystemExit(f"{data}: the fusion replay does not reproduce the pipeline results")
    return fusion_ablation.summarise(data, v)


def summary(out_dir: str) -> str:
    old = lambda d, f: read_json(os.path.join(RESULTS_DIR, "official_split", d, f))  # noqa: E731
    new = lambda f: read_json(os.path.join(out_dir, f))                   # noqa: E731
    pct = lambda c: f"{100 * c['mean']:.1f} +- {100 * c['std']:.1f} %" if c.get("std") is not None else f"{100 * c['mean']:.1f} %"  # noqa: E731
    t = ["# Road map from separate traffic (7 AM) against the map of the first official-split results", "",
         "Old map: benign traffic of the test partition, never the vehicle's own. New map: another recording of the same roads.",
         "Sybil identities excluded. +- is the standard deviation over training seeds.", ""]
    row = lambda *c: t.append("| " + " | ".join(str(x) for x in c) + " |")  # noqa: E731

    def table(title, *head):
        t.extend(["", f"## {title}", ""])
        row(*head)
        row(*["---"] * len(head))

    table("Coverage of the new map (benign 2 AM messages)", "Data", "Partition", "On the map", "Usual direction")
    for d in MAP_ZIPS:
        for p, c in read_json(os.path.join(OUT, f"map_{d}.json"))["coverage"].items():
            row(d, p, f"{100 * c['on_map']:.1f} %", f"{100 * c['usual_direction']:.1f} %")
    table("Classifier, vehicle level", "Data", "Vehicles, labels", "Map", "Detected", "False alarms", "Sybil detected")
    for d in MAP_ZIPS:
        a, b = old(d, "classifier_seeds.json"), new(f"classifier_{d}.json")["seeds"]
        for k in b:
            for name, r in (("old", a), ("new", b)):
                row(d, k.replace("_", " "), name, pct(r[k]["detection_rate"]), pct(r[k]["false_alarm_rate"]), pct(r[k]["sybil_detection_rate"]))
    table("Complete pipeline, corrected labels, all test vehicles", "Data", "System", "Detected", "Revoked (95 % CI)",
          "Honest alerted", "Honest revoked")
    for d in MAP_ZIPS:
        a, b = old(d, "pipeline.json"), new(f"pipeline_{d}.json")
        rows = [("old map", a["others"]), ("rules only, present thresholds", a["rules"])]
        rows += [(k, v) for k, v in b.items() if isinstance(v, dict)]
        for name, r in rows:
            r = r["all_corrected_labels"]
            row(d, name, f"{r['detected_pct']} %", f"{r['revoked_pct']} % ({r['revoked_ci95'][0]}-{r['revoked_ci95'][1]})",
                f"{r['unique_honest_alerted']}/{r['unique_honest']}", f"{len(r['honest_revoked_vehicles'])}/{r['unique_honest']}")
    fus = {d: (old(d, "fusion_ablation.json"), new(f"fusion_{d}.json")) for d in MAP_ZIPS}
    table("Fusion ablation, rules + ML", "Data", "Policy", "Map", "Detected", "Revoked", "Honest revoked", "Of these in the benign file")
    for d, pair in fus.items():
        for policy in fusion_ablation.POLICIES:
            for name, r in zip(("old", "new"), pair):
                r = r["rules + ML"][policy]
                row(d, policy, name, f"{r['detected_pct']} %", f"{r['revoked_pct']} %",
                    f"{len(r['honest_revoked_vehicles'])}/{r['unique_honest']}", r["honest_revoked_in_benign_file"])
    table("Per attack, detected / revoked", "Attack", *(f"{d}, {n} map" for d in fus for n in ("old", "new")))
    for sc in sorted(fus["highway"][0]["rules + ML"]["fusion"]["detected_pct_per_attack"]):
        cells = [r["rules + ML"]["fusion"] for pair in fus.values() for r in pair]
        row(sc, *(f"{c['detected_pct_per_attack'][sc]} / {c['revoked_pct_per_attack'][sc]} %" for c in cells))
    table("Comparison with CaTch, F1 per message", "Data", "Detector", "Map", "F1", "Mean F1 over attacks")
    for d in MAP_ZIPS:
        path = os.path.join(out_dir, f"catch_{d}.json")
        if os.path.exists(path):
            for name, r in (("old", old(d, "catch.json")["comparison"]), ("new", read_json(path))):
                for way, x in r["message_level"].items():
                    row(d, way, name, f"{x['f1']:.3f}", f"{x['mean_f1_over_attacks']:.3f}")
    return "\n".join(t) + "\n"


# ── main ─────────────────────────────────────────────────────────────────────

def ensure_messages(data: str, workers: int) -> None:
    """The message caches of official_split.py (built from the 2 AM archives if missing)."""
    os.makedirs(o.work(data, "messages"), exist_ok=True)
    os.makedirs(o.work(data, "features"), exist_ok=True)
    try:
        jobs = [(data, p, sc, path) for p in o.PARTS for sc, path in o.sources(data)]
    except FileNotFoundError:                                             # archives gone, caches may still be there
        jobs = []
        if not all(os.path.exists(o.work(data, "messages", f"{p}_normal.pkl")) for p in o.PARTS):
            raise SystemExit(f"Neither the 2 AM archives of '{data}' nor the caches of official_split.py were found. "
                             "Start the script in the main folder of the repository, where 'dataset' is.") from None
    jobs = [j for j in jobs if not os.path.exists(o.work(data, "messages", f"{j[1]}_{j[2]}.pkl"))]
    if jobs:
        log(f"{data}: converting {len(jobs)} archives")
        with ProcessPoolExecutor(min(3, workers)) as pool:
            list(pool.map(o.convert, jobs))
    counts = {p: len(glob.glob(o.work(data, "messages", f"{p}_*.pkl"))) for p in o.PARTS}
    if len(set(counts.values())) != 1 or counts["Test"] != 16:
        raise SystemExit(f"{data}: expected 16 scenarios per partition, found {counts}")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--map", choices=["separate", "others"], default="separate",
                    help="others: keep the map of official_split.py and only calibrate the urban thresholds")
    ap.add_argument("--highway-zip", default=MAP_ZIPS["highway"])
    ap.add_argument("--urban-zip", default=MAP_ZIPS["urban"])
    ap.add_argument("--seeds", type=int, default=5, help="training seeds of the classifier")
    ap.add_argument("--workers", type=int, default=2,
                    help="parallel processes; 2 is safe with 16 GB of memory")
    ap.add_argument("--accept-coverage", action="store_true")
    ap.add_argument("--force", action="store_true", help="repeat finished steps")
    args = ap.parse_args()
    m, zips = args.map, {"highway": args.highway_zip, "urban": args.urban_zip}
    out_dir = os.path.join(OUT, m)
    os.makedirs(out_dir, exist_ok=True)
    todo = lambda path: args.force or not os.path.exists(path)            # noqa: E731
    roads = ("highway", "urban")

    if m == "separate":
        missing = [z for d, z in zips.items() if not os.path.exists(z) and todo(map_path(d))]
        if missing:
            raise SystemExit("Missing: " + ", ".join(missing) + "\nDownload them from https://doi.org/10.5281/zenodo.19665762 "
                             "into the folder 'dataset' (do not unpack), or start with --map others.")
    for data in roads:
        ensure_messages(data, args.workers)

    if m == "separate":
        for data in roads:
            if todo(map_path(data)) or todo(os.path.join(OUT, f"map_{data}.json")):
                build_map(data, zips[data])
        for data in roads:
            check_coverage(data, args.accept_coverage)
        jobs = [(d, p, sc) for d in roads for p in o.PARTS for sc in o.scenarios(d)
                if todo(o.work(d, "features", f"separate_{p}_{sc}.npz"))]
        if jobs:
            log(f"features: {len(jobs)} files")
            with ProcessPoolExecutor(args.workers) as pool:
                log("features done,", sum(pool.map(features, jobs)), "messages")
            for d in {j[0] for j in jobs}:                                # models of older features are stale
                for f in glob.glob(o.work(d, "model_separate*")):
                    os.remove(f)
    else:
        need = [o.work("highway", "model_others_meta.json"), o.work("urban", "model_others_meta.json"),
                o.work("urban", "features", "others_Train_normal.npz")]
        if not all(map(os.path.exists, need)):
            raise SystemExit("Run first: python -m ids.experiments.official_split --data highway\n"
                             "then:      python -m ids.experiments.official_split --data urban")

    labels = {d: (o.unseen_vehicles(d), {sc: o.unlabelled_attackers(d, "Test", sc) for sc in o.scenarios(d)}) for d in roads}
    if m == "separate":
        for data in roads:
            path = os.path.join(out_dir, f"classifier_{data}.json")
            if todo(path):
                write_json(path, classifier(data, m, args.seeds, *labels[data]))

    path = os.path.join(out_dir, "urban_thresholds.json")
    if todo(path):
        write_json(path, calibrate(m, args.workers))
    limits = read_json(path)["limits"]
    log("urban thresholds:", limits)

    for data in roads if m == "separate" else ("urban",):
        path = os.path.join(out_dir, f"pipeline_{data}.json")
        if todo(path):
            log(f"complete pipeline on {data} Test")
            write_json(path, test_pipeline(data, m, limits, args.workers, *labels[data], out_dir))

    if m == "separate":
        for data in roads:
            path = os.path.join(out_dir, f"fusion_{data}.json")
            if todo(path):
                log(f"fusion ablation on {data} Test")
                write_json(path, fusion(data, limits if data == "urban" else None, args.workers, out_dir))
            path = os.path.join(out_dir, f"catch_{data}.json")
            if todo(path):
                if glob.glob(o.work(data, "catch", "merged_Test_*.pkl")):
                    write_json(path, catch_baseline.compare(data, "separate"))
                else:
                    log(f"no CaTch results for {data}: run catch_baseline.py first to repeat that table")
        with open(os.path.join(out_dir, "summary.md"), "w", encoding="utf-8") as fh:
            fh.write(summary(out_dir))

    import sklearn
    import xgboost
    write_json(os.path.join(out_dir, "run.json"), {
        "map": m, "seeds": args.seeds, "python": sys.version, "platform": platform.platform(), "numpy": np.__version__,
        "pandas": pd.__version__, "xgboost": xgboost.__version__, "scikit-learn": sklearn.__version__,
        "present_limits": PRESENT, "finished": time.strftime("%Y-%m-%d %H:%M")})
    name = "separate_map_results.zip" if m == "separate" else "thresholds_results.zip"
    with zipfile.ZipFile(name, "w", zipfile.ZIP_DEFLATED) as z:
        for f in sorted(glob.glob(os.path.join(out_dir, "*")) + (glob.glob(os.path.join(OUT, "map_*.json")) if m == "separate" else [])):
            z.write(f, os.path.relpath(f, OUT))
    log(f"finished. Please send back: {os.path.abspath(name)}")


if __name__ == "__main__":
    main()
