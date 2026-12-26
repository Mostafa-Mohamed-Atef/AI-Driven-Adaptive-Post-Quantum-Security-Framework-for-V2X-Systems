"""
Communication overhead of the prototype: messages, misbehaviour reports, revocation list.

  1. Bytes of a CAM and a DENM as the testbed vehicles send them (certificate from the
     published PCA, real ECDSA and Dilithium2 signatures), and the bytes of the raw
     signatures and keys inside them.
  2. Reports the IDS sends to the MA in simulated traffic with 0, 5 and 25 % attackers
     (25 min, about 30 cars, 1 Hz, deployed model): number and bytes, body and headers.
  3. The revocation list the IDS pulls every 10 s: bytes and time per refresh for
     10 ... 10,000 revoked certificates, over HTTP on this computer; with the reports
     that led to each revocation (as the MA serves it) and with certificate ids only.

    python -m ids.experiments.overhead      # ~1-2 min
"""

from __future__ import annotations

import argparse
import base64
import copy
import json
import logging
import os
import sys
import threading
import time
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

os.environ.setdefault("OMP_NUM_THREADS", "1")

import numpy as np  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "vehicles"))

OUT = "ids/experiments/results/overhead.json"
SECONDS, CRL_REFRESH_S = 1500.0, 10.0
CRL_SIZES = (0, 10, 100, 1000, 10000)


def size(msg) -> int:
    return len(json.dumps(msg).encode())           # what ids_vehicle.py puts in one UDP datagram


def message_sizes(cars: int = 10, seconds: int = 20) -> dict:
    import ids_vehicle as sim
    from scms.pca import PseudonymCA
    pca, out = PseudonymCA(), {"CAM": [], "CAM without certificate": [], "certificate": [], "DENM": []}
    raw = {}
    for i in range(cars):
        v = sim.Vehicle(str(21 + i), seed=i, start_time=1.7e9, pqc="dilithium2")
        assert v.pqc == "dilithium2"
        v.set_certificate(pca.issue(v.vehicle_id))
        for k in range(1, seconds + 1):
            for msg, _ in v.step(1.7e9 + k):
                kind = msg["data"]["message_type"]
                out[kind].append(size(msg))
                if kind == "CAM":
                    out["CAM without certificate"].append(size({a: b for a, b in msg.items() if a != "certificate"}))
                    out["certificate"].append(size(msg["certificate"]))
                    raw["ECDSA signature (DER)"] = len(bytes.fromhex(msg["signature"]))
                    raw["ECDSA public key"] = len(bytes.fromhex(msg["public_key"]))
                else:
                    raw["Dilithium2 signature"] = len(base64.b64decode(msg["signature"]))
                    raw["Dilithium2 public key"] = len(base64.b64decode(msg["public_key"]))
    return {"bytes": {k: {"mean": round(float(np.mean(v)), 1), "min": min(v), "max": max(v), "n": len(v)}
                      for k, v in out.items()}, "raw_bytes": raw}


def http_size(alert: dict) -> tuple[int, int]:
    """(body, body + request line and headers) of one report as l4_reporting.py posts it."""
    import requests
    from ids import config
    r = requests.Session().prepare_request(requests.Request("POST", f"{config.MA_URL}/ids_alert", json=alert))
    head = len(f"POST {r.path_url} HTTP/1.1\r\nHost: {r.url.split('/')[2]}\r\n") + 2
    return len(r.body), len(r.body) + head + sum(len(k) + len(v) + 4 for k, v in r.headers.items())


def reports(job) -> dict:
    share, seed = job
    logging.disable(logging.CRITICAL)
    import random

    import ids_vehicle as sim
    from ids import config
    from ids.adaptation.manager import AdaptationManager
    from ids.adaptation.reference import Reference
    from ids.core.schema import parse_message
    from ids.experiments import live_model as lm
    from ids.experiments.sim_dataset import plan_traffic
    from ids.layers.l0_crypto import CRLCache
    from ids.layers.l2_ml import load_detector
    from ids.service import IDSPipeline
    from scms.misbehavior_authority import EvidenceStore
    lm.fast_signatures(sim)
    plan = plan_traffic(SECONDS, 4.0, share, seed, (1.0, 1.0), f"o{seed}_", (90, 240))
    attacks, rng = [a for a in sim.ATTACKS if a not in ("none", "tamper")], random.Random(seed)
    for p in plan:
        p["hz"], p["attack"] = 1, rng.choice(attacks) if p["attacker"] else "none"
    det = load_detector("ids/artifacts")
    crl, ma, revoked, next_refresh = CRLCache(), EvidenceStore(), set(), 0.0
    pipe = IDSPipeline(crl=crl, detector=det, max_beacon_hz=config.MAX_BEACON_HZ, seed=0,
                       adaptation=AdaptationManager(det, Reference.load("ids/artifacts")))
    body, wire, late, attack_of, messages, entries = [], [], [], [], 0, []
    owner = {p["id"]: p["attack"] for p in plan}
    vehicle_s = sum(min(p["life"], SECONDS - p["t0"]) for p in plan)
    for now, _, _, msg, _ in lm.stream(plan, SECONDS):
        messages += 1
        if now >= next_refresh:
            crl.set_revoked(set(revoked))
            next_refresh = now + CRL_REFRESH_S
        for a in pipe.process_bsm(parse_message(msg, recv_time=now + 0.0015)):
            a = dict(a, reporter="ids-1")
            b, w = http_size(a)
            body.append(b)
            wire.append(w)
            late.append(a["certificate_id"] in revoked)
            attack_of.append(owner[a["vehicle_id"].split("-ghost")[0]])
            res = ma.add_report(a, now=now)
            if res["decision"] == "revoked":
                revoked.add(a["certificate_id"])
                entries.append(res["crl_entry"])
    body, wire, late, attack_of = np.array(body), np.array(wire), np.array(late, dtype=bool), np.array(attack_of)

    def part(k) -> dict | None:
        if not k.any():
            return None
        return {"reports": int(k.sum()), "body_bytes_median": float(np.median(body[k])),
                "body_bytes_p95": float(np.percentile(body[k], 95)), "body_bytes_max": int(body[k].max()),
                "http_bytes_total": int(wire[k].sum()), "bytes_per_s": round(float(wire[k].sum()) / SECONDS, 1)}

    return {"attacker_share": share, "vehicles": len(plan), "attackers": sum(p["attacker"] for p in plan),
            "mean_vehicles_on_the_road": round(vehicle_s / SECONDS, 1), "messages": messages, "revoked": len(revoked),
            "all_reports": part(np.ones(len(body), dtype=bool)), "before_revocation": part(~late), "after_revocation": part(late),
            "by_attack": {a: part(attack_of == a) for a in sorted(set(attack_of.tolist()))}, "_entries": entries}


def crl_cost(entries: list[dict], repeats: int = 5) -> list[dict]:
    """The MA's own Flask app on a local port, read by the IDS's own CRLCache."""
    import requests
    from werkzeug.serving import make_server

    from ids.layers.l0_crypto import CRLCache
    from scms import misbehavior_authority as ma
    logging.getLogger("werkzeug").setLevel(logging.ERROR)
    server = make_server("127.0.0.1", 0, ma.app, threaded=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    url, rows = f"http://127.0.0.1:{server.server_port}", []
    try:
        for ids_only in (False, True):
            for n in CRL_SIZES:
                crl = []
                for i in range(n):
                    e = copy.copy(entries[i % len(entries)])
                    e["certificate_id"] = f"psnym_{i}_{i:08x}"
                    crl.append({"certificate_id": e["certificate_id"]} if ids_only else e)
                ma.store.crl = crl
                cache, ms = CRLCache(ma_url=url), []
                for _ in range(repeats):
                    t = time.perf_counter()
                    assert cache.refresh_once(), cache.last_error
                    ms.append(1000 * (time.perf_counter() - t))
                assert len(cache._revoked) == n
                r = requests.get(f"{url}/crl", timeout=30)
                rows.append({"certificates": n, "content": "ids only" if ids_only else "as served",
                             "bytes": len(r.content), "bytes_per_s_at_10_s_refresh": round(len(r.content) / CRL_REFRESH_S, 1),
                             "refresh_ms_median": round(float(np.median(ms)), 1)})
    finally:
        server.shutdown()
    return rows


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--workers", type=int, default=3)
    ap.add_argument("--out", default=OUT)
    args = ap.parse_args()
    with ProcessPoolExecutor(args.workers) as pool:
        traffic = list(pool.map(reports, [(0.0, 7000), (0.05, 7001), (0.25, 7002)]))
    entries = [e for r in traffic for e in r.pop("_entries")]
    res = {"messages": message_sizes(), "reports": traffic, "crl": crl_cost(entries),
           "crl_entry_bytes_mean": round(float(np.mean([size(e) for e in entries])), 1)}
    Path(args.out).write_text(json.dumps(res, indent=1), encoding="utf-8")
    print(json.dumps(res, indent=1))


if __name__ == "__main__":
    main()
