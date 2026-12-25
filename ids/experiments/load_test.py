"""
Load test of the live IDS service: the unchanged service process, the published
PCA and MA, and hundreds of honest simulated cars sending signed messages over UDP.

For each number of cars and message rate, every car sends CAMs (ECDSA, certificate
attached) at that rate and, unless "no DENMs" is chosen, one DENM (real Dilithium2)
every 10 s. Messages are signed beforehand, for the exact second they are sent, and
sent on schedule whatever the service does (open loop). Measured per message: from
sending until the IDS has finished with it. Also: messages lost in the operating
system's socket buffer, messages dropped from the service's queue, the share handled
within 100 ms, and how many honest cars are alerted or revoked.

    python -m ids.experiments.load_test                     # all settings (~25 min), finished ones are kept
    python -m ids.experiments.load_test --cells 50x1,50x1n  # cars x Hz; n = no DENMs
    python -m ids.experiments.load_test --offline           # false alarms only, in simulated time (~3 min)

`--offline` replays honest cars through the pipeline in simulated time, so speed plays
no part: it separates the effect of the message rate from that of the traffic density.
"""

from __future__ import annotations

import argparse
import json
import os
import random
import socket
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

import numpy as np
import requests

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "vehicles"))
OUT = ROOT / "ids" / "experiments" / "results" / "load"
SECONDS, WARM_UP, DRAIN = 40.0, 10.0, 10.0
DENM_PERIOD_S = 10
BUDGET_MS = 100.0
CELLS = ("50x1,100x1,200x1,400x1,50x2,100x2,200x2,400x2,50x5,100x5,200x5,400x5,50x10,100x10,200x10,400x10,"
         "200x1n,400x1n,100x2n,200x2n,400x2n,50x5n,100x5n,200x5n,50x10n,100x10n")


# ── the service, with a clock around each message ────────────────────────────

def serve(record_file: str) -> None:
    """Runs ids.service unchanged; only notes when each message was finished."""
    import threading
    from ids import service as srv
    records, process = [], srv.IDSPipeline.process

    def timed(self, raw, recv_time=None):
        start = time.perf_counter()
        out = process(self, raw, recv_time)
        d = raw.get("data", {})
        records.append((d.get("vehicle_id"), d.get("timestamp"), d.get("message_type"), start, time.perf_counter()))
        return out

    srv.IDSPipeline.process = timed

    def dump():
        tmp = record_file + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump({"records": records[:]}, fh)
        os.replace(tmp, record_file)

    def wait_for_stop():
        while not os.path.exists(record_file + ".stop"):    # (a thread reading stdin blocks start-up on Windows)
            time.sleep(0.2)
        dump()
        os._exit(0)

    threading.Thread(target=wait_for_stop, daemon=True).start()
    srv.main()


# ── traffic ──────────────────────────────────────────────────────────────────

def placement(i: int, n: int) -> tuple[int, int, float]:
    """Car i of n: evenly spaced within one of the six lanes of the ring road."""
    lane = i % 6
    in_lane = (n - lane + 5) // 6
    return (1 if lane < 3 else -1), lane % 3, 360.0 * (i // 6) / max(in_lane, 1)


def sign_cars(job) -> list[tuple[float, bytes, str, float]]:
    """All messages of some cars: (seconds after the start, wire bytes, vehicle, timestamp)."""
    import ids_vehicle as sim
    cars, n, hz, denms, epoch, seconds = job
    sim.DENM_EVERY_N_CAMS = DENM_PERIOD_S * hz if denms else 10**9
    out = []
    for i, cert in cars:
        rng = random.Random(i)
        phase, (direction, lane, deg) = rng.random() / hz, placement(i, n)
        v = sim.Vehicle(cert["vehicle_id"], seed=i, start_time=epoch + phase - 1.0 / hz, direction=direction, lane=lane,
                        start_deg=deg, pqc="dilithium2" if denms else "sim")
        v.set_certificate(cert)
        v.cam_count = rng.randrange(DENM_PERIOD_S * hz)          # the cars' DENMs are spread over the 10 s
        for k in range(int(seconds * hz)):
            t = phase + k / hz
            for m, _ in v.step(epoch + t):
                out.append((t, json.dumps(m).encode(), v.vehicle_id, m["data"]["timestamp"]))
    return out


def traffic(pool, workers, certs, hz, denms, seconds):
    """Signs the traffic for a start time far enough ahead; returns (start time, messages in order)."""
    n = len(certs)
    denm_count = n * (seconds / DENM_PERIOD_S + 1) if denms else 0
    ahead = (n * hz * seconds * 0.0004 + denm_count * 0.25) / workers + 6.0
    cars = list(enumerate(certs))
    for _ in range(3):
        epoch = time.time() + ahead
        chunks = [cars[w::workers * 2] for w in range(workers * 2)]
        parts = pool.map(sign_cars, [(c, n, hz, denms, epoch, seconds) for c in chunks if c])
        msgs = sorted((m for p in parts for m in p), key=lambda m: m[0])
        if time.time() < epoch - 1.0:
            return epoch, msgs
        ahead *= 2.0
    raise RuntimeError("signing the traffic takes too long")


def send(msgs, epoch, addr) -> tuple[list[float], float]:
    """Sends on schedule; returns the actual send times and the start (perf_counter)."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4 << 20)
    zero = time.perf_counter() + (epoch - time.time())
    sent = []
    for t, data, _, _ in msgs:
        wait = zero + t - time.perf_counter()
        if wait > 0.0005:
            time.sleep(wait)
        sock.sendto(data, addr)
        sent.append(time.perf_counter())
    return sent, zero


# ── one setting ──────────────────────────────────────────────────────────────

def stop(p) -> None:
    if p.poll() is None:
        if sys.platform == "win32":     # the published PCA runs Flask's reloader: stop its child too
            subprocess.run(["taskkill", "/T", "/F", "/PID", str(p.pid)], capture_output=True)
        else:
            p.terminate()


def run_cell(pool, workers, cell: str, env_extra: dict) -> dict:
    from ids.experiments.e2e_revocation import wait_http
    denms = not cell.endswith("n")
    n, hz = (int(x) for x in cell.rstrip("n").split("x"))
    work = Path(tempfile.mkdtemp(prefix="v2x_load_"))
    env = dict(os.environ, PYTHONUNBUFFERED="1", PCA_URL="http://127.0.0.1:5005", MA_URL="http://127.0.0.1:5004",
               IDS_HOST="127.0.0.1", IDS_HTTP_PORT="5010", IDS_UDP_PORT="5011", **env_extra)
    for port in (5004, 5005, 5010):
        with socket.socket() as s:
            if s.connect_ex(("127.0.0.1", port)) == 0:
                raise SystemExit(f"port {port} is in use: stop the running stack first")
    procs, rec = [], work / "records.json"

    def start(name, args, **kw):
        log = open(work / f"{name}.log", "w", encoding="utf-8")
        procs.append(subprocess.Popen([sys.executable, *args], cwd=ROOT, env=env, stdout=log,
                                      stderr=subprocess.STDOUT, **kw))
        return procs[-1]

    try:
        start("ma", ["scms/misbehavior_authority.py"])
        start("pca", ["scms/pca.py"])
        wait_http("http://127.0.0.1:5004/health")
        wait_http("http://127.0.0.1:5005/health")
        with requests.Session() as s:
            certs = []
            for i in range(n):
                r = s.post("http://127.0.0.1:5005/issue_pseudonym_cert", timeout=5,
                           json={"vehicle_id": f"car{i}", "public_key": "-"})
                r.raise_for_status()
                certs.append(r.json())
        ids = start("ids", ["-m", "ids.experiments.load_test", "--serve", str(rec)])
        wait_http("http://127.0.0.1:5010/health")
        for _ in range(60):
            health = requests.get("http://127.0.0.1:5010/health", timeout=5).json()
            if health["signatures"]["pca_key_loaded"]:
                break
            time.sleep(0.5)
        if not (health["signatures"]["pca_key_loaded"] and health["ml_enabled"] and health["signatures"]["dilithium2"]):
            raise RuntimeError(f"service not ready: {health}")
        epoch, msgs = traffic(pool, workers, certs, hz, denms, SECONDS)
        sent, zero = send(msgs, epoch, ("127.0.0.1", 5011))
        end = time.perf_counter()
        while time.perf_counter() - end < DRAIN:             # let a short queue empty, not a long one
            time.sleep(0.5)
        stats = requests.get("http://127.0.0.1:5010/api/ids/stats", timeout=30).json()
        crl = requests.get("http://127.0.0.1:5004/crl", timeout=30).json().get("crl", [])
        Path(f"{rec}.stop").touch()
        ids.wait(timeout=60)
        records = json.loads(rec.read_text(encoding="utf-8"))["records"]
        alerted = {line.split("vehicle=")[1].split()[0] for line in (work / "ids.log").read_text(encoding="utf-8", errors="replace").splitlines()
                   if "ALERT [" in line}
    finally:
        for p in procs:
            stop(p)
    return dict(measure(cell, n, hz, denms, msgs, sent, zero, records, stats),
                honest_alerted=len(alerted), honest_revoked=len({e.get("vehicle_id") for e in crl}),
                evidence={k: v for k, v in stats["evidence_counts"].items()}, env=env_extra)


def measure(cell, n, hz, denms, msgs, sent, zero, records, stats) -> dict:
    done = {(v, ts, kind == "DENM"): (s, e) for v, ts, kind, s, e in records}
    delay, busy, denm_flag, on_time = [], [], [], []
    late = []
    for (t, data, v, ts), at in zip(msgs, sent):
        if t < WARM_UP:
            continue
        is_denm = b'"message_type": "DENM"' in data[:200]
        hit = done.get((v, ts, is_denm))
        d = (hit[1] - at) * 1000.0 if hit else np.inf
        delay.append(d), denm_flag.append(is_denm), on_time.append(d <= BUDGET_MS), late.append(at - zero - t)
        if hit:
            busy.append(((hit[1] - hit[0]) * 1000.0, is_denm))
    delay, denm_flag, b = np.array(delay), np.array(denm_flag), np.array(busy, dtype=float).reshape(-1, 2)
    fin = delay[np.isfinite(delay)]
    q = lambda a, p: round(float(np.percentile(a, p)), 1) if len(a) else None  # noqa: E731
    mean = lambda a: round(float(a.mean()), 2) if len(a) else None  # noqa: E731
    span = (records[-1][4] - records[0][3]) if len(records) > 1 else 0.0
    return {
        "cell": cell, "cars": n, "hz": hz, "denms": denms,
        "offered_per_s": round(len(msgs) / SECONDS, 1), "handled_per_s": round(len(records) / span, 1) if span else None,
        "sent": len(msgs), "received": stats["messages_received"], "handled": len(records),
        "lost_in_socket_buffer": len(msgs) - stats["messages_received"], "queue_drops": stats["queue_drops"],
        "queue_left": stats["queue_depth"], "rejected": stats["messages_rejected"], "forged": stats["messages_forged"],
        "handled_within_100ms": round(float(np.mean(on_time)), 4),
        "cams_within_100ms": round(float(np.mean(np.array(on_time)[~denm_flag])), 4),
        "delay_ms": {"p50": q(fin, 50), "p95": q(fin, 95), "p99": q(fin, 99), "max": q(fin, 100)},
        "never_handled_share": round(float(np.mean(~np.isfinite(delay))), 4),
        "work_ms": {"cam": mean(b[b[:, 1] == 0, 0]), "denm": mean(b[b[:, 1] == 1, 0]), "all": mean(b[:, 0])},
        "sender_late_ms_p99": round(float(np.percentile(late, 99)) * 1000, 2),
    }


# ── false alarms without load ────────────────────────────────────────────────

OFFLINE_SECONDS = 120
OFFLINE = [(n, 1, mode) for mode in ("rules+ML", "rules only") for n in (8, 25, 50, 100, 200, 400)]
OFFLINE += [(n, hz, mode) for mode in ("rules+ML", "rules only") for n in (50, 200) for hz in (2, 5, 10)]


def offline(job) -> dict:
    import logging
    logging.disable(logging.CRITICAL)
    import ids_vehicle as sim
    from ids import config
    from ids.adaptation.manager import AdaptationManager
    from ids.adaptation.reference import Reference
    from ids.experiments.evaluate import revoked_vehicles
    from ids.layers.l2_ml import load_detector
    from ids.service import IDSPipeline
    n, hz, mode = job
    det = load_detector(config.ARTIFACT_DIR) if "ML" in mode else None
    pipe = IDSPipeline(detector=det, adaptation=AdaptationManager(det, Reference.load(config.ARTIFACT_DIR)) if det else None,
                       max_beacon_hz=config.MAX_BEACON_HZ, seed=0)      # as in the live service
    epoch, events, cars = 1.8e9, [], []
    for i in range(n):
        direction, lane, deg = placement(i, n)
        phase = random.Random(i).random() / hz
        cars.append(sim.Vehicle(f"car{i}", seed=i, start_time=epoch + phase - 1.0 / hz, direction=direction, lane=lane, start_deg=deg))
        events += [(phase + k / hz, i) for k in range(OFFLINE_SECONDS * hz)]
    alerts, neighbours = [], []
    for t, i in sorted(events):
        for msg, _ in cars[i].step(epoch + t):
            if msg["data"]["message_type"] != "CAM":
                continue
            alerts += pipe.process(msg, epoch + t + 0.0015)
            if t > 60 and i == 0:
                car = pipe.extractor._senders.get("car0").last
                neighbours.append(pipe.extractor._neighbours(car)[0])
    kinds: dict = {}
    for a in alerts:
        for k in a["kinds"]:
            kinds.setdefault(k, set()).add(a["vehicle_id"])
    return {"cars": n, "hz": hz, "detector": mode, "seconds": OFFLINE_SECONDS,
            "mean_neighbours_within_300m": round(float(np.mean(neighbours)), 1),
            "honest_alerted": len({a["vehicle_id"] for a in alerts}), "honest_revoked": len(revoked_vehicles(alerts)),
            "cars_alerted_by_kind": {k: len(v) for k, v in kinds.items()}, "final_ml_threshold": pipe.ml_threshold}


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--serve", default=None, help=argparse.SUPPRESS)
    ap.add_argument("--cells", default=CELLS)
    ap.add_argument("--repeat", type=int, default=1, help="runs per setting")
    ap.add_argument("--workers", type=int, default=6, help="processes that sign traffic (before, not during, a run)")
    ap.add_argument("--tag", default="", help="suffix for the result file")
    ap.add_argument("--env", default="", help="extra environment for the service, e.g. OMP_NUM_THREADS=1")
    ap.add_argument("--offline", action="store_true", help="false alarms in simulated time instead of the load test")
    args = ap.parse_args()
    if args.serve:
        return serve(args.serve)
    OUT.mkdir(parents=True, exist_ok=True)
    if args.offline:
        os.environ["OMP_NUM_THREADS"] = "1"
        with ProcessPoolExecutor(args.workers) as pool:
            rows = []
            for row in pool.map(offline, sorted(OFFLINE, key=lambda j: -j[0] * j[1])):
                rows.append(row)
                print(row, flush=True)
        rows.sort(key=lambda x: (x["detector"], x["hz"], x["cars"]))
        (OUT / "false_alarms.json").write_text(json.dumps(rows, indent=1), encoding="utf-8")
        return None
    out = OUT / f"load_test{args.tag}.json"
    res = json.loads(out.read_text(encoding="utf-8")) if out.exists() else []
    env_extra = dict(e.split("=", 1) for e in args.env.split(",") if e)
    with ProcessPoolExecutor(args.workers) as pool:
        for cell in args.cells.split(","):
            for run in range(args.repeat):
                if any(r["cell"] == cell and r["run"] == run for r in res):
                    continue
                r = dict(run_cell(pool, args.workers, cell, env_extra), run=run)
                res.append(r)
                out.write_text(json.dumps(res, indent=1), encoding="utf-8")
                print({k: r[k] for k in ("cell", "run", "offered_per_s", "handled_per_s", "lost_in_socket_buffer", "queue_drops",
                                         "queue_left", "handled_within_100ms", "delay_ms", "work_ms", "honest_alerted",
                                         "honest_revoked", "sender_late_ms_p99", "forged")}, flush=True)


if __name__ == "__main__":
    main()
