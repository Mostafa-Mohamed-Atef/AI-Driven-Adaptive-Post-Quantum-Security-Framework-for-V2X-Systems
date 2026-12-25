"""
Table VI: every simulated attack live (e2e_revocation.py --local), with and without the
classifier, on the current simulator: 10 honest vehicles and one attacker, 6 runs per
attack and detector. Run k uses the same vehicles for both detectors; the attacker
drives in each of the three lanes twice.

Several tests run at once, each with its own MA and IDS (ports shifted by 100); they
share one PCA.

    python -m ids.experiments.e2e_table               # ~50 min; finished runs are kept
    python -m ids.experiments.e2e_table --summary
"""

from __future__ import annotations

import argparse
import json
import queue
import random
import subprocess
import sys
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "vehicles"))
import ids_vehicle as sim  # noqa: E402

from ids.experiments.e2e_revocation import RESULTS, wait_http  # noqa: E402

RUNS, HONEST, IDS_AVAILABLE = 6, 10, range(1, 25)       # ids 1-24: six lanes x four ramps, one car each
OUT = RESULTS / "table"
DETECTORS = {"ml": "ids/artifacts", "rules": None}
ATTACKS = [a for a in sim.ATTACKS if a != "none"]


def vehicles(run: int) -> tuple[int, list[int]]:
    rng = random.Random(500 + run)
    attacker = rng.choice([i for i in IDS_AVAILABLE if sim.default_placement(i)[1] == run % 3])
    return attacker, sorted(rng.sample([i for i in IDS_AVAILABLE if i != attacker], HONEST))


def path_of(attack: str, detector: str, run: int) -> Path:
    return OUT / f"{attack}_{detector}{run}.json"


def worker(jobs: queue.Queue, ports: int, total: int) -> None:
    while True:
        try:
            attack, detector, run = jobs.get_nowait()
        except queue.Empty:
            return
        attacker, honest = vehicles(run)
        cmd = [sys.executable, "-m", "ids.experiments.e2e_revocation", "--local", "--shared-pca", "--attack", attack,
               "--ports", str(ports), "--attacker", str(attacker), "--benign", ",".join(map(str, honest)),
               "--tag", f"_{detector}{run}", "--out-dir", str(OUT), "--duration", "120"]
        if DETECTORS[detector]:
            cmd += ["--artifacts", DETECTORS[detector]]
        p = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, encoding="utf-8", errors="replace")
        f = path_of(attack, detector, run)
        if f.exists():
            r = json.loads(f.read_text(encoding="utf-8"))
            print(f"[{total - jobs.qsize()}/{total}] {f.stem} {r['seconds_after_attack_start']} honest alerted "
                  f"{r['benign_vehicles_alerted']} revoked {r['benign_vehicles_revoked']}", flush=True)
        else:
            print(f"{f.stem} FAILED TO RUN: {p.stderr[-400:]}", flush=True)


def summary() -> dict:
    out = {}
    for attack in ATTACKS:
        for det in DETECTORS:
            rs = [json.loads(path_of(attack, det, k).read_text(encoding="utf-8")) for k in range(RUNS) if path_of(attack, det, k).exists()]
            if not rs:
                continue
            t = {k: sorted(r["seconds_after_attack_start"][k] for r in rs if r["seconds_after_attack_start"][k] is not None)
                 for k in ("first_alert", "revoked", "rejected_after_revocation")}
            out[f"{attack}/{det}"] = {
                "runs": len(rs), "attack_started": sum(r["attack_started"] for r in rs),
                **{f"{k}_runs": len(v) for k, v in t.items()}, **{f"{k}_s": v for k, v in t.items()},
                "lanes_not_revoked": [sim.default_placement(int(r["attacker"]))[1] for r in rs
                                      if r["seconds_after_attack_start"]["revoked"] is None],
                "honest_vehicles": sum(len(r["benign_vehicles"]) for r in rs),
                "honest_alerted": sum(len(r["benign_vehicles_alerted"]) for r in rs),
                "honest_revoked": sum(len(r["benign_vehicles_revoked"]) for r in rs),
                "avg_latency_ms": [r["ids_stats"]["avg_latency_ms"] for r in rs],
                "p99_latency_ms": [r["ids_stats"]["p99_latency_ms"] for r in rs]}
    return out


def main() -> None:
    global OUT
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--parallel", type=int, default=5)
    ap.add_argument("--attacks", default=",".join(ATTACKS))
    ap.add_argument("--runs", type=int, default=RUNS)
    ap.add_argument("--summary", action="store_true")
    ap.add_argument("--detectors", default=",".join(DETECTORS))
    ap.add_argument("--out-dir", default=str(OUT))
    args = ap.parse_args()
    OUT = Path(args.out_dir).resolve()
    OUT.mkdir(parents=True, exist_ok=True)
    if not args.summary:
        todo = [(a, d, k) for k in range(args.runs) for a in args.attacks.split(",") for d in args.detectors.split(",") if not path_of(a, d, k).exists()]
        jobs: queue.Queue = queue.Queue()
        for j in todo:
            jobs.put(j)
        pca = subprocess.Popen([sys.executable, "scms/pca.py"], cwd=ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            wait_http("http://127.0.0.1:5005/health")
            threads = [threading.Thread(target=worker, args=(jobs, 100 * (i + 1), len(todo))) for i in range(args.parallel)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
        finally:
            if sys.platform == "win32":     # the published PCA runs Flask's reloader: stop the whole tree
                subprocess.run(["taskkill", "/T", "/F", "/PID", str(pca.pid)], capture_output=True)
            else:
                pca.terminate()
    s = summary()
    (OUT / "summary.json").write_text(json.dumps(s, indent=1), encoding="utf-8")
    for k, v in s.items():
        print(k, {x: v[x] for x in ("runs", "revoked_runs", "first_alert_s", "revoked_s", "lanes_not_revoked", "honest_alerted", "honest_revoked")})


if __name__ == "__main__":
    main()
