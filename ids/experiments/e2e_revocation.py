"""
End-to-end revocation check: attack -> IDS alert -> MA revocation -> CRL -> IDS
rejects the revoked certificate.

Two modes:

  --local   launch PCA, MA, IDS and the vehicles as local processes (no Docker)
  (default) observe a running stack, e.g. `docker compose --profile attack up -d`

    python -m ids.experiments.e2e_revocation --local --attack reversedHeading
    python -m ids.experiments.e2e_revocation --attacker 9          # Docker stack

Times are seconds after the attacker's first malicious message (from its
ground-truth log). The result is written to
ids/experiments/results/e2e/<attack>.json.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import requests

ROOT = Path(__file__).resolve().parents[2]
RESULTS = ROOT / "ids" / "experiments" / "results" / "e2e"


def wait_http(url: str, timeout: float = 60.0) -> None:
    end = time.time() + timeout
    while time.time() < end:
        try:
            if requests.get(url, timeout=1).ok:
                return
        except requests.RequestException:
            pass
        time.sleep(0.5)
    raise RuntimeError(f"{url} did not come up within {timeout:.0f}s")


def get(url: str):
    try:
        return requests.get(url, timeout=2).json()
    except (requests.RequestException, ValueError):
        return None


class LocalStack:
    """PCA, MA, IDS and vehicles as child processes, logging into one folder."""

    def __init__(self, workdir: Path, crl_refresh_s: float, artifacts: str | None = None,
                 ports: int = 0):
        self.workdir, self.procs = workdir, []
        self.env = dict(os.environ, PYTHONUNBUFFERED="1",
                        PCA_URL="http://127.0.0.1:5005", MA_URL=f"http://127.0.0.1:{5004 + ports}",
                        MA_PORT=str(5004 + ports),
                        IDS_HOST="127.0.0.1", IDS_PORT=str(5011 + ports), DASHBOARD_HOST="127.0.0.1",
                        IDS_HTTP_PORT=str(5010 + ports), IDS_UDP_PORT=str(5011 + ports), CRL_REFRESH_S=str(crl_refresh_s),
                        ARTIFACT_DIR=artifacts or str(workdir / "no_model"))   # default: rules only

    def start(self, name: str, args: list[str]) -> None:
        log = open(self.workdir / f"{name}.log", "w", encoding="utf-8")
        self.procs.append(subprocess.Popen([sys.executable, *args], cwd=ROOT, env=self.env,
                                           stdout=log, stderr=subprocess.STDOUT))

    def stop(self) -> None:
        for p in self.procs:
            if sys.platform == "win32":   # the published PCA runs Flask's debug reloader: kill the whole tree
                subprocess.run(["taskkill", "/T", "/F", "/PID", str(p.pid)], capture_output=True)
            else:
                p.terminate()
        for p in self.procs:
            try:
                p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                p.kill()


def first_malicious_time(gt_file: Path, since: float, before: float | None = None,
                         gap_s: float = 30.0) -> float | None:
    """Start of the attack that led to the first alert (`before`): the first
    malicious message after a gap of more than `gap_s` without any. The log is
    appended to across runs, so earlier runs' attacks are skipped."""
    if not gt_file.exists():
        return None
    start = last = None
    for line in gt_file.read_text(encoding="utf-8").splitlines():
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            continue
        # when it went on the air: a replayed message still claims its original send_time
        t = float(rec.get("sent_at", rec.get("send_time", 0)))
        if not rec.get("malicious") or t < since or (before is not None and t > before + 1.0):
            continue
        if last is None or t - last > gap_s:
            start = t
        last = t
    return start


def is_attacker(vehicle_id, attacker: str) -> bool:
    """The attacker itself, its Sybil ghosts (`9-ghost1`), or its forged messages (`unauthenticated:9`)."""
    v = str(vehicle_id)
    return v == attacker or v.startswith(f"{attacker}-") or v == f"unauthenticated:{attacker}"


def observe(args, gt_file: Path, since: float, benign: list[str]) -> dict:
    ids, ma = args.ids_url, args.ma_url
    revocation: dict = {}
    ev = {"first_alert": None, "revoked": None, "ids_crl_updated": None, "rejected_after_revocation": None}
    cert = None
    alerts_seen: dict[str, dict] = {}
    end = time.time() + args.duration
    while time.time() < end:
        now = time.time()
        for a in (get(f"{ids}/api/ids/alerts?limit=500") or {}).get("alerts", []):
            alerts_seen.setdefault(a["alert_id"], a)
            if is_attacker(a["vehicle_id"], args.attacker) and ev["first_alert"] is None:
                ev["first_alert"], cert = a["timestamp"], a.get("certificate_id")
        crl = (get(f"{ma}/crl") or {}).get("crl", [])
        mine = [e for e in crl if is_attacker(e.get("vehicle_id"), args.attacker)]
        if mine and ev["revoked"] is None:
            ev["revoked"] = now
            cert = mine[0]["certificate_id"]
            revocation = mine[0]
        health = get(f"{ids}/health") or {}
        if ev["revoked"] and ev["ids_crl_updated"] is None and health.get("crl", {}).get("revoked", 0) >= len(crl) > 0:
            ev["ids_crl_updated"] = now
        stats = get(f"{ids}/api/ids/stats") or {}
        if ev["ids_crl_updated"] and stats.get("evidence_counts", {}).get("revoked_certificate", 0) > 0 \
                and ev["rejected_after_revocation"] is None:
            ev["rejected_after_revocation"] = now
        if ev["rejected_after_revocation"] and now - ev["rejected_after_revocation"] > 5:
            break
        time.sleep(0.5)

    t0 = first_malicious_time(gt_file, since, ev["first_alert"])
    rel = {k: (round(v - t0, 1) if v and t0 else None) for k, v in ev.items()}
    alerts = list(alerts_seen.values())
    benign_alerts = sorted({a["vehicle_id"] for a in alerts if a["vehicle_id"] in benign})
    crl = (get(f"{ma}/crl") or {}).get("crl", [])
    out = {
        "attack": args.attack, "attacker": args.attacker, "attack_started": t0 is not None,
        "seconds_after_attack_start": rel,
        "attacker_certificate": cert,
        "revocation_reason": revocation["reason"] if ev["revoked"] else None,
        "revocation_evidence": [{k: r[k] for k in ("reporter", "layers", "kinds")}
                                for r in revocation.get("evidence", [])] if ev["revoked"] else [],
        "attacker_alert_kinds": sorted({k for a in alerts if is_attacker(a["vehicle_id"], args.attacker) for k in a["kinds"]}),
        "attacker_identities_alerted": sorted({a["vehicle_id"] for a in alerts if is_attacker(a["vehicle_id"], args.attacker)}),
        "benign_vehicles_alerted": benign_alerts,
        "benign_vehicles_revoked": sorted({str(e.get("vehicle_id")) for e in crl} & set(benign)),
        "ids_stats": {k: (get(f"{ids}/api/ids/stats") or {}).get(k)
                      for k in ("messages_processed", "alerts_generated", "evidence_counts", "avg_latency_ms",
                                "p99_latency_ms", "messages_forged")},
    }
    no_benign_revoked = not out["benign_vehicles_revoked"]
    if args.attack == "tamper":
        # forged messages prove nothing about the certificate holder: alert, but never revoke
        out["success"] = bool(ev["first_alert"]) and not ev["revoked"] and no_benign_revoked
    else:
        out["success"] = bool(ev["rejected_after_revocation"]) and no_benign_revoked
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--local", action="store_true", help="launch the services as local processes")
    ap.add_argument("--attack", default=os.environ.get("ATTACK", "reversedHeading"))
    ap.add_argument("--attack-start", type=float, default=20.0)
    ap.add_argument("--attacker", default="9")
    ap.add_argument("--benign", default="1,2", help="benign vehicle ids")
    ap.add_argument("--duration", type=float, default=150.0, help="max seconds to observe")
    ap.add_argument("--crl-refresh", type=float, default=10.0, help="IDS CRL refresh period (local mode)")
    ap.add_argument("--artifacts", default=None,
                    help="local mode: ML artifact dir for the IDS, e.g. ids/artifacts (default: rules only)")
    ap.add_argument("--tag", default="", help="suffix for the result file name, e.g. _ml")
    ap.add_argument("--ports", type=int, default=0,
                    help="local mode: added to the MA and IDS ports, to run several tests at once")
    ap.add_argument("--shared-pca", action="store_true", help="local mode: use the PCA already running on port 5005")
    ap.add_argument("--out-dir", default=str(RESULTS))
    ap.add_argument("--ids-url", default="http://127.0.0.1:5010")
    ap.add_argument("--ma-url", default="http://127.0.0.1:5004")
    ap.add_argument("--groundtruth-dir", default=str(ROOT / "data" / "vehicles"))
    args = ap.parse_args()
    benign = [b for b in args.benign.split(",") if b]
    if args.ports:
        args.ids_url, args.ma_url = f"http://127.0.0.1:{5010 + args.ports}", f"http://127.0.0.1:{5004 + args.ports}"
    since = time.time() - (0 if args.local else args.duration)

    stack = None
    if args.local:
        work = Path(tempfile.mkdtemp(prefix="v2x_e2e_"))
        gt_dir = work / "groundtruth"
        stack = LocalStack(work, args.crl_refresh, args.artifacts and str((ROOT / args.artifacts).resolve()), args.ports)
        print(f"logs: {work}")
        stack.start("ma", ["scms/misbehavior_authority.py"])
        if not args.shared_pca:
            stack.start("pca", ["scms/pca.py"])
        wait_http(f"{args.ma_url}/health")
        wait_http("http://127.0.0.1:5005/health")
        stack.start("ids", ["-m", "ids.service"])
        wait_http(f"{args.ids_url}/health")
        if benign:      # one process, one thread per vehicle
            stack.start("vehicles_honest", ["vehicles/ids_vehicle.py", "--id", ",".join(benign),
                                            "--duration", str(args.duration + 10), "--groundtruth-dir", str(gt_dir)])
        stack.start(f"vehicle_{args.attacker}", ["vehicles/ids_vehicle.py", "--id", args.attacker, "--attack", args.attack,
                                                 "--attack-start", str(args.attack_start),
                                                 "--duration", str(args.duration + 10), "--groundtruth-dir", str(gt_dir)])
    else:
        gt_dir = Path(args.groundtruth_dir)
        wait_http(f"{args.ids_url}/health", 10)
        wait_http(f"{args.ma_url}/health", 10)

    try:
        result = observe(args, gt_dir / f"groundtruth_{args.attacker}.jsonl", since, benign)
    finally:
        if stack:
            stack.stop()
    result["mode"] = "local" if args.local else "external"
    health = get(f"{args.ids_url}/health") if not args.local else None
    result["ml"] = (args.artifacts if args.local else bool(health and health.get("ml_enabled")))

    result["benign_vehicles"] = benign
    Path(args.out_dir).mkdir(parents=True, exist_ok=True)
    out = Path(args.out_dir) / f"{args.attack}{args.tag}.json"
    out.write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(json.dumps(result, indent=2))
    print(f"\n{'PASS' if result['success'] else 'FAIL'} -> {out}")
    return 0 if result["success"] else 1


if __name__ == "__main__":
    sys.exit(main())
