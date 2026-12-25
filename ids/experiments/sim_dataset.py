"""
Generate a VeReMi-NextGen-format dataset from the project's own simulator
(vehicles/ids_vehicle.py, ring highway), so the unchanged training / evaluation
scripts can build a road map of the simulated road, test whether the VeReMi
model transfers to it, and train a simulator model for the live demo.

Like VeReMi NextGen, every scenario replays the *same* traffic (same vehicles,
same entry times, same sensor noise); in an attack scenario a fixed ~25 % of
the vehicles run that attack. Vehicles enter at the on-ramps, drive 20–90 s and
leave. Labels are the simulator's ground truth per message. Each message goes
through the live wire format (signed CAM -> ids.core.schema.parse_message), so
the CSV holds exactly what the IDS would see.

Labels are vehicle-level ground truth: every message an attacker sends while
its attack is on is 1 (e.g. a Sybil attacker's own genuine messages, sent
alongside its ghosts). Left out: `tamper` (forgery is an L0 signature matter)
and `replay` (the replayed copies are exact duplicates, which dedupe_veremi
removes, so it cannot be evaluated offline; the live e2e test covers both).

    python -m ids.experiments.sim_dataset --out dataset/sim/sim_ring.csv

Road map from separate traffic (another hour, other vehicles, benign only), for
train.py --map-source separate --map-csv ...:

    python -m ids.experiments.sim_dataset --attacks "" --seed 108 --id-prefix map_ --out dataset/sim/sim_ring_map.csv

Use a seed no other dataset uses (sim_ring: 7, sim_ring_robust: 8, drift runs: 11-13): the
same seed gives the same vehicles under other names.
"""

from __future__ import annotations

import argparse
import math
import os
import random
import sys
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "vehicles"))

from ids.core.schema import parse_message  # noqa: E402
import ids_vehicle as sim  # noqa: E402

ATTACKS = [a for a in sim.FIRST_ATTACKS if a not in ("none", "tamper", "replay")]
MIN_GAP_M = 80.0   # free lane length needed around the ramp to enter


def plan_traffic(duration_s: float, mean_arrival_s: float, attacker_share: float, seed: int,
                 noise_range: tuple = (1.0, 1.0), id_prefix: str = "sim_",
                 life_range: tuple = (20, 90), min_gap: float = MIN_GAP_M) -> list[dict]:
    rng = random.Random(seed)
    plan, t, n = [], 0.0, 0
    while True:
        t += rng.expovariate(1.0 / mean_arrival_s)
        if t >= duration_s:
            return plan
        for _ in range(6):   # find a lane whose ramp section is free
            d, lane, ramp = rng.choice((1, -1)), rng.randrange(sim.LANES_PER_DIRECTION), rng.choice(sim.ON_RAMPS_DEG)
            r, spd = sim.lane_radius(d, lane), sim.LANE_SPEEDS_MPS[lane]
            clash = False
            for v in plan:
                if (v["direction"], v["lane"]) != (d, lane) or not v["t0"] <= t <= v["t0"] + v["life"]:
                    continue
                theta = math.radians(v["ramp"]) + d * spd * (t - v["t0"]) / r
                arc = abs((theta - math.radians(ramp) + math.pi) % (2 * math.pi) - math.pi) * r
                clash |= arc < min_gap
            if not clash:
                plan.append({"id": f"{id_prefix}{n}", "t0": round(t, 3), "life": rng.uniform(*life_range),
                             "direction": d, "lane": lane, "ramp": ramp,
                             "attacker": rng.random() < attacker_share,
                             "attack_start": rng.uniform(0, 10), "seed": rng.randrange(2**31),
                             "noise_scale": rng.uniform(*noise_range) if noise_range != (1.0, 1.0) else 1.0})
                n += 1
                break


def run_scenario(plan: list[dict], attack: str, epoch: float) -> list[dict]:
    rows = []
    for p in plan:
        is_attacker = attack != "normal" and p["attacker"]
        v = sim.Vehicle(p["id"], attack=attack if is_attacker else "none", attack_start=p["attack_start"],
                        seed=p["seed"], start_time=epoch + p["t0"], direction=p["direction"],
                        lane=p["lane"], start_deg=p["ramp"], noise_scale=p.get("noise_scale", 1.0))
        lat_rng = random.Random(p["seed"] + 1)
        for k in range(1, int(p["life"]) + 1):
            for msg, malicious in v.step(epoch + p["t0"] + k):
                if msg.get("data", {}).get("message_type") != "CAM":
                    continue
                recv = msg["data"]["timestamp"] + lat_rng.uniform(0.001, 0.002)
                if msg["data"]["timestamp"] < epoch + p["t0"] + k - 1:   # replayed old message
                    recv = epoch + p["t0"] + k + lat_rng.uniform(0.001, 0.002)
                b = parse_message(msg, recv_time=recv)
                rows.append({
                    "pos_x": b.x, "pos_y": b.y, "spd": b.speed, "hed": b.heading, "acl": b.accel,
                    "inter_msg_gap": b.recv_time - b.send_time,
                    "pos_noise_mag": b.pos_conf, "spd_noise": b.spd_conf, "hed_noise": b.hed_conf,
                    "acl_noise": b.acl_conf, "sender_id": b.sender_id,
                    "rcvTime": int(round((b.recv_time - epoch) * 1e9)),
                    "attack_type": attack, "label": int(bool(malicious) or v.attacking(b.send_time)),
                })
    return rows


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", default="dataset/sim/sim_ring.csv")
    ap.add_argument("--duration", type=float, default=3600.0, help="seconds of traffic per scenario")
    ap.add_argument("--mean-arrival", type=float, default=8.0, help="mean seconds between vehicle entries")
    ap.add_argument("--attacker-share", type=float, default=0.25)
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--attacks", default=",".join(ATTACKS))
    ap.add_argument("--noise-range", default="1,1",
                    help="per-vehicle sensor-noise multiplier range, e.g. 1,4 (domain randomisation)")
    ap.add_argument("--id-prefix", default="sim_",
                    help="vehicle name prefix; use another one for traffic that must count as other vehicles")
    args = ap.parse_args()

    plan = plan_traffic(args.duration, args.mean_arrival, args.attacker_share, args.seed,
                        tuple(float(x) for x in args.noise_range.split(",")), args.id_prefix)
    print(f"{len(plan)} vehicles, {sum(p['attacker'] for p in plan)} attackers per attack scenario")
    epoch = 1_700_000_000.0
    frames = []
    for attack in ["normal"] + [a for a in args.attacks.split(",") if a]:
        rows = run_scenario(plan, attack, epoch)
        frames.append(pd.DataFrame(rows))
        print(f"{attack:22s} {len(rows):7d} messages, {sum(r['label'] for r in rows):6d} malicious")
    df = pd.concat(frames, ignore_index=True)
    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    df.to_csv(args.out, index=False)
    print(f"wrote {args.out}: {len(df)} rows, {df.label.mean():.1%} malicious")


if __name__ == "__main__":
    main()
