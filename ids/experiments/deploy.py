"""
Copy a trained model into an artifact directory the IDS can load, optionally
with the road map rebuilt from another dataset's `normal` scenario (the road
the IDS is deployed on).

    # the simulator model, for the live demo
    python -m ids.experiments.deploy --model ids/experiments/results/models/xgb_sim --out ids/artifacts

    # the VeReMi model on the simulator's road (transfer test)
    python -m ids.experiments.deploy --model ids/experiments/results/models/xgb \
        --road-map-csv dataset/sim/sim_ring.csv --out ids/experiments/results/models/xgb_veremi_simmap
"""

from __future__ import annotations

import argparse
import json
import os
import shutil

import pandas as pd

from ids.adaptation.reference import build_reference_from_stream
from ids.core.features import WINDOW_FEATURES, build_veremi_road_map, dedupe_veremi, extract_veremi
from ids.layers.l2_ml import load_detector


def write_reference(out_dir: str, csv: str) -> None:
    """Adaptation reference: the deployed model's scores and features on the
    benign `normal` scenario of `csv` (the deployment road's traffic)."""
    detector = load_detector(out_dir)
    if detector is None:
        raise SystemExit(f"cannot load the model in {out_dir}")
    df = pd.read_csv(csv)
    X, y, meta = extract_veremi(df[(df.attack_type == "normal") & (df.label == 0)], road_map=detector.road_map)
    scores = [detector.score(x) for x in X]
    ref = build_reference_from_stream(detector, X, scores, meta.sender_id.values, meta.recv_time.values,
                                      source=os.path.basename(csv))
    ref.save(out_dir)
    print(f"adaptation reference: {ref.n_messages} benign messages, "
          f"q{ref.quantile:.2f} logit {ref.score_quantile_logit:.2f}")


def deploy(model_dir: str, out_dir: str, road_map_csv: str | None = None) -> dict:
    with open(os.path.join(model_dir, "manifest.json"), encoding="utf-8") as fh:
        manifest = json.load(fh)
    if manifest.get("feature_names") != WINDOW_FEATURES:
        raise SystemExit("model features differ from WINDOW_FEATURES: retrain it")
    os.makedirs(out_dir, exist_ok=True)
    shutil.copy2(os.path.join(model_dir, manifest["file"]), out_dir)
    if road_map_csv:
        df = pd.read_csv(road_map_csv)
        road_map = build_veremi_road_map(dedupe_veremi(df[df.attack_type == "normal"]))
        road_map.save(os.path.join(out_dir, "road_map.npz"))
        manifest = dict(manifest, road_map="road_map.npz", road_map_source=os.path.basename(road_map_csv))
    elif manifest.get("road_map"):
        shutil.copy2(os.path.join(model_dir, manifest["road_map"]), out_dir)
    with open(os.path.join(out_dir, "manifest.json"), "w", encoding="utf-8") as fh:
        json.dump(manifest, fh, indent=2)
    return manifest


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--model", required=True, help="trained model dir (manifest.json + model)")
    ap.add_argument("--out", required=True, help="artifact dir to write")
    ap.add_argument("--road-map-csv", default=None, help="rebuild the road map from this CSV's normal scenario")
    ap.add_argument("--reference-csv", default=None,
                    help="build the adaptation reference from this CSV's normal scenario (deployment road traffic)")
    args = ap.parse_args()
    m = deploy(args.model, args.out, args.road_map_csv)
    if args.reference_csv:
        write_reference(args.out, args.reference_csv)
    print(f"deployed {m['model']} to {args.out} (road map: {m.get('road_map_source', 'from training')})")


if __name__ == "__main__":
    main()
