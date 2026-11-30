# IDS — layered, evidence-based misbehaviour detection for V2X

> **New here? Start with [GUIDE.md](GUIDE.md)** — the work process, the dataset in detail, every result and where to find it.

Detects vehicles whose messages are correctly signed but lie about position, speed, heading or timing. It is the behavioural layer on top of the post-quantum-aware SCMS (Paper 1).

It runs on the **published Paper 1 code** unchanged (`scms/pca.py` certificates, real CRYSTALS-Dilithium2 DENMs; synced from the upstream repo). Its traffic comes from the IDS testbed vehicles in `vehicles/ids_vehicle.py` (realistic motion, 14 attacks); the published demo vehicles in `vehicles/vehicle.py` are left as they are.

```
 vehicle / RSU ──UDP──► service.py
                          │
   L0 crypto           layers/l0_crypto.py        certificate + signature + revocation list
   features            core/features.py           one feature definition for training and live use
                       core/roadmap.py            road-map prior (lane directions, on/off road, entries)
   L1 plausibility     layers/l1_plausibility.py  physics checks
   L2 ML               layers/l2_ml.py            XGBoost
   L3 fusion           layers/l3_fusion.py        evidence per vehicle → one alert
   L4 reporting        layers/l4_reporting.py ──► Misbehavior Authority (scms/) decides revocation
```

## Layout

| Folder | Contents |
|---|---|
| `service.py`, `config.py` | the running service and every threshold (env-var overridable) |
| `core/` | message model and units (`schema.py`), bounded per-vehicle state, evidence, features, road map |
| `layers/` | the five detection layers, L0–L4 |
| `adaptation/` | safe self-adjustment of the ML layer: drift monitor, bounded threshold, fallback, shadow model + promotion gate, rollback |
| `experiments/` | `train.py`, `evaluate.py`, `figures.py`; `results/` holds the JSON results, figure and trained model; `veremi_eda_and_model_selection.ipynb` holds the data analysis, preprocessing and model comparison; `mamba.py` + `mamba_vs_baselines.ipynb` and `stgat.py` + `stgat_vs_baselines.ipynb` hold the Mamba and fair ST-GAT comparisons (3 splits); `e2e_revocation.py` runs attack → alert → revocation → CRL end to end (`results/e2e/`); `sim_dataset.py` turns simulator traffic into a VeReMi-format CSV, `deploy.py` puts a model live (`results/sim/`, `models/xgb_sim`) |
| `artifacts/` | the live model (`xgb_sim_robust`, trained on simulator traffic with randomised sensor noise) and its `adaptation_ref.json`; deploy with `experiments/deploy.py` |
| `tests/` | 110 pytest tests, including the training/serving feature contract |
| `docs/` | progress report, audit of the old IDS, implementation plan, Paper 2 outline |
| `notebooks/` | old ST-GAT research notebook and paper draft (kept as is) |

## Run

From the repository root:

```powershell
.\myenv\Scripts\python.exe -m pytest ids/tests -q -p no:anyio          # tests
.\myenv\Scripts\python.exe -m ids.service                               # service (HTTP 5010, UDP 5011)
.\myenv\Scripts\python.exe -m ids.experiments.train --csv dataset\veremi_ng_train.csv --seeds 5
.\myenv\Scripts\python.exe -m ids.experiments.evaluate --csv dataset\veremi_ng_train.csv `
    --senders ids\experiments\results\models\xgb\test_senders.json --artifacts ids\experiments\results\models\xgb
.\myenv\Scripts\python.exe -m ids.experiments.figures
.\myenv\Scripts\python.exe -m ids.experiments.e2e_revocation --local --attack reversedHeading   # end-to-end, no Docker
```

Deployment copies used by the adaptation experiments are not kept in git; recreate them with:

```powershell
.\myenv\Scripts\python.exe -m ids.experiments.deploy --model ids\experiments\results\models\xgb_sim --out ids\experiments\results\models\xgb_sim_deployed --reference-csv dataset\sim\sim_ring.csv
.\myenv\Scripts\python.exe -m ids.experiments.deploy --model ids\experiments\results\models\xgb_sim_robust --road-map-csv dataset\sim\sim_ring.csv --reference-csv dataset\sim\sim_ring.csv --out ids\experiments\results\models\xgb_sim_robust_candidate
.\myenv\Scripts\python.exe -m ids.experiments.deploy --model ids\experiments\results\models\xgb --road-map-csv dataset\sim\sim_ring.csv --out ids\experiments\results\models\xgb_veremi_simmap
```

## Current results

See `docs/progress_report_2026-11-25.md`. In short, on held-out VeReMi NextGen vehicles: rules + XGBoost detect 90.7 % of attackers and 92 % of Sybil ghost identities, with 1.7 % of benign vehicles falsely alerted.
