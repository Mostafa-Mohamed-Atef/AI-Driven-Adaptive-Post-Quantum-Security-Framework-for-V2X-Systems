# IDS — layered, evidence-based misbehaviour detection for V2X

> **New here? Start with [ids/GUIDE.md](ids/GUIDE.md)** — the work process, the dataset in detail, every result and where to find it.

Detects vehicles whose messages are correctly signed but lie about position, speed, heading or timing. It is the behavioural layer on top of the post-quantum-aware SCMS (Paper 1).

It runs on the **published Paper 1 code** unchanged (`scms/pca.py` certificates, real CRYSTALS-Dilithium2 DENMs; synced from the upstream repo). Its traffic comes from the IDS testbed vehicles in `vehicles/ids_vehicle.py` (realistic motion, 15 insider attacks modelled on VeReMi NextGen, and forgery); the published demo vehicles in `vehicles/vehicle.py` are left as they are.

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

Paths are relative to `ids/`.

| Folder | Contents |
|---|---|
| `service.py`, `config.py` | the running service and every threshold (env-var overridable) |
| `core/` | message model and units (`schema.py`), bounded per-vehicle state, evidence, features, road map |
| `layers/` | the five detection layers, L0–L4 |
| `adaptation/` | safe self-adjustment of the ML layer: drift monitor, bounded threshold, fallback, shadow model + promotion gate, rollback |
| `experiments/` | `train.py`, `evaluate.py`, `figures.py`; `results/` holds the JSON results, figure and trained model; `veremi_eda_and_model_selection.ipynb` holds the data analysis, preprocessing and model comparison; `mamba.py` + `mamba_vs_baselines.ipynb` and `stgat.py` + `stgat_vs_baselines.ipynb` hold the Mamba and fair ST-GAT comparisons (3 splits); `e2e_revocation.py` runs attack → alert → revocation → CRL end to end (`results/e2e/`); `sim_dataset.py` turns simulator traffic into a VeReMi-format CSV, `deploy.py` puts a model live (`results/sim/`, `models/xgb_sim`) |
| `artifacts/` | the live model (`xgb_live`, trained on simulator traffic with varied sensor noise, message rate and traffic density) and its `adaptation_ref.json`; deploy with `experiments/deploy.py` |
| `tests/` | 173 pytest tests, including the training/serving feature contract |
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

All data are simulated. On the predefined test partitions of the low-density VeReMi NextGen scenarios, excluding Sybil attacks:

| | Highway | Urban |
|---|---|---|
| Attacker vehicles detected by the classifier | 86.4 ± 0.8 % | 90.5 ± 0.2 % |
| False alarms | 1.3 ± 0.4 % | 1.6 ± 0.2 % |
| Attackers revoked by the full pipeline | 70.4 % | 83.7 % |
| Honest vehicles revoked | 0 of 476 | 10 of 1,019 |

In 90 live runs with 15 insider attacks, 88 end in revocation, usually 10–12 s after the attack starts. Results are in `ids/experiments/results/` (`official_split/`, `e2e/table/`). Reports in `ids/docs/` dated November 2026 are older; their VeReMi numbers used a road map that included the test vehicles.


## Data and licence

- **Code:** MIT, see [LICENSE](LICENSE).
- **Dataset:** VeReMi NextGen by Hermann et al., [doi:10.5281/zenodo.19665762](https://doi.org/10.5281/zenodo.19665762), CC BY 4.0. It is not included, except for a small slice used by the tests (`ids/tests/data/veremi_fixture.csv`), which stays under CC BY 4.0. `ids/experiments/convert_veremi_nextgen.py` converts the download.
