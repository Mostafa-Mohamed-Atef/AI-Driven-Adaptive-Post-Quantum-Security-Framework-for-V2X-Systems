# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project

Graduation project (E-JUST, 2026): a V2X security framework with two layers, written up as a paper series:

1. **Cryptographic layer (Paper 1, published)** — a simulated SCMS PKI in `scms/` (PQA-SCMS: selective post-quantum crypto). This repo is a fork of `Ebrahim-Ramadan/V2X-Security-Architecture` (remote `upstream`), which holds the **published** Paper 1 code: the PCA (`scms/pca.py`) issues ECDSA-P256 pseudonym certificates and the key pair; DENMs use **real CRYSTALS-Dilithium2** (`dilithium-py`). The published files — `scms/pca.py`, `vehicles/vehicle.py` (7 demo vehicles, speed in km/h), `dashboard/app.py`, `test_v2x.py`, `run_local.bat`, `DOCUMENTATION.md` — are kept identical to upstream; the IDS adapts to them (only additive changes, e.g. the IDS services appended to `docker-compose.yml`). Sync with `git fetch upstream && git merge upstream/main`.
2. **Behavioural layer (Paper 2, in progress)** — the IDS in `ids/`: a layered, evidence-based detector for insiders whose messages pass crypto checks but lie about position/speed/heading/timing.

`ids/README.md` explains the IDS layout. The Paper 2 rewrite (system paper, IEEEtran) is `ids/paper/paper2_ids.tex` + `refs_paper2.bib`; every number in it comes from `ids/experiments/results/` (source noted above each table); bib entries marked `TODO-verify` need checking. Docs: `ids/docs/progress_report_2026-11-25.md` (current results), `ids/docs/audit.md` (why the old IDS and ST-GAT notebook results are invalid), `ids/docs/implementation_plan.md`, `ids/docs/paper2_outline.md`.

## Commands

Local virtualenv is `myenv/` (Windows, Python 3.11): use `.\myenv\Scripts\python.exe`, from the repo root.

```powershell
.\myenv\Scripts\python.exe -m pytest ids/tests -q -p no:anyio                     # all tests (~15 s)
.\myenv\Scripts\python.exe -m pytest ids/tests/test_features.py::test_train_serve_contract -p no:anyio   # one test
.\myenv\Scripts\python.exe -m ids.service                                          # IDS standalone (HTTP 5010, UDP 5011)
.\myenv\Scripts\python.exe vehicles\ids_vehicle.py --id 29 --attack reversedHeading --attack-start 20 --duration 60
.\myenv\Scripts\python.exe -m ids.experiments.train --csv dataset\veremi_ng_train.csv --seeds 5            # ~4 min first run (feature cache), ~1 min after
.\myenv\Scripts\python.exe -m ids.experiments.evaluate --csv dataset\veremi_ng_train.csv --senders ids\experiments\results\models\xgb\test_senders.json --artifacts ids\experiments\results\models\xgb
.\myenv\Scripts\python.exe -m ids.experiments.convert_veremi_nextgen --baseline Validation   # benign traffic of other vehicles on the same road, for the road map
.\myenv\Scripts\python.exe -m ids.experiments.train --csv dataset\veremi_ng_train.csv --workers 2 --map-source separate --out ids\experiments\results\xgb_veremi_map_separate.json --model-dir ids\experiments\results\models\xgb_map_separate   # ~8 min
.\myenv\Scripts\python.exe -m ids.experiments.official_split --data highway   # official partitions (~10 min); --data urban after it (~1 h)
.\myenv\Scripts\python.exe -m ids.experiments.fusion_ablation --data highway   # L3 against no fusion, same evidence (~1 min; urban ~5 min), after official_split
.\myenv\Scripts\python.exe -m ids.experiments.catch_baseline --data highway    # CaTch (the dataset authors' detector) on the same messages (~2 min; urban ~8 min)
.\myenv\Scripts\python.exe -m ids.experiments.separate_map                      # MAIN official-partition results: road map from the 7 AM benign recordings, urban thresholds, fusion, CaTch (long run)
.\myenv\Scripts\python.exe -m ids.experiments.pipeline_seeds --workers 3        # complete pipeline + fusion with all five trained models, after separate_map (~40 min)
.\myenv\Scripts\python.exe -m ids.experiments.overhead                          # size of messages, reports and CRL (~75 s)
.\myenv\Scripts\python.exe -m ids.experiments.pitfalls                          # effect of each dataset mistake (~30 min; finished runs are kept in pitfalls.json)
.\myenv\Scripts\python.exe -m ids.experiments.figures
.\myenv\Scripts\python.exe -m ids.experiments.e2e_revocation --local --attack reversedHeading   # attack -> alert -> MA revocation -> CRL, local processes (~1-2 min)
.\myenv\Scripts\python.exe -m ids.experiments.e2e_revocation --attacker 9                         # same check against a running Docker stack
.\myenv\Scripts\python.exe -m ids.experiments.e2e_revocation --local --artifacts ids/artifacts --tag _ml --attack suddenStop   # with the live ML model
.\myenv\Scripts\python.exe -m ids.experiments.e2e_table                      # Table VI: all attacks live, with/without ML, 10 honest cars, 6 runs each (~50 min; finished runs are kept)
.\myenv\Scripts\python.exe -m ids.experiments.attack_table                   # the same attacks in simulated time, ~80 attackers each (~6 min)
.\myenv\Scripts\python.exe -m ids.experiments.sim_dataset --out dataset\sim\sim_ring.csv              # simulator traffic as a VeReMi-format CSV (~5 min)
.\myenv\Scripts\python.exe -m ids.experiments.train --csv dataset\sim\sim_ring.csv --workers 2 --cache-dir dataset\cache_sim --out ids\experiments\results\xgb_sim.json --model-dir ids\experiments\results\models\xgb_sim
.\myenv\Scripts\python.exe -m ids.experiments.live_model                    # trains the live model: 8-325 cars, 1-10 Hz, 1-4x noise (~17 min; traffic runs are cached)
.\myenv\Scripts\python.exe -m ids.experiments.live_model --compare ids/artifacts   # whole IDS before/after the rate + density fix (~15 min)
.\myenv\Scripts\python.exe -m ids.experiments.deploy --model ids\experiments\results\models\xgb_live --out ids\artifacts --reference-csv dataset\sim\sim_ring.csv   # put a model live (+ adaptation reference)
.\myenv\Scripts\python.exe -m ids.experiments.adaptation_eval --artifacts ids/artifacts --degraded 0.6,0.3,10 --tag _robust_severe   # drift + poisoning, static vs adaptive (~7 min; run from bash: PowerShell mangles "" and commas)
.\myenv\Scripts\python.exe -m ids.experiments.adaptation_trials --workers 6   # drift (sudden/gradual) and near-threshold poisoning, 10 seeds (~35 min; finished runs are kept in dataset\cache\adaptation_trials)
.\myenv\Scripts\python.exe -m ids.experiments.adaptation_figures
.\myenv\Scripts\python.exe -m ids.experiments.load_test                     # live service under load, PCA + MA + 50-400 cars (~35 min, keep the PC idle; needs ports 5004/5005/5010/5011)
.\myenv\Scripts\python.exe -m ids.experiments.load_test --offline           # false alarms by message rate and density, simulated time (~3 min)
```
Outside Docker set `IDS_HOST=127.0.0.1`, `DASHBOARD_HOST=127.0.0.1`, `PCA_URL`/`MA_URL` (defaults are Docker service names). `-p no:anyio` silences a plugin warning. Long training/evaluation runs: launch in the background.

Full stack (Docker): `docker-compose build` then `docker-compose up -d`; add an attacker with `ATTACK=reversedHeading docker compose --profile attack up -d` (attack names: `ATTACKS` in `vehicles/ids_vehicle.py`). Compose runs the published services and 7 demo vehicles unchanged, plus `ids-service`, testbed vehicles `ids-vehicle-21/22` and the attacker (id 29, profile `attack`).

Data: `dataset/` is gitignored. `dataset/veremi_ng_train.csv` (VeReMi NextGen highway, built by `dataset/convert_veremi_nextgen.py`) exists locally; feature caches go to `dataset/cache/`. Tests use the committed slice `ids/tests/data/veremi_fixture.csv`.

## IDS architecture (`ids/`)

`service.py` → UDP ingest → bounded queue → one worker → `IDSPipeline.process()`:

| Step | Module | Role |
|---|---|---|
| parse | `core/schema.py` | wire message → `BSM`; **unit conventions** (below); rejects malformed, never clamps |
| features | `core/features.py`, `core/roadmap.py` | `FeatureExtractor`: per-message features + window over up to 20 messages, from a vehicle's first message; road-map features (lane direction histogram, on/off road, entry points). **The single feature definition** — training replays VeReMi through the same extractor (`extract_veremi`) |
| L0 | `layers/l0_crypto.py` | published formats: PCA certificate (hex ECDSA over the sorted certificate fields; PCA key from `/health`), hex message signature under the certificate's pseudonym key, real Dilithium2 DENM verification (the Dilithium key is carried, not certified), CRL (background refresh). Forged messages (`FORGERY_KINDS` in service.py) are alerted under `unauthenticated:<id>` with no certificate and kept out of behavioural state |
| L1 | `layers/l1_plausibility.py` | physics checks → `Evidence` (thresholds in `config.py`, calibrated on benign VeReMi) |
| L2 | `layers/l2_ml.py` | XGBoost artifact (`manifest.json` + model + `road_map.npz`); refused unless `feature_names` == `WINDOW_FEATURES` |
| L3 | `layers/l3_fusion.py` | per-sender evidence over 10 s; one alert per vehicle; a weak kind repeating needs a *different* kind (except `CUMULATIVE_KINDS`) |
| L4 | `layers/l4_reporting.py` | async POST to MA `/ids_alert`; the MA (`scms/misbehavior_authority.py`) revokes only on independent evidence (2 layers / 2 reporters / sustained) |
| adapt | `adaptation/` | safe self-adjustment of L2 only: drift monitor (PSI vs `adaptation_ref.json`), bounded/rate-limited/freezable ML threshold, ML fallback to WEAK weight under confirmed drift, shadow candidate (`SHADOW_DIR`) promoted through a gate, rollback. Endpoints `/api/ids/adaptation[/promote|rollback|reset]`. Never touches L1 thresholds, fusion or the MA |

Per-vehicle state lives in `core/state.VehicleTable` (TTL + size cap). Every threshold is in `config.py` and overridable by an env var of the same name.

**Units (everywhere in `ids/`)**: position x east / y north metres (lat/lon projected around `ORIGIN_LAT/LON`), speed m/s, heading compass degrees (0 = north, clockwise — same as VeReMi), accel m/s², time seconds; `send_time` from the message, `recv_time` stamped by the IDS.

**Changing features or the road map**: edit `core/features.py` / `core/roadmap.py`, bump `FEATURE_VERSION` in `experiments/train.py`, retrain. Deployed artifacts with old feature names are refused by the manifest check.

**Training protocol (`experiments/train.py`) — keep these when changing it**: dedupe; labels = attacker flag; vehicle-ID split; per-attack-type balanced weights; road map from separate traffic (`--map-source separate`; the default `reference` builds it from the `normal` scenario, which includes the test vehicles, so it leaks; `none` = ablation); report non-Sybil vehicle metrics (`vehicle_non_sybil`); threshold from out-of-fold scores at a vehicle-level FAR target; save the booster cut at `best_iteration`.

**Models.** `results/models/xgb_map_separate` is the VeReMi model with the clean road map (use its numbers; pipeline results in `results/heldout_map/`, summarised by `heldout_map_report.py`). `results/models/xgb` is the older VeReMi model (road map includes test vehicles); its road map is in VeReMi coordinates, so never deploy it live as is — every simulated car would look off-road. `results/models/xgb_sim` is trained the same way on simulator traffic (`sim_dataset.py`) but is brittle to sensor noise (GPS 0.1 -> 0.15 m alerts half the honest cars); `results/models/xgb_sim_robust` is trained on per-vehicle randomised sensor noise (`sim_dataset.py --noise-range 1,4`). A deployed model needs `adaptation_ref.json` next to it for adaptation (`deploy.py --reference-csv dataset/sim/sim_ring.csv`), built by replaying benign traffic through the live sampling. `deploy.py --road-map-csv` swaps a model's road map (transfer test: VeReMi model + simulator map). `train.py` caches by `--cache-dir` only, not by CSV: use a separate cache dir per dataset. `xgb_sim_map_separate` / `xgb_sim_robust_map_separate` are the simulator models with a road map from separate simulated traffic (`sim_dataset.py --attacks "" --seed 108 --id-prefix map_`; use an unused seed, the same seed gives the same cars), for Table V only; the live model is unchanged. The model-comparison notebooks take `V2X_MAP_SOURCE=separate` (results `*_comparison_map_separate.json`, ~1h45). Training with 5 workers next to Docker runs out of RAM (16 GB): use `--workers 2`.

**Official-partition numbers (changed 2026-12-26)**: the main results are in `results/official_split/separate_map/separate/` (`summary.md`), with road maps from the benign 7 AM recordings of the same roads and urban L1 thresholds (`urban_thresholds.json`, passed only by `separate_map.py`; `config.py` keeps the highway values). `results/official_split/highway|urban` use a map from other vehicles of the Test partition and are superseded, except `pitfalls.json`, which was not repeated. Pipeline and fusion are reported as means of five training seeds (`pipeline_seeds.json`); `summary.md`, CaTch, and the highway-model/threshold comparisons use seed 0, the best of the five. `ids/docs/paper2_changes_for_editor.md` lists all changes for the paper's editor; the paper itself is edited by someone else.

**Attack lists**: `ids_vehicle.ATTACKS` has all attacks; `FIRST_ATTACKS` is the list the training data and the drift/poisoning experiments draw from (extending it would change their random assignment). Time of an alert in replays: `evaluate.alert_time`, not `first_evidence_time`.

**Message rate and density (changed 2026-12-25)**: `core/beacons.py` decides which CAMs are analysed in full. `IDSPipeline()` defaults to `max_beacon_hz=1` (VeReMi: every message analysed, `beacon_rate` = interval < 0.5 s); the live service and the simulator experiments pass `config.MAX_BEACON_HZ` (10): every CAM gets the cheap checks, about one per vehicle and second (random moment), plus any suspicious one, gets physics + ML, and `beacon_rate` means above 10 Hz. The live model in `ids/artifacts/` is `results/models/xgb_live` (threshold 0.758), no longer `xgb_sim_robust`; results, artifacts and trials from before are in `results/before_rate_density_fix/`. The near-threshold attacker's margin in `adaptation_trials.py` must be retuned for a new model.

**Revoked senders (changed 2026-12-25)**: a sender on the CRL is still judged and reported, but is not a neighbour for others (`FeatureExtractor.process(as_neighbour=False)` / `hide`). Ablation: `attack_table --revoked-as-neighbours --seed N`; results in `results/revoked_neighbours/`.

**`position_overlap` (changed 2026-12-25)**: L1 compares both vehicles at the same instant (`MessageFeatures.closest_now`, limit 1.5 m, tuned on urban Train/Validation with `experiments/tune_overlap.py`); the model feature `min_neighbor_dist` still uses the last reported position, so no retraining was needed. Results from before are in `results/before_overlap_fix/`.

### VeReMi NextGen data facts (verified; the ST-GAT notebook gets these wrong)
- `hed` is compass degrees; `rcvTime` is **nanoseconds**; `inter_msg_gap` is latency (rcvTime − sendTime, s), not the beacon interval.
- ~50 % of rows are the same broadcast logged by two receivers → always use `features.dedupe_veremi`. In `suddenStop`/`suddenConstantSpeed` each receiver's copy was altered separately, so copies are matched by sender + send time, not by content (fixed 2026-12-24; older results are in `results/before_dedupe_fix/`).
- Official Train/Validation/Test partitions: Test is another stretch of road and shares vehicles with the others (highway 267 of 476, urban 470 of 1,019) → report `unseen` vehicles too (`experiments/official_split.py`, results in `results/official_split/`). Label 0 includes speed changes up to 1 m/s by definition.
- Labels: use the per-message `label`. Only ~21 % of rows are attackers; scenario name (`attack_type`) ≠ label.
- All 15 scenario files replay the same traffic, so a vehicle repeats across files: split and threshold by vehicle, not by row.
- Label noise in `suddenConstantSpeed`: 1,285 altered messages (frozen speed, vs the same rows in `normal`) carry `label` 0, against 738 labelled; 25 "benign" senders are really attacking (7–8 in the xgb test split). They inflate that scenario's FAR (5.7 % → 1.2 % once excluded). Other scenarios: negligible.

## Rest of the system

| Service | File | Port |
|---|---|---|
| Root CA / Intermediate CA | `scms/root_ca.py`, `scms/intermediate_ca.py` | 5001 / 5002 |
| Registration Authority | `scms/registration_authority.py` | 5003 |
| Misbehavior Authority (MA) | `scms/misbehavior_authority.py` | 5004 |
| Pseudonym CA | `scms/pca.py` (published) | 5005 |
| Linkage Authorities | `scms/linkage_auth.py`, `linkage_auth_2.py` | 6001 / 6002 |
| Dashboard | `dashboard/app.py` | 8000 (host 9001) HTTP, 5008 UDP |
| Published demo vehicles | `vehicles/vehicle.py` | broadcast 5005 UDP, dashboard only |
| IDS testbed vehicles | `vehicles/ids_vehicle.py` | broadcast 5020 UDP, IDS 5011, dashboard 5008 |

SCMS services are small Flask apps with in-memory state, run from the root `Dockerfile` (Python 3.9 — keep `scms/`, `vehicles/`, `dashboard/` free of 3.10+ syntax). The IDS image is `ids/Dockerfile` (Python 3.11). Postgres/Redis are declared in compose but unused.

The IDS testbed (`vehicles/ids_vehicle.py`; the published demo vehicles are physically inconsistent by design — random acceleration, km/h — so they never feed the IDS) drives a 2.5 km two-way ring highway (3 lanes each way, on-ramps at 0/90/180/270°, one speed per lane so independent containers never collide; constants at the top of the file); sensor noise and claimed confidences mimic benign VeReMi. Testbed vehicles get their pseudonym key + certificate from the published PCA, send 1 Hz CAMs (hex ECDSA, certificate attached without its private key) and a DENM every 10 s (real Dilithium2 in the live node; `Vehicle(pqc="sim")`, the default, uses the published SHA-512 stand-in so offline experiments stay fast) to broadcast :5020, the IDS :5011 and the dashboard :5008. `Vehicle.step(now)` has no I/O, so tests drive it in simulated time. Attackers log ground truth to `data/vehicles/groundtruth_<id>.jsonl`.

### Notebook folder (`ids/notebooks/`) — history, leave untouched unless asked
The team's old ST-GAT work, kept as history: `main.ipynb`, `cross_scenario_eval.ipynb`, the old Paper 2 draft `paper_stgat_ids.tex` + `refs_stgat.bib` (wrong VeReMi citations), `README_AI_IDS.md`. Its results are invalid (`ids/docs/audit.md` §N). The architecture is re-implemented in `ids/experiments/stgat.py` and retrained fairly in `ids/experiments/stgat_vs_baselines.ipynb` (same data, splits and metrics as `mamba_vs_baselines.ipynb`; neighbour graph cached in `dataset/cache/stgat_neighbors_v4.npz`).
