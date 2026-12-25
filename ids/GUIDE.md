# Paper 2 — the IDS: a guide to the work, the data and the results

> **Written in November 2026.** The explanations still apply, but the numbers are older: the VeReMi results used a road map that included the test vehicles, and the revocation times were measured too short. The corrected results are in the [README](../README.md#current-results).

**Graduation project, E-JUST 2026.** *AI-Driven Adaptive Post-Quantum Security Framework for V2X Systems.*

Paper 1 (published) built a post-quantum-aware SCMS: vehicles sign their messages, and safety warnings (DENMs) use CRYSTALS-Dilithium2. A valid signature proves **who** sent a message, not **whether it is true**. A vehicle with valid credentials can still broadcast a false position, speed or heading.

Paper 2 is the **behavioural layer**: an intrusion detection system (IDS) that detects such insiders and gets their certificates revoked, without revoking honest vehicles.

This guide explains:
1. what was built, and the order in which the work was done;
2. the dataset, in detail;
3. every result, and the exact file in this repository that shows it.

Everything is viewable on GitHub without installing anything. The notebooks are committed **with their outputs**, so tables and plots render directly in the browser.

---

## Contents

1. [A 10-minute tour](#1-a-10-minute-tour)
2. [What the IDS is](#2-what-the-ids-is)
3. [How the work was done (process)](#3-how-the-work-was-done)
4. [The dataset: VeReMi NextGen, in detail](#4-the-dataset-veremi-nextgen)
5. [Results, and where to see each one](#5-results-and-where-to-see-them)
6. [Running it yourself (optional)](#6-running-it-yourself-optional)
7. [Limitations we state openly](#7-limitations)
8. [Map of the IDS folder](#8-map-of-the-ids-folder)

---

## 1. A 10-minute tour

| # | Open this | What you will see |
|---|---|---|
| 1 | [`experiments/veremi_eda_and_model_selection.ipynb`](experiments/veremi_eda_and_model_selection.ipynb) | The dataset analysis, the preprocessing (and why each step is needed), feature engineering, and the comparison of candidate models: code next to results. |
| 2 | [`experiments/results/figures/detection_per_attack.png`](experiments/results/figures/detection_per_attack.png) | Detection per attack type: physics rules alone vs rules + machine learning. |
| 3 | [`experiments/stgat_vs_baselines.ipynb`](experiments/stgat_vs_baselines.ipynb) | Our earlier deep model (ST-GAT, graph attention), retrained fairly and compared against XGBoost, LightGBM, GRU and Mamba. |
| 4 | [`experiments/results/e2e/summary.md`](experiments/results/e2e/summary.md) | The live system: for each of 14 attacks, the seconds from the attack to the alert, the certificate revocation and the rejection of the revoked certificate. |
| 5 | [`experiments/results/adaptation/adaptation_timeline.png`](experiments/results/adaptation/adaptation_timeline.png) | The safe self-adjustment of the IDS when sensors degrade. |
| 6 | [`paper/paper2_ids.tex`](paper/paper2_ids.tex) | The Paper 2 draft (IEEE conference format). Every number in it comes from a file in `experiments/results/`. |

---

## 2. What the IDS is

```
 vehicle ──UDP──► IDS (service.py)
                   │
   L0  crypto         certificate from the PCA, ECDSA signature (CAM), Dilithium2 signature (DENM), revocation list
   features           21 per-message features + 85 window features + a road-map prior
   L1  plausibility   physics checks: speed / heading / acceleration consistency, jumps, beacon rate, overlap, replay
   L2  ML             XGBoost score on the window features
   L3  fusion         evidence per vehicle over 10 s → at most one alert per vehicle
   L4  reporting      alert → Misbehavior Authority (MA)
                   │
   MA (scms/misbehavior_authority.py): revokes a certificate only on independent or sustained evidence
                   │
   CRL ──► back to L0: every later message of the revoked certificate is flagged
```

**Three design principles:**
- **Every layer produces evidence, not a verdict.** Evidence is *strong* (enough to alert alone) or *weak* (needs corroboration). Every alert lists its evidence, so it is explainable.
- **One alert never revokes.** The MA revokes only when two different layers agree (for example ML and physics), two reporters agree, or there are three reports within 120 s.
- **One feature definition** is shared by training and the live service, so the model is evaluated on exactly what it sees in deployment.

Detail: [`README.md`](README.md) (layout and commands) and §IV of [`paper/paper2_ids.tex`](paper/paper2_ids.tex).

---

## 3. How the work was done

The work ran in nine phases. Each phase has a document or notebook in the repository.

| Phase | What we did | Why | Where to see it |
|---|---|---|---|
| **1. Audit** | Reviewed the first IDS and our earlier ST-GAT notebook (reported F1 0.99). | We found errors that invalidate those numbers: labels taken from the scenario name instead of the per-message label; headings read as radians (they are degrees); nanosecond timestamps read as seconds; every broadcast counted twice. | [`docs/audit.md`](docs/audit.md) (§N for the notebook) |
| **2. Rebuild** | Rewrote the IDS as the layered pipeline above, with 110 automated tests. | Correct units everywhere, explainable evidence, no data leakage between training and serving. | [`README.md`](README.md), [`tests/`](tests/) |
| **3. Data and protocol** | Analysed VeReMi NextGen; defined a leakage-free protocol (§4). | Reported scores are only meaningful if the test vehicles are truly unseen and the labels are right. | [`experiments/veremi_eda_and_model_selection.ipynb`](experiments/veremi_eda_and_model_selection.ipynb) |
| **4. Model** | Trained XGBoost with a road-map prior, 5 vehicle splits. | Gradient-boosted trees were best in the model screening; the road map exposes lies that are physically self-consistent. | [`experiments/train.py`](experiments/train.py), [`experiments/results/xgb_veremi.json`](experiments/results/xgb_veremi.json) |
| **5. Model comparisons** | Mamba (selective state-space model) and our ST-GAT, both under the same protocol as XGBoost. | To check whether a modern sequence model or a graph neural network does better. | [`experiments/mamba_vs_baselines.ipynb`](experiments/mamba_vs_baselines.ipynb), [`experiments/stgat_vs_baselines.ipynb`](experiments/stgat_vs_baselines.ipynb) |
| **6. End to end** | Connected the IDS to the SCMS and the MA; measured attack → alert → revocation → CRL for every attack; fixed what this exposed. | A detector is only useful if its alerts lead to correct revocations. | [`docs/report_2026-11-26_e2e_revocation.md`](docs/report_2026-11-26_e2e_revocation.md) |
| **7. Live ML and simulator** | Built a realistic testbed: a 2.5 km ring highway with VeReMi-like sensor noise and 14 attacks. Trained and deployed models for it, and tested whether the VeReMi model transfers. | The live system needs realistic traffic, and the model must work on a road it was not trained on. | [`docs/report_2026-11-27_live_ml.md`](docs/report_2026-11-27_live_ml.md), [`../vehicles/ids_vehicle.py`](../vehicles/ids_vehicle.py) |
| **8. Safe adaptation** | Drift monitor, bounded self-adjusting threshold, fallback, shadow-model promotion; tested under sensor drift and attempts to poison the adaptation. | The "adaptive" in the project title, done so that attackers cannot exploit it. | [`docs/report_2026-11-27_safe_adaptation.md`](docs/report_2026-11-27_safe_adaptation.md) |
| **9. Integration with the published Paper 1 code** | Merged the published Paper 1 implementation unchanged. The IDS verifies its certificate format and its **real Dilithium2** DENM signatures. Re-ran the live and Docker tests on it. | Paper 2 must build on what Paper 1 published. | [`experiments/results/e2e/summary.md`](experiments/results/e2e/summary.md) |

---

## 4. The dataset: VeReMi NextGen

### 4.1 What it is

VeReMi NextGen is a public benchmark for V2X misbehaviour detection, generated by simulating connected vehicles on real road networks. We use its **`InTAS_highway_2`** scenario, a highway section of InTAS (the Ingolstadt Traffic Scenario), from its **Train** part.

The release contains one **benign baseline** file and one file per **attack type**. Every attack file replays **the same traffic** as the baseline, but about 20 % of the vehicles (96 of 482) run that attack.

Each record is one CAM (cooperative awareness message), i.e. "here I am", **as logged by a receiver**. It contains the sender's position, speed, heading and acceleration, their claimed noise (confidence) values, the send and receive times, and an **attacker flag per message**.

### 4.2 How we turned it into a table

[`experiments/convert_veremi_nextgen.py`](experiments/convert_veremi_nextgen.py) reads the raw release directly from its zip files. It writes one row per reception to `dataset/veremi_ng_train.csv`. The raw data (379 MB) and the CSV (127 MB) are too large for git and are not in the repository.

| Column | Meaning | Unit |
|---|---|---|
| `pos_x`, `pos_y` | sender position | metres |
| `spd` | speed | m/s |
| `hed` | heading | **compass degrees** (0 = north, clockwise) |
| `acl` | acceleration | m/s² |
| `inter_msg_gap` | receive time − send time (latency) | seconds |
| `pos_noise_mag`, `spd_noise`, `hed_noise`, `acl_noise` | the sender's claimed noise values | m, m/s, deg, m/s² |
| `sender_id` | sender identity (pseudonym) | — |
| `rcvTime` | receive time | **nanoseconds** |
| `attack_type` | which scenario file the row comes from | — |
| `label` | 1 if this message was sent by an attacker during its attack | — |

### 4.3 Size and composition

| Scenario file | Rows (raw) | Messages after deduplication | Malicious messages | Vehicles | Attacker vehicles |
|---|---:|---:|---:|---:|---:|
| normal (benign baseline) | 37,701 | 19,186 | 0 % | 482 | 0 |
| constantPositionOffset | 37,701 | 19,186 | 20.7 % | 482 | 96 |
| randomPositionOffset | 37,701 | 19,186 | 20.9 % | 482 | 96 |
| positionMirroring | 37,701 | 19,186 | 20.5 % | 482 | 96 |
| randomSpeedOffset | 37,701 | 19,186 | 19.2 % | 482 | 96 |
| zeroSpeedReport | 37,701 | 19,186 | 19.4 % | 482 | 96 |
| suddenConstantSpeed | 37,701 | 19,507 | 4.0 % | 482 | 45 |
| suddenStop | 37,701 | 19,344 | 9.2 % | 482 | 81 |
| reversedHeading | 37,701 | 19,186 | 17.8 % | 482 | 96 |
| feignedBraking | 37,701 | 19,186 | 7.3 % | 482 | 95 |
| accelerationMultiplication | 37,701 | 19,186 | 11.1 % | 482 | 96 |
| timeDelayAttack | 37,701 | 19,186 | 19.9 % | 482 | 96 |
| dataReplay | 37,701 | 19,186 | 15.9 % | 482 | 96 |
| dosAttack | 55,290 | 27,625 | 44.9 % | 482 | 96 |
| trafficCongestionSybil | 73,694 | 37,739 | 49.2 % | 19,015 | 18,533 * |
| **Total** | **619,097** | **315,261** | **21.1 %** | | |

\* The Sybil attackers invent **18,513 "ghost" vehicles** that send one message each. We always report them separately, otherwise they would dominate every average.

**The traffic:** 482 real vehicles over about 2.5 hours (8,998 s). Each vehicle drives about 35 s on the 2.6 km section, with about 3 vehicles in range at a time.

### 4.4 The 14 attacks, in plain words

| Group | Attacks | What the attacker does |
|---|---|---|
| Position lies | constantPositionOffset, randomPositionOffset, positionMirroring | reports where it is *not*: a fixed offset, a random offset, or mirrored across the road |
| Speed lies | randomSpeedOffset, zeroSpeedReport, suddenConstantSpeed | wrong speed, "standing still" while driving, or a speed frozen at one value |
| Direction lie | reversedHeading | claims to drive the opposite way |
| Braking / acceleration lies | suddenStop, feignedBraking, accelerationMultiplication | fake stop, fake hard braking, exaggerated acceleration |
| Timing / volume | dataReplay, timeDelayAttack, dosAttack | re-sends old messages, sends true data late, floods messages |
| Fake vehicles | trafficCongestionSybil | creates ghost vehicles, e.g. to fake a traffic jam |

### 4.5 Four traps in this data, and how we handle them

These traps are the reason our earlier notebook's scores were invalid. Each one inflates results silently when ignored.

| Trap | What we found | What we do |
|---|---|---|
| **Duplicate receptions** | About **49 %** of rows are the same broadcast logged by two receivers, about 300 ns apart. | Keep the first reception of each broadcast (`dedupe_veremi` in [`core/features.py`](core/features.py)): 619,097 rows → 315,261 messages. |
| **Scenario name ≠ label** | Even in an attack file, only 4–49 % of messages are malicious. | Use the per-message `label`, never the file name. |
| **Units** | Headings are compass degrees; `rcvTime` is in nanoseconds. | One unit convention everywhere ([`core/schema.py`](core/schema.py)). |
| **The same vehicles in every file** | All 15 files replay the same traffic, so a row-level split puts the same vehicle in training and test. | Split by **vehicle identity**: 70 % train / 10 % validation / 20 % test. All metrics are reported per vehicle. |

**A labelling error we discovered.** Every file replays the same traffic, so we compared each attack file with the benign file row by row.
- In `suddenConstantSpeed`, **1,285 altered messages** (the speed is frozen) are labelled benign, against only 738 labelled malicious.
- So 25 "benign" vehicles are really attacking, 7 of them in our test split.
- This inflates that scenario's false-alarm rate from 1.2 % to 5.7 %. We keep the official labels in all results, and note where the error matters.

See §VI of the paper and the notebook in step 1 of the tour.

### 4.6 From messages to features

For every message, the feature extractor ([`core/features.py`](core/features.py)) computes **21 features**: the claimed values, and their consistency with the vehicle's own previous message. The physics features are:
- **kinematic error:** how far the vehicle is from where its previous message predicted it would be;
- **speed, heading and acceleration consistency:** how well the claimed values match what the change in position implies;
- **neighbour count and distance**;
- **three road-map features.**

It then summarises the vehicle's last 20 messages (mean, standard deviation, maximum, last value) into **85 window features**. The XGBoost model is trained on these.

The **road map** ([`core/roadmap.py`](core/roadmap.py)) is a 5 m grid learned from the benign file. For each cell it holds how much traffic passes, a histogram of lane directions, and where vehicles enter the road. It makes self-consistent lies visible: a car beside the road, a ghost appearing in the middle of a lane.

### 4.7 Training protocol

Implemented in [`experiments/train.py`](experiments/train.py):
- deduplicated messages and per-message labels;
- a vehicle-disjoint split, repeated over **5 seeds** (seed 0: 13,310 / 1,902 / 3,803 vehicles; 220,490 / 31,924 / 62,847 messages);
- sample weights that balance the attack types;
- early stopping, with the model cut at its best iteration;
- the **decision threshold chosen from out-of-fold scores, so that 1 % of benign vehicles would be flagged**.

### 4.8 Our own simulator data (deployment road)

The live demo needs traffic on the deployment road. [`experiments/sim_dataset.py`](experiments/sim_dataset.py) writes the testbed's traffic in exactly the VeReMi format: 430 vehicles per hour, 12 attack scenarios, labels from the simulator's ground truth.

A second version gives each car a random sensor quality (1–4× the nominal noise). It trains the **robust model** that is deployed.

---

## 5. Results and where to see them

All numbers are on **test vehicles never seen in training**, as mean ± standard deviation over the splits.

### 5.1 Detection on VeReMi NextGen (machine-learning layer alone)

| Metric | Value | File |
|---|---|---|
| Attacker vehicles detected | **91.3 ± 2.4 %** | [`results/xgb_veremi.json`](experiments/results/xgb_veremi.json) |
| Benign vehicles falsely flagged | **1.1 ± 0.9 %** (target was 1 %) | same |
| Vehicle-level AUC | **0.991 ± 0.002** | same |
| Message level: F1 / precision / recall / ROC-AUC / MCC | 0.875 / 0.992 / 0.784 / 0.974 / 0.856 | same |

The most important features are acceleration consistency, the lane-direction deviation from the road map, displacement, kinematic error and speed consistency. These are physics and map features, not artefacts of identity or timing.

### 5.2 What each layer contributes, and revocations

The whole pipeline is replayed on the test vehicles, and its alerts are run through the MA's revocation policy.

| | Rules only (L0+L1) | Rules + ML (L0+L1+L2) |
|---|---|---|
| Attackers detected (excluding Sybil) | 70.9 % | **90.7 %** |
| Attackers **revoked** by the MA (excluding Sybil) | 43.7 % | **76.5 %** |
| Median time to revocation | 18.5 s | **5.5 s** |
| Sybil ghosts detected | 0 % | **92.2 %** |
| Benign vehicles alerted | 1.5 % | 1.7 % |
| **Benign vehicles revoked** | **0** | **0** |

The ML layer decides the attacks whose lie is self-consistent: constant position offset (0 → 96 %), position mirroring (8 → 72 %) and Sybil ghosts (0 → 92 %). `timeDelayAttack` remains undetected: the messages are true, only late, and no content-based detector can see that without radio-layer timing. We state this openly.

- **Figure:** [`results/figures/detection_per_attack.png`](experiments/results/figures/detection_per_attack.png)
- **Data:** [`results/sustained_fix/rules_on.json`](experiments/results/sustained_fix/rules_on.json) (rules only), [`results/sustained_fix/xgb_on.json`](experiments/results/sustained_fix/xgb_on.json) (rules + ML)
- **Per-attack table:** Table II of the paper

**Road-map ablation:** a map built only from training vehicles instead of the whole road lowers detection from 91.3 % to 73.4 % and raises false alarms from 1.1 % to 5.4 %. See [`results/xgb_veremi_trainmap.json`](experiments/results/xgb_veremi_trainmap.json).

### 5.3 Which model? (same splits, same data, 3 splits)

| Model | Vehicle AUC | Attackers detected at 1 % false alarms | Sybil ghosts | Training | Per message |
|---|---|---|---|---|---|
| ST-GAT (our graph attention model, retrained fairly) | 0.965 ± 0.016 | 78.5 ± 14.5 % | 81.3 ± 21.8 % | 307 s | 3.9 ms |
| **XGBoost (deployed)** | 0.964 ± 0.014 | **85.6 ± 6.2 %** | **92.9 ± 5.2 %** | **11 s** | **0.55 ms** |
| LightGBM | 0.962 ± 0.014 | 87.0 ± 5.2 % | 93.8 ± 2.5 % | 9 s | 1.66 ms |
| GRU | 0.961 ± 0.014 | 79.5 ± 15.6 % | 67.4 ± 47.8 % | 51 s | 2.0 ms |
| Mamba + window features | 0.958 ± 0.014 | 73.5 ± 15.4 % | 82.2 ± 8.1 % | 501 s | 3.0 ms |
| ST-GAT without its graph | 0.956 ± 0.021 | 76.5 ± 12.1 % | 96.2 ± 2.2 % | 221 s | 2.6 ms |
| Mamba | 0.949 ± 0.013 | 60.9 ± 18.2 % | 53.1 ± 46.8 % | 473 s | 2.4 ms |

**Conclusion:**
- ST-GAT ties XGBoost on overall ranking (AUC), but at the 1 % false-alarm operating point that revocation uses, XGBoost detects more attackers, is twice as stable across splits, and is 7× faster.
- The graph adds little, because the engineered features already contain the neighbour signal.
- XGBoost is the deployed model.

Where to see it:
- [`experiments/stgat_vs_baselines.ipynb`](experiments/stgat_vs_baselines.ipynb) and [`experiments/mamba_vs_baselines.ipynb`](experiments/mamba_vs_baselines.ipynb): code, tables, per-attack heatmaps and training curves;
- data: [`results/stgat_comparison.json`](experiments/results/stgat_comparison.json), [`results/mamba_comparison.json`](experiments/results/mamba_comparison.json);
- the first single-split screening of logistic regression, MLP, random forest and others: [`experiments/veremi_eda_and_model_selection.ipynb`](experiments/veremi_eda_and_model_selection.ipynb).

### 5.4 Transfer and robustness on the deployment road (simulator)

| Detector | Sensors | Attackers revoked | Benign alerted | Benign revoked |
|---|---|---|---|---|
| Physics rules only | nominal | 63.7 % | 0 % | 0 |
| **VeReMi model + a road map of the new road (no retraining)** | nominal | **85.6 %** | 0 % | 0 |
| Model trained on simulator traffic | nominal | 99.5 % | 0.1 % | 0 |
| ″ | noisier (1–4×) | 100 % | **80.2 %** | **652 of 932** |
| **Robust model (random sensor quality in training), deployed** | nominal | 98.2 % | 0 % | 0 |
| ″ | noisier (1–4×) | 98.1 % | **1.4 %** | **0** |

Two lessons:
- **The road map makes the VeReMi model portable** to a new road.
- **Training on varied sensor quality is essential:** without it, honest cars with noisier GPS would be revoked en masse.

Where to see it:
- [`results/sim/`](experiments/results/sim/)
- [`results/xgb_sim.json`](experiments/results/xgb_sim.json), [`results/xgb_sim_robust.json`](experiments/results/xgb_sim_robust.json)
- [`docs/report_2026-11-27_live_ml.md`](docs/report_2026-11-27_live_ml.md)

### 5.5 The live system: from attack to revocation

The full chain runs as real processes:
1. a testbed vehicle attacks;
2. the IDS alerts and reports;
3. the MA revokes;
4. the IDS pulls the revocation list and flags the attacker's next messages.

These runs use the **published Paper 1 code**, including real Dilithium2.

- **All 14 attacks are handled correctly.** Each insider is revoked **10–12.5 s** after its attack starts; Sybil ghosts within **0.1 s**. A forger is alerted but correctly **not** revoked, because a forged message proves nothing about the certificate holder.
- **No honest vehicle was alerted in any run.**
- **Processing takes 3–6.5 ms per message.** The slowest 1 % take about 35 ms, the cost of verifying Dilithium2. This is within the 100 ms V2X budget.
- **Docker, full stack** (the published SCMS with its 7 demo vehicles, plus the IDS, 2 honest testbed cars and an attacker):
  - the attacker was revoked in **10.1 s**;
  - **1,072 CAM signatures and 106 Dilithium2 signatures were verified with no failure**;
  - honest cars got 0 alerts in 7.5 minutes.

Per-attack timings: [`results/e2e/summary.md`](experiments/results/e2e/summary.md); one JSON per run in [`results/e2e/`](experiments/results/e2e/).

### 5.6 Safe adaptation

The ML layer adjusts itself at run time, within strict limits:
- **a drift monitor** compares live traffic with a reference;
- **a bounded, rate-limited threshold** is frozen while an attack is in progress;
- **a fallback** strips the ML of its authority to alert alone when it is clearly out of its depth;
- **a candidate model runs in shadow** and is promoted only through a check, with rollback.

| Situation | Static IDS | Adaptive IDS |
|---|---|---|
| Sensors degrade: honest vehicles revoked (clean-sensor model) | 270 of 418 | **57** |
| Severe degradation: honest vehicles revoked (robust model) | 87 of 418 | **13** |
| Attackers revoked in those runs | 30–31 of 33 | 29 of 33 |
| Attackers trying to push the threshold up (5 / 10 / 20 % of vehicles) | — | **threshold never moved**; all of them revoked |
| Better model promoted from shadow during drift | — | check passed; afterwards 0 of 340 honest vehicles alerted |

Where to see it:
- **figure:** [`results/adaptation/adaptation_timeline.png`](experiments/results/adaptation/adaptation_timeline.png)
- **data:** [`results/adaptation/`](experiments/results/adaptation/)
- **report:** [`docs/report_2026-11-27_safe_adaptation.md`](docs/report_2026-11-27_safe_adaptation.md)
- **code:** [`adaptation/`](adaptation/)

---

## 6. Running it yourself (optional)

Nothing below is needed to read the results. The repository contains the trained models and every result file.

```powershell
# Python 3.11
python -m venv myenv
.\myenv\Scripts\pip install -r ids\requirements.txt -r ids\requirements-dev.txt -r requirements.txt

# 1. the automated tests (no dataset needed): 110 tests
.\myenv\Scripts\python.exe -m pytest ids/tests -q -p no:anyio

# 2. one live attack, end to end, without Docker (no dataset needed, ~2 min)
.\myenv\Scripts\python.exe -m ids.experiments.e2e_revocation --local --artifacts ids/artifacts --attack suddenStop

# 3. the full system in Docker (published SCMS + IDS + an attacker)
$env:ATTACK="suddenStop"; docker compose --profile attack up -d --build
.\myenv\Scripts\python.exe -m ids.experiments.e2e_revocation --attacker 29 --benign 21,22 --attack suddenStop
```

Retraining or re-evaluating on VeReMi needs the raw VeReMi NextGen release (`InTAS_highway_2`) in `dataset/`. Then:

```powershell
.\myenv\Scripts\python.exe -m ids.experiments.convert_veremi_nextgen
.\myenv\Scripts\python.exe -m ids.experiments.train --csv dataset\veremi_ng_train.csv --seeds 5
```

All commands: [`README.md`](README.md).

---

## 7. Limitations

- **`timeDelayAttack` is not detected.** The messages are true, only late; detecting this needs radio-layer timing.
- **VeReMi NextGen is a simulation**, and one of its scenarios has the labelling error described in §4.5.
- **The best live model is trained on the same simulator** it is tested on, which is easier than VeReMi. All detection claims therefore come from VeReMi; the simulator is used for integration, timing, transfer and adaptation.
- **Adaptation needs at least 30 vehicles in range.** The 3-car demo deliberately does not adapt.
- **One IDS instance (one RSU).** The MA's "two reporters" rule against colluding attackers is implemented but not yet evaluated with several RSUs.
- **In the published Paper 1 scheme, the Dilithium2 public key travels with each DENM** and is not bound to the certificate. DENM verification therefore proves integrity, not identity.

---

## 8. Map of the IDS folder

| Path | Contents |
|---|---|
| [`service.py`](service.py), [`config.py`](config.py) | the running IDS and every threshold |
| [`core/`](core/) | message model and units, features, road map, per-vehicle state |
| [`layers/`](layers/) | L0 crypto, L1 plausibility, L2 ML, L3 fusion, L4 reporting |
| [`adaptation/`](adaptation/) | drift monitor, bounded threshold, fallback, shadow model |
| [`experiments/`](experiments/) | training, evaluation, the notebooks, the simulator dataset generator, end-to-end and adaptation experiments |
| [`experiments/results/`](experiments/results/) | **every result** (JSON), figures and trained models |
| [`artifacts/`](artifacts/) | the deployed model |
| [`tests/`](tests/) | 110 automated tests |
| [`docs/`](docs/) | the audit, the plan and the phase reports |
| [`paper/`](paper/) | the Paper 2 draft and bibliography |
| [`notebooks/`](notebooks/) | the earlier ST-GAT work, kept as history (its numbers are invalid; see phase 1) |
| [`../vehicles/ids_vehicle.py`](../vehicles/ids_vehicle.py) | the testbed vehicle (realistic motion, 14 attacks) |
| [`../scms/misbehavior_authority.py`](../scms/misbehavior_authority.py) | the MA's revocation policy |
