# IDS Layer (Paper 2) — Progress Report, 25 Nov 2026

## 1. What was done

1. **Audited the previous IDS and the ST-GAT notebook.** Both had faults that make their results unusable (details in `ids/docs/audit.md`):
   - The old service's AI layer silently scored 0, and every benign vehicle was revoked.
   - The notebook labels windows by scenario file instead of by attacker. Only 21.6 % of messages are attacker messages, yet ~94 % of windows were labelled "attack".
   - The notebook reads heading and time in the wrong units, and counts every message twice.
2. **Rebuilt the IDS as a layered, evidence-based system** (`ids/`):
   - **L0 crypto:** PCA-signed pseudonym certificates, message signature verification, and the certificate revocation list (CRL).
   - **L1 plausibility:** physics checks calibrated on benign VeReMi traffic.
   - **L2 ML:** XGBoost with a road-map prior.
   - **L3 evidence fusion:** one alert per vehicle, with corroboration rules.
   - **L4 reporting:** asynchronous reports to the Misbehavior Authority.
   - Training and the live service share one feature definition, and tests prove they compute identical values.
3. **Rewrote the Misbehavior Authority (MA).** It stores evidence per certificate and revokes only on independent evidence: two detection layers, two reporters, or sustained misbehaviour. Messages with forged signatures are alerted on but never attributed to a certificate, so an attacker can't get an innocent vehicle revoked.
4. **Built an attack simulator** with 14 attack types, including tampering with signed messages. There are 82 automated tests.

## 2. Results (VeReMi NextGen highway)

**Method, for every number below:**
- Duplicate receptions are removed. Labels are the per-message attacker flag.
- The split is **by vehicle ID** (70/10/20 %), so no vehicle appears in both training and test. Each run is repeated over **5 splits**.
- The operating threshold targets ≤ 1 % of benign vehicles alerted. It's chosen on out-of-fold scores of training vehicles, never on test vehicles.
- **Road map:** the roadside unit knows its road geometry (lane directions, on/off-road, road entries). It's learned from the attack-free reference run, with no speed profile.

### 2.1 ML layer alone (5 splits, mean ± std)

| | Vehicle level | Message level |
|---|---|---|
| Attackers detected | **91.3 % ± 2.4** | recall 0.784 ± 0.031 |
| Benign falsely alerted | **1.1 % ± 0.9** | specificity 0.998 ± 0.003 |
| AUC | **0.991 ± 0.002** | 0.974 ± 0.009 |
| F1 / MCC | — | 0.875 ± 0.017 / 0.856 ± 0.017 |
| Inference | — | ≈ 1 ms per message on CPU |

### 2.2 Full IDS pipeline, held-out test vehicles (vehicle level)

| | Benign vehicles falsely alerted | Attackers detected (excl. Sybil) | Sybil ghost identities detected |
|---|---|---|---|
| Rules only (L0 + L1) | 1.5 % | 69.6 % (172 / 247) | 0 % (0 / 3,706) |
| **Rules + XGBoost + road map** | **1.7 %** | **90.7 % (224 / 247)** | **92.2 % (3,416 / 3,706)** |

![Detection per attack type](../experiments/results/figures/detection_per_attack.png)

- **10 of 14 attack types are detected at 93–100 %**, mostly within 0–2 s. ML adds only 0.2 points of false alarms.
- The road map solves the self-consistent position attacks: **constantPositionOffset goes from 0 % to 96 %**, positionMirroring from 8 % to 72 %, and Sybil from 0 % to 92 %.
- **timeDelayAttack stays undetected (8 %).** The attacker broadcasts its own true state from ~3 s earlier, so every message is physically and geographically valid. Detecting it would need physical-layer ranging (signal strength or angle of arrival), which VeReMi doesn't contain. This is a stated limitation.

### 2.3 Ablations (for the paper)

| Variant | Attackers detected | Benign falsely alerted |
|---|---|---|
| No road map, 20-message windows (first version) | 72 % → 79 % with ML | 0.4 % |
| Road map learned from training vehicles only | 73 % ± 15 | 5.4 % ± 4.7 |
| **Road map = complete road geometry (main)** | **91 % ± 2** | **1.1 % ± 0.9** |

A complete road map is what makes ML effective. When the map misses roads, legitimate vehicles on those roads look off-road.

### 2.4 Lessons that shaped the protocol (worth a methods paragraph)

- **Threshold selection must respect vehicle correlation.** Each vehicle repeats across 15 scenario files, so ~40 validation vehicles gave thresholds anywhere from 0.1 % to 6.5 % false alarms. Out-of-fold selection over ~300 vehicles fixed it.
- **The deployed model must be the validated one.** Early stopping means the saved booster must be cut at the best iteration; otherwise the deployed scores drift from the validated ones.

## 3. Reproducing the results

```
python -m ids.experiments.train --csv dataset/veremi_ng_train.csv --seeds 5                        # main
python -m ids.experiments.train --csv dataset/veremi_ng_train.csv --seeds 5 --map-source train \
       --out ids/experiments/results/xgb_veremi_trainmap.json --model-dir ids/experiments/results/models/xgb_trainmap   # ablation
python -m ids.experiments.evaluate --csv dataset/veremi_ng_train.csv \
       --senders ids/experiments/results/models/xgb/test_senders.json [--artifacts ids/experiments/results/models/xgb]
python -m ids.experiments.figures
```

All of this runs on a laptop CPU in about 15 minutes, with no Colab needed. Raw results are in `ids/experiments/results/*.json`.

## 4. Next steps (to the deadline)

1. **Live demo with ML.** The model needs a road map of the simulator's road, and the simulator's fields must match VeReMi's distributions. Then the full chain: attack → IDS alert → MA revocation → messages from the revoked certificate flagged.
2. **Safe adaptation:** thresholds adapt only on confirmed-benign traffic; retraining is offline and promoted only if validation doesn't drop.
3. **Paper rewrite** into the system-paper structure, using only these numbers.
4. **If time allows:** a fair ST-GAT retrain on the same features and split, and real Dilithium (liboqs).

## 5. Points to agree on

- Is the **system-paper framing** acceptable, with the rules-vs-ML and map ablations as core results?
- Is the **road-map assumption** acceptable? The RSU knows its road geometry, approximated from an attack-free reference run.
- What does **"adaptive"** mean for the thesis? Proposed: safe threshold and model adaptation.
- **ST-GAT:** retrain, or present as future work?
