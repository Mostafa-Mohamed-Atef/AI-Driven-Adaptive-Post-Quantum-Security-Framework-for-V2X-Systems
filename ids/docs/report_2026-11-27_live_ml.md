# Report — ML in the live system, and the Docker run (2026-11-27)

## 1. Summary

- **The full Docker stack runs**, with all SCMS services, the IDS, the dashboard, two honest vehicles and one attacker. The whole chain works there with ML on: alert → MA revocation → CRL → the IDS flags the revoked certificate.
- **The ML layer now runs live.** The simulator got a realistic road, and a model trained the same way as the VeReMi model, but on simulator traffic, is deployed in `ids/artifacts/`.
- **Live end-to-end results:**
  - **14 of 14 attacks are handled correctly** (with rules only it was 12 of 14).
  - Attackers are revoked about **11 s** after their attack starts, against about 21 s with rules only.
  - **No honest vehicle was alerted in any run.**
- **The VeReMi model transfers** to the simulated road once it is given a road map of that road. With no retraining it revokes 84–86 % of simulator attackers (64 % with rules only), with no false alarms.

## 2. What was built

| Piece | File | What it does |
|---|---|---|
| Realistic road | `vehicles/vehicle.py` | A 2.5 km two-way ring highway (the size of the VeReMi NextGen section), 3 lanes each way, 4 on-ramps. Cars keep their lane, and each lane has one speed, so cars in separate containers never collide. GPS and heading noise and the confidence values cars report are set to match honest VeReMi traffic. |
| Simulator dataset | `ids/experiments/sim_dataset.py` | Writes simulator traffic as a VeReMi-format CSV: the same hour of traffic (430 cars) replayed in 13 scenarios (`normal` + 12 attacks), about 25 % of cars attacking, labels from ground truth. Every message goes through the live message parser, so the CSV is exactly what the IDS sees. The existing training, evaluation and road-map code runs on it unchanged. |
| Deployment | `ids/experiments/deploy.py` | Copies a model into an artifact folder; can rebuild its road map from another dataset's `normal` traffic. |
| Live model | `ids/artifacts/` | `xgb_sim`: trained by `train.py` on the simulator CSV, same protocol as VeReMi (vehicle split, out-of-fold threshold at 1 % vehicle false-alarm rate, 5 splits). |
| End-to-end test | `ids/experiments/e2e_revocation.py` | New `--artifacts` option (ML in local mode); attack start found correctly when the ground-truth log spans several runs. |

## 3. Results on simulator traffic (offline, VeReMi-style evaluation)

**All cars** (4,282 honest and 1,635 attacker identities, 12 attack scenarios):

| Detector | Attackers alerted | Attackers revoked | Honest alerted | Honest revoked |
|---|---|---|---|---|
| Physics rules only | 97.8 % | 63.7 % | 0 % | 0 |
| Rules + **VeReMi model** with the simulator road map (no retraining) | 98.6 % | **85.6 %** | 0 % | 0 |

**Held-out cars only** (860 honest and 396 attacker identities that `xgb_sim` never saw):

| Detector | Attackers alerted | Attackers revoked | Honest alerted | Honest revoked |
|---|---|---|---|---|
| Rules + VeReMi model with the simulator road map | 97.5 % | 83.8 % | 0 % | 0 |
| Rules + **simulator-trained model** (`xgb_sim`) | **100 %** | **99.5 %** | 0.1 % (1 car) | 0 |

**`xgb_sim` training** (5 vehicle splits):
- **Vehicle level:** detection 100 %, false alarms 0.6 ± 0.6 %.
- **Message level:** F1 0.983, AUC 0.990.
- **Most important features:** kinematic error, lane-direction deviation from the road map, and acceleration consistency.

**What this shows:**
1. **The road map is what makes ML work on a new road.** The VeReMi model was never trained on the simulator, yet with the simulated road's map it raises revocations from 64 % to 86 %. The biggest gains are on the attacks physics cannot stop: `constPosOffset` goes from 0 to 108 of 109 revoked, and `suddenStop` from 2 to 97 of 109.
2. **Training on the deployment road is best,** so `xgb_sim` is the live model.
   - **Caveat:** it is trained and tested on the same simulator, which is easier than VeReMi. The paper's headline detection numbers stay on VeReMi.
   - The simulator results show deployability and transfer.
3. **`timeDelay` is revoked only by the simulator-trained model:** 28 of 28, against 0 for the others.

## 4. Live end-to-end results (simulator, rules + ML)

Times are seconds after the attacker's first malicious message. Full table: `ids/experiments/results/e2e/summary.md`.

| Attack | First alert | Revoked | Revoked certificate flagged | Rules only: revoked |
|---|---|---|---|---|
| sybil | 0.0 | 0.3 | 9.4 | 1.3 |
| randomPosOffset | 0.0 | 10.2 | 19.5 | 21.2 |
| randomSpeedOffset | 0.0 | 10.3 | 19.3 | 24.1 |
| constPosOffset | 0.0 | 11.0 | 19.0 | **never** |
| suddenStop | 0.0 | 11.0 | 19.5 | **never** |
| zeroSpeed | 0.0 | 11.0 | 20.1 | 22.5 |
| timeDelay | 0.0 | 11.1 | 20.1 | 21.3 |
| constSpeedOffset | 0.0 | 11.2 | 20.3 | 21.0 |
| accelMultiplication | 0.0 | 11.2 | 20.1 | 29.1 |
| dos | 0.0 | 11.3 | 20.2 | 20.3 |
| feignedBraking | 0.0 | 11.4 | 19.4 | 21.1 |
| reversedHeading | 1.0 | 12.5 | 20.4 | 23.3 |
| replay | 20.0 | 31.3 | 39.3 | 41.1 |
| tamper (forged) | 0.1 | not revoked (correct) | — | not revoked |

**Notes:**
- **Revocation speed.** Every revocation with ML uses the MA's "two independent layers" rule (ML + physics), which is why it is about twice as fast as rules only.
- **The remaining delay** before the revoked certificate is flagged is mostly the IDS's 10 s CRL refresh. Shortening `CRL_REFRESH_S` would shorten it.
- **Correction (2026-12-24): replay is not slow.** The 20 s in the replay row was a measurement error: the clock started at the replayed message's original timestamp. Measured from the first replayed transmission, the alert comes at 0.0 s and revocation at 10.1–10.4 s (`results/e2e/replay_published_fixed*.json`).
- **The rules-only column was measured before the ring road was added** (straight-road simulator).

**Docker, full stack with ML** (`suddenStop`, the attack physics cannot stop):
- alert at 0.0 s, revoked at 11.6 s, revoked certificate flagged at 12.1 s;
- no honest vehicle alerted.

## 5. Bugs found and fixed along the way

- **Catch-up burst after a container stall** (`vehicles/vehicle.py`). After a short stall at Docker startup, a vehicle sent two beacons 0.03 s apart, and the honest vehicle got a false alert. Vehicles now skip missed beacons instead; real on-board units do the same.
- **Simulator dataset labels.** A Sybil attacker's own real messages, sent alongside its ghosts, were labelled honest, so the attacker was counted as an honest car with a "false alarm". Labels are now vehicle-level ground truth: everything an attacker sends during its attack is labelled as an attack.
- **The service ignored a changed artifact folder** (`ids/service.py`). It used the artifact path captured at import time. This only showed up once a real model was in `ids/artifacts/`, where it broke a test.
- **Wrong attack-start times against Docker** (`e2e_revocation.py`). The ground-truth log is appended across runs, and the script used an attack from a previous run. Fixed.
- **Wrong "trained on" label** (`train.py`). The manifest always said "VeReMi"; it now names the actual CSV.

## 6. Notes and limits

- **Replay is not in the offline simulator dataset.** Replayed copies are exact duplicates, which the VeReMi dedupe step removes. Replay is covered by the live test, where the IDS detects it.
- **Memory:** training with 5 workers while Docker and two evaluations run exhausted the 16 GB of RAM. Use `--workers 2`.
- **The roadside unit** (`infrastructure/rse.py`) still listens on the wrong port. It is not needed for the demo, but it could act as a second independent reporter.
- **Tests:** 87/87 pass. Nothing is committed.

## 7. Running the demo

```powershell
$env:ATTACK="suddenStop"; $env:ATTACK_START="30"
docker compose --profile attack up -d root-ca intermediate-ca pca linkage-auth-1 linkage-auth-2 ra ma ids-service vehicle-1 vehicle-2 vehicle-attacker rse-1 dashboard
.\myenv\Scripts\python.exe -m ids.experiments.e2e_revocation --attacker 9 --attack suddenStop --tag _docker_ml
```

The dashboard is at http://localhost:9001. `ids/artifacts/` is mounted into the IDS container; `/health` reports `ml_enabled: true`.
