# Report — safe self-adjusting IDS (2026-11-27)

## 1. Summary

The IDS now adapts its ML layer at run time, under explicit safety rules. Code: `ids/adaptation/`. Experiments ran on simulator traffic in simulated time, 90 minutes per run, about 640 vehicles, of which 5 % are attackers. Main results:

| | Static IDS | Adaptive IDS |
|---|---|---|
| Honest vehicles revoked after sensors degrade (clean-sensor model, moderate drift) | 270 of 418 | **57** |
| Honest vehicles revoked after sensors degrade (robust model, severe drift) | 87 of 418 | **13** |
| Attackers revoked in the same runs | 31/33 and 30/33 | 29/33 and 29/33 |
| Threshold pushed up by attackers only the ML layer can see (5 / 10 / 20 % of vehicles) | — | **never moved**; all such attackers still revoked |
| Candidate model promoted from shadow during drift | — | gate passed; afterwards 0 of 340 honest vehicles alerted, 22 of 25 attackers revoked |

Drift is detected **11.7 s** after the sensors degrade.

Two findings matter as much as the mechanism:

- **Robust training matters more than run-time adaptation.** A model trained with each simulated car's sensor noise drawn at random (1–4× nominal) has 0 % false alarms under the drift that breaks the clean-sensor model (85 % of honest cars alerted). It loses about 1 point of attacker revocation on clean data. It is now the live model (`ids/artifacts/`, `xgb_sim_robust`).
- **Adaptation is the safety net for drift beyond the training range.** It cuts honest revocations by 80–85 %. It cannot raise detection, and it cannot fully replace retraining: that is what the shadow promotion is for.

## 2. What adapts, and the safety rules

Only the ML layer (L2) adapts. The physics checks (L1), the evidence fusion (L3) and the MA's revocation policy never change.

| Mechanism | What it does | Safety rule |
|---|---|---|
| **Drift monitor** | Every 30 s it compares 7 window features of recent benign-looking traffic with the reference profile, using PSI (population stability index). It reports `stable` / `warning` (≥ 0.10) / `drift` (≥ 0.25). | Reporting only. It needs ≥ 30 vehicles; below that the status is "unknown". |
| **Bounded threshold** | It compares the 90th percentile of benign-looking ML scores with the reference (logit units). If honest traffic now scores higher, the threshold moves up by that shift. | Hard bounds of −0.5 / +2.0 logit around the trained threshold. Steps of at most 0.25 logit per 30 s. The shift is the median of the last 5 updates, with a 0.5 dead band (no oscillation). All changes are logged. |
| **Who it learns from** | Only vehicles with no physics/crypto evidence for 60 s and no corroborated alert ever. Each vehicle contributes only its 10 latest scores. Vehicles the model flags on most messages are left out. | No single vehicle or small group can move the statistic; attackers flagged by ML are excluded. |
| **Freeze** | No learning while ≥ 15 % of recent vehicles have corroborated alerts (an attack is under way). | — |
| **ML fallback** | Triggers under confirmed drift when ≥ 30 % of recent unaccused vehicles were flagged by ML at all (normally about 1 %). ML evidence drops to WEAK: it can only add to physics evidence, never alert or revoke alone. | Full weight returns after 4 calm updates. 30 % is far above any plausible attack wave. |
| **Shadow model** | A candidate model (`SHADOW_DIR`) scores the same live windows but produces no evidence. On request (`POST /api/ids/adaptation/promote`) it replaces the active model only if the gate passes. | Gate: ≥ 2,000 messages scored; it flags no more benign-looking messages than 1.2× the active model; it keeps ≥ 95 % of the active model's flag rate on vehicles with corroborated alerts; it uses the same road map. `rollback` restores the previous model; `reset` restores the trained threshold and full ML weight. |

**Reference profile** (`adaptation_ref.json`, built by `deploy.py --reference-csv`): benign traffic is replayed through the same sampling code the live monitor uses. Live and reference statistics are therefore computed identically. A first version built the reference from all messages; it showed a false +0.5 shift on nominal traffic and moved the threshold for no reason.

## 3. Experiments

`python -m ids.experiments.adaptation_eval` runs the live pipeline on simulator traffic in simulated time:
- 90 minutes per run; vehicles enter on average every 8 s and stay 20–90 s;
- 5 % of vehicles run a random attack;
- after 30 minutes, the sensors degrade.

Vehicles are counted in the phase that contains their whole trip. Revocations replay the alerts through the MA policy.

**Drift scenarios** (after the sensors degrade):

| Model, drift level | IDS | Honest alerted | Honest revoked | Attackers revoked | Drift detected | Fallback |
|---|---|---|---|---|---|---|
| Clean-sensor model, moderate (GPS 0.1 → 0.2 m, heading 2.5 → 3.5°) | static | 85.2 % | 270 / 418 | 31 / 33 | — | — |
| | **adaptive** | 46.2 % | **57 / 418** | 29 / 33 | 11.7 s | 72 s |
| Robust model, moderate | static | 0.0 % | 0 | 29 / 33 | — | — |
| | adaptive | 0.0 % | 0 | 29 / 33 | 11.7 s | not needed |
| Robust model, severe (GPS 0.6 m, heading 10°, speed 0.3 m/s: beyond training) | static | 40.4 % | 87 / 418 | 30 / 33 | — | — |
| | **adaptive** | 14.6 % | **13 / 418** | 29 / 33 | 11.7 s | 343 s |

**Poisoning** (5 / 10 / 20 % of vehicles run attacks only the ML layer sees, `constPosOffset` or `suddenStop`, with nominal sensors):
- the threshold was **never changed**, and the fallback never triggered;
- every one of these attackers was revoked (19/19, 35/35, 65/66 with the robust model);
- the results are identical to the static IDS.

**Shadow promotion** (clean-sensor model active, robust model in shadow, moderate drift, promotion requested 10 minutes into the drift):
- the gate passed after 17,825 messages scored in shadow;
- benign-looking flag rate: active 12.2 %, candidate 0.006 %;
- flag rate on corroborated attackers: active 97.4 %, candidate 94.2 % (≥ 95 % of the active rate);
- after promotion: 0 of 340 honest vehicles alerted, 22 of 25 attackers revoked.

**Model robustness** (offline, held-out vehicles):

| Model | Clean-sensor data: honest alerted / revoked | Clean-sensor data: attackers revoked | Noisy-sensor data: honest alerted / revoked | Noisy-sensor data: attackers revoked |
|---|---|---|---|---|
| `xgb_sim` (clean-sensor training) | 0.1 % / 0 | 99.5 % | 80.2 % / 652 of 932 | 100 % |
| `xgb_sim_robust` (randomised sensors) | 0 % / 0 | 98.2 % | 1.4 % / 0 | 98.1 % |

**Figure:** `ids/experiments/results/adaptation/adaptation_timeline.png` shows the threshold, the drift periods and the fallback over time.

## 4. Docker, and two problems found there

**Problem 1: the clean-sensor model falsely revoked honest cars in long runs.** The previous live model ran in Docker for about 2 hours. Honest vehicles 1 and 2 got ML-only alerts after about 6.5 minutes of driving and were revoked under the MA's "3 reports" rule. The earlier end-to-end checks watched for only 150 s, so they missed it. An offline replay of the same three cars for 30 simulated minutes reproduces it:
- **Old model (`xgb_sim`):** scattered false flags; vehicle 2 got 20 in minute 6.
- **Robust model:** zero flags.

Training trips last 20–90 s; a car circling for many minutes, with sensor noise slightly off the training distribution, is outside what the old model saw.

**Problem 2: evidence followed a vehicle to its new certificate (bug, fixed).** After a restart, a vehicle sent with a new pseudonym certificate while evidence about its old, revoked certificate was still in the 10 s window. The next alert carried the *new* certificate with "revoked certificate" evidence, and the MA revoked the new one too. Fixed in `ids/layers/l3_fusion.py`: when a sender's certificate changes, its evidence window and cooldown start afresh. There is a regression test. This matters beyond restarts, because real vehicles change pseudonym certificates regularly.

**Clean Docker run with the robust model** (all containers recreated; `suddenStop` attacker):
- alert at 0.0 s, revoked at 11.0 s, revoked certificate flagged at 13.2 s;
- **0 alerts for honest vehicles 1 and 2 over about 13 minutes**; the CRL holds only the attacker;
- adaptation status: `insufficient_data` (3 vehicles), as designed.

## 5. Limits

1. **Adaptation trades a little detection for far fewer false revocations:** 29 against 30–31 of 33 attackers revoked under drift. It never raises detection.
2. **Under fallback, ML-only attacks lose their ML-only path.** `constPosOffset` and `suddenStop` need physics corroboration while the fallback is on. This is deliberate: when the model is out of its depth, its alerts are not trusted alone.
3. **Small deployments do not adapt.** With fewer than 30 recent vehicles (the 3-vehicle Docker demo) the state is `insufficient_data` and nothing changes. That is safe, but the demo cannot show adaptation live; the experiment shows it.
4. **A brief false drift alarm** appears at minutes 5–7 of each run, while the simulation fills with traffic. Drift alarms only report; no action followed.
5. **Shadow promotion requires the same road map** as the active model. A model with a different map is deployed offline.
6. **Freeze and fallback thresholds** (15 %, 30 %) are design choices, not tuned on attack data. An attacker controlling more than 30 % of vehicles *and* causing feature drift could trigger the fallback. That is outside the threat model, and it would still only reduce ML authority, not stop detection.

## 6. Files

| File | Content |
|---|---|
| `ids/adaptation/reference.py` | reference profile, PSI, built from the live sampling |
| `ids/adaptation/manager.py` | drift monitor, bounded threshold, freeze, fallback, promote / rollback / reset |
| `ids/adaptation/shadow.py` | shadow scoring and promotion gate |
| `ids/service.py` | pipeline integration; `/api/ids/adaptation`, `/promote`, `/rollback`, `/reset` (token-protected) |
| `ids/config.py` | `ADAPT_*`, `DRIFT_*`, `SHADOW_*` settings |
| `vehicles/vehicle.py` | per-vehicle `noise_scale` (sensor quality) |
| `ids/experiments/sim_dataset.py` | `--noise-range` (randomised sensor noise) |
| `ids/experiments/deploy.py` | `--reference-csv` |
| `ids/experiments/adaptation_eval.py`, `adaptation_figures.py` | experiments and figure; results in `results/adaptation/` |
| `ids/layers/l3_fusion.py` | evidence reset on certificate change |
| `ids/tests/test_adaptation.py`, `test_service_api.py`, `test_pipeline.py` | 16 new tests (bounds, rate limit, freeze, poisoning, fallback and recovery, gate, promotion, rollback, endpoints, certificate change) |

103/103 tests pass. Nothing is committed.
