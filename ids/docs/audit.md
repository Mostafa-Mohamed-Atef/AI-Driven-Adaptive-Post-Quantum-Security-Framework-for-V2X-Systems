# IDS Layer — Issues, Fixes, and Improvements

Audit of the runtime IDS (`ids/` service, detectors, models, training code) as of 2026-10-28.

> **Status 2026-11-06 (branch `ids-rebuild`):** the runtime code audited below has been **removed and rebuilt** (see `CLAUDE.md` → IDS architecture). Resolved by the rebuild: #1–5, #7–9, #12–14, #16, #18–28, #30–32. Still open: #6 (MA side of the revocation flow — Week 2), #10/#15 (safe adaptation — Week 3), #11 (Sybil: the rules catch simulated ghosts, VeReMi `trafficCongestionSybil` needs the ML layer), #17 (training pipeline — Week 3, the feature side is done), #29 (training practices — Week 3).
> The section **N — ST-GAT notebook** at the end was added on 2026-11-06 and affects Paper 2's results.

## TL;DR

The service starts and processes messages, but **the AI layer does nothing useful in practice** and the rule-based layers produce false positives on all benign traffic:

1. The saved models and scaler expect **10 features**; the preprocessor produces **15**. Every CNN/LSTM call fails and the error is logged at DEBUG level, so the score is 0 and the AI never alerts — while `/health` reports `models_trained: true`.
2. The FDI detector reads speed as km/h and heading as degrees, but the preprocessor gives it m/s and radians. **Every benign CAM triggers a critical FDI alert**, which is auto-reported to the MA, and the MA revokes the vehicle's certificate.
3. When the MA can't be reached, **each message blocks for up to 3 s** on a CRL refresh (measured: 2.7 s/message in the latency test; target is 10 ms).
4. Synthetic training crashes (`ValueError: could not broadcast (10,) into (15,)`), so the "auto-train on startup" fallback never works.

### Test suite result (`PYTHONPATH=. python ids/notebooks/test_ids.py`)

```
Ran 23 tests in 357.772s
FAILED (failures=6, errors=1)
  ERROR test_lstm_dataset_shapes        ValueError: could not broadcast input array from shape (10,) into shape (15,)
  FAIL  test_parse_nested_message       (15,) != (10,)
  FAIL  test_feature_vector_dimension   (15,) != (10,)
  FAIL  test_vehicle_sequence           (20, 15) != (20, 10)
  FAIL  test_cnn_dataset_shapes         15 != 10
  FAIL  test_clamp_out_of_range         200.0 not <= 90.0   (latitude is never validated)
  FAIL  test_pipeline_latency_under_10ms 2709.6 ms not < 50  (blocking CRL refresh)
```

Severity scale: **P0** breaks detection or causes wrong revocations · **P1** a serious correctness or security flaw · **P2** a quality, performance, or maintainability issue.

---

## P0 — Broken end to end

### 1. Feature contract mismatch between training, saved models, and runtime
- **Where:** [preprocessing/bsm_preprocessor.py:214-232](preprocessing/bsm_preprocessor.py#L214-L232), [data/generate_training_data.py:133-165](data/generate_training_data.py#L133-L165), [config.py](config.py) `BSM_FEATURE_DIM = 15`, `models/saved/*`
- **Problem:** There are three different feature definitions:
  | | Dims | Layout |
  |---|---|---|
  | Saved `cnn_model.keras` / `lstm_model.keras` / `feature_scaler.pkl` | **10** | synthetic: `lat, lon, speed(km/h), heading(deg), acc, msg_freq, gap, pos_delta, spd_cons, hed_cons` |
  | Runtime preprocessor | **15** | `lon, lat, speed(m/s), heading(rad), acl, gap, kin_err, spd_err, hed_err, acl_err, <same 4 again>, density` |
  | Synthetic generator | 15 allocated, only **10 filled** | the 10-dim synthetic layout + 5 zero columns |

  At runtime, `scaler.transform` fails because it expects 10 features and gets 15, so the preprocessor silently switches to its online fallback normalization. Then `model.predict` fails because the input shape is wrong, the exception is caught and logged at DEBUG ([detection/anomaly_detector.py:78-88](detection/anomaly_detector.py#L78-L88), [models/cnn_model.py:158](models/cnn_model.py#L158)), and the score comes back as 0.0.
- **Fix:**
  1. Create one module, `ids/core/features.py`, that defines `FEATURE_NAMES` (ordered list), units, and `extract(history, msg) -> np.ndarray`. The preprocessor, the synthetic generator, and the dataset loader must all build features **only** through it.
  2. Save a `model_manifest.json` next to the models: `{feature_names, feature_dim, window, scaler_sha, trained_on, created}`.
  3. In `ModelTrainer.load_pretrained()`, check `model.input_shape[-1] == len(FEATURE_NAMES)` and `scaler.n_features_in_`. If either doesn't match, **refuse to load and log an ERROR**, and set `models_trained=False`.
  4. Raise the log level of predict failures from DEBUG to WARNING (rate-limited), and count them in `stats["model_errors"]`.
  5. Retrain and replace the files in `models/saved/`.

### 2. FDI physics check uses the wrong units, so every benign CAM gets a critical alert
- **Where:** [detection/fdi_detector.py:125-138](detection/fdi_detector.py#L125-L138)
- **Problem:** `raw_data` holds speed in **m/s** and heading in **radians**, set by the preprocessor and matching what `vehicle.py` sends. The FDI check does `prev["speed"] / 3.6` and `math.radians(prev["heading"])`. It also uses a compass convention (`dx = sin(h)`), while the vehicle and preprocessor use a math convention (`dx = cos(h)`). Example: a vehicle at 27 m/s that sends a CAM every 2 s has an "inferred speed" of 97 km/h against a "reported" 27 → speed_error = 70 > 30. That gives fdi_score = 1.0 → **critical**, which is then reported to the MA and the certificate is revoked.
  DENMs make it worse: they have no speed/heading, so the parser defaults them to 0.
- **Fix:** Work in SI units everywhere (m/s, rad, metres). Delete the `/3.6` and `math.radians` calls, and convert the error to km/h only for display. Pick **one** heading convention, documented in `features.py`, and use it in the vehicle, the preprocessor, and FDI. Skip kinematic checks for messages that don't carry kinematics (DENM), and keep CAM and DENM in separate history streams.

### 3. A blocking CRL refresh on the hot path, retried on every message when the MA is down
- **Where:** [detection/signature_detector.py:110-113](detection/signature_detector.py#L110-L113), [detection/signature_detector.py:93-106](detection/signature_detector.py#L93-L106)
- **Problem:** `_check_crl` calls `requests.get(..., timeout=3)` inline. If the call fails, `_crl_last_refresh` is never updated, so **every following message** retries it and blocks (2.7 s/msg measured).
- **Fix:** Move the CRL refresh to a background thread (or Redis pub/sub from the MA) that swaps in a new dict atomically. Set `_crl_last_refresh` even on failure, with exponential backoff. The hot path should only read the in-memory set.

### 4. The CRL check can never match
- **Where:** [preprocessing/bsm_preprocessor.py:135-145](preprocessing/bsm_preprocessor.py#L135-L145), [detection/signature_detector.py:115](detection/signature_detector.py#L115)
- **Problem:** `_parse_message` drops `certificate_id`, so `raw.get("certificate_id")` is always `""`. Vehicles don't send a certificate ID either. On top of that, the MA revokes a made-up `cert_{vehicle_id}`.
- **Fix:** Have vehicles include their pseudonym certificate ID (from the PCA) in every message, and keep it through `_parse_message`. The IDS should report the real certificate ID to the MA, not a synthesized one.

### 5. Synthetic training crashes
- **Where:** [data/generate_training_data.py:198-205](data/generate_training_data.py#L198-L205) (and `_fdi_sequence`)
- **Problem:** Each step writes a 10-element list into a 15-wide row → `ValueError`. Because of this, `_train_models()` at startup and `/api/ids/train` both die in a background thread without any visible error.
- **Fix:** Generate raw trajectories (lat, lon, speed, heading, acc, t) and pass them through `features.extract` (issue 1). Don't hand-write feature columns. Wrap the training thread in a try/except that logs the error and records `stats["training_error"]`.

### 6. A self-reinforcing loop: false positives revoke certificates and train the model to agree
- **Where:** [ids_service.py:121-129](ids_service.py#L121-L129), [ids_service.py:142-157](ids_service.py#L142-L157), `scms/misbehavior_authority.py` `/report_misbehavior` and `/ids_alert`
- **Problem:** Every `high`/`critical` alert is POSTed to `/report_misbehavior`, which **revokes immediately with no review**. MA `/ids_alert` labels **every** high/medium alert as a confirmed attack (`label=1`) and calls `/api/ids/adapt`. The model is then fine-tuned to agree with its own false positives. Together with issue 2, this means benign vehicles get revoked.
- **Fix:** Send alerts to `/ids_alert` (evidence), not `/report_misbehavior` (verdict). Have the MA collect evidence per pseudonym, and revoke only after N independent detector types or reporters agree within a time window. Fine-tune only on labels that come from an independent source (ground truth in simulation, or a human/RSU confirmation), never on the IDS's own alerts.

---

## P1 — Correctness and security flaws

### 7. Replay heuristic fires on all unsigned messages
[preprocessing/bsm_preprocessor.py:278](preprocessing/bsm_preprocessor.py#L278) — the check `cleaned["signature"] == history[-2]["signature"]` is true when both are `""`. **Fix:** require `cleaned["signature"]` to be non-empty. Also delete the duplicate hint-based alerts at [detection/signature_detector.py:78-89](detection/signature_detector.py#L78-L89): `_check_replay` and `_check_rate` already cover them, so every event is currently reported twice.

### 8. Clamping hides attacks and coordinates are never validated
[preprocessing/bsm_preprocessor.py:150-154](preprocessing/bsm_preprocessor.py#L150-L154) — a claimed speed of 300 m/s is silently clamped to 80, which hides the exact anomaly FDI should catch. Lat/lon are never validated (the test shows that 200° is accepted). **Fix:** before clamping, emit a deterministic `implausible_value` alert, and pass an `out_of_range` flag into the features. Reject lat ∉ [-90, 90], lon ∉ [-180, 180].

### 9. Guessing units from magnitude
[preprocessing/bsm_preprocessor.py:124-133](preprocessing/bsm_preprocessor.py#L124-L133) — "speed > 80 → km/h" and "|heading| > 2π → degrees" are wrong for many real values (60 km/h stays as 60 m/s; 5° is read as 5 rad). After that, a heading in (π, 2π] is **clamped** to π instead of wrapped. **Fix:** define the message schema with fixed units (validate it with pydantic). Wrap heading with `math.atan2(sin h, cos h)`; never clamp it.

### 10. The adaptive threshold can be steered by an attacker
[detection/anomaly_detector.py:162-187](detection/anomaly_detector.py#L162-L187) — the threshold aims for a 5 % alert rate whatever the ground truth. With clean traffic it drifts down to 0.20 (more false positives). Under a flooding attack it rises to 0.85, so an attacker can **raise the threshold by generating anomalies** and then slip real attacks through. **Fix:** fix the operating threshold from validation data (as ST-GAT does: 0.687). If adaptation is kept, only adapt from benign-labelled traffic, and cap how far it can move per hour.

### 11. Sybil detector compares values in the wrong units and flags normal platoons
[detection/sybil_detector.py:139-150](detection/sybil_detector.py#L139-L150)
- `spatial_std` is computed on **standardized** features but compared with `SYBIL_MAX_SPATIAL_DEVIATION = 50.0` "metres". The condition is always true, so only "coordination" decides.
- Legitimate traffic such as highway platoons and traffic jams has similar speed/heading by nature, so it gets flagged as Sybil.
- The scaler is fitted once on the first 10 messages and never refreshed ([:105-107](detection/sybil_detector.py#L105-L107)).
- Heading wraps around at ±π, but it is clustered as a linear value.
- One vehicle's repeated messages count as cluster members.
- **Fix:** Use real Sybil evidence instead of "similar motion": several IDs whose positions overlap physically (closer than a car length) at the same time; IDs that appear and disappear together; identical positioning noise; one radio source sending many IDs (RSSI/AoA at the RSU, if simulated); and pseudonym linkage data from the LAs. Cluster on one entry per vehicle (its latest state) in metres, and use sin/cos for heading.

### 12. Sybil and FDI state depend on timestamps the sender controls
[detection/sybil_detector.py:67-71](detection/sybil_detector.py#L67-L71), [detection/signature_detector.py:158-172](detection/signature_detector.py#L158-L172), [preprocessing/bsm_preprocessor.py:234-250](preprocessing/bsm_preprocessor.py#L234-L250) — window pruning, rate limiting, and spatial-density bins all use the claimed `timestamp`. A future timestamp never gets pruned. A far-future timestamp makes `_register_position` evict every real density bin. A sender can also dodge the rate limit by spacing out its claimed timestamps. **Fix:** use the **receive time** (`time.monotonic()`) for windows and rates. Use the claimed timestamp only as a feature (claimed vs received skew is itself a strong replay/delay signal: VeReMi's timeDelayAttack is exactly the weakest class in ST-GAT). Reject messages too far in the future.

### 13. Unauthenticated control endpoints
[ids_service.py:226-273](ids_service.py#L226-L273) — anyone who can reach port 5010 can call `/api/ids/adapt` (poison the model by labelling their own attacks as 0), `/api/ids/train` (start unlimited concurrent training threads), `/api/ids/alerts/clear` (wipe evidence), and `/api/ids/detect` (inject messages). **Fix:** use a shared-secret or mTLS token between MA↔IDS and dashboard↔IDS; a lock so only one training run happens at a time; and rate limits on `/detect`.

### 14. Not thread-safe
The UDP thread, Flask request threads (`/detect`), and the training thread all change the same detectors/preprocessor state, and `alerts` is reassigned under `global` ([ids_service.py:139-140](ids_service.py#L139-L140)). Keras models are swapped while predictions are running. **Fix:** feed messages into one `queue.Queue` that a single worker processes. Guard `alerts`/`stats` with a lock (or use `collections.deque(maxlen=MAX_ALERTS)`). Swap models only between messages.

### 15. Online fine-tuning damages the models and is lost on restart
[models/trainer.py:166-209](models/trainer.py#L166-L209) — the LSTM is trained on **one feature vector repeated 20 times**, which looks nothing like a real input sequence. Single-sample `train_on_batch` with no replay buffer leads to catastrophic forgetting and makes poisoning easy. The optimizer LR is permanently overwritten. Fine-tuned weights are never saved. **Fix:** cache the actual 20-step window per alert; collect labelled samples into a buffer; and periodically fine-tune in batches with mixed old data on a **copy** of the model, then promote it only if its validation F1 doesn't drop.

### 16. FDI's LSTM check duplicates the anomaly detector
[detection/fdi_detector.py:174-211](detection/fdi_detector.py#L174-L211) runs the **same** LSTM on the **same** window as [detection/anomaly_detector.py:84-86](detection/anomaly_detector.py#L84-L86), with a hard-coded 0.65 threshold. One anomaly therefore produces two alerts and runs inference twice. **Fix:** remove `_lstm_check` from FDI; FDI should stay physics-only. Or move fusion into one decision step (see the improvements section).

### 17. The dataset loader leaks data and loses meaning
[data/dataset_loader.py:117-131](data/dataset_loader.py#L117-L131), [:242-265](data/dataset_loader.py#L242-L265), [:267-292](data/dataset_loader.py#L267-L292)
- "Auto-detect numeric columns, then truncate/pad to 15" gives features with no fixed meaning that never match the runtime preprocessor. `rcvTime`, `sendTime`, `messageID`, and `senderPseudo` can end up as features, and these leak the label in VeReMi.
- The scaler is fitted **before** the train/test split.
- The split is a random row split. Use a **vehicle-ID split** instead, as the ST-GAT README stresses.
- `build_lstm_sequences` runs on a `vstack` of the already-shuffled train+test rows, so windows mix vehicles and timesteps, and test windows contain training rows.
- `VEREMI_COLUMNS` maps `spd_y → heading`, which is wrong.
- **Fix:** sort by `(sender, rcvTime)`, compute features with `features.extract` per sender, split by sender ID, fit the scaler on train only, and build windows per sender.

### 18. Attack counters and alert IDs
- `stats["attacks_detected"]` has the key `"fdi"`, but alerts use `"false_data_injection"`, so FDI is never counted ([ids_service.py:60-61](ids_service.py#L60-L61), [:120-122](ids_service.py#L120-L122)).
- Sybil alerts set `vehicle_id = "1, 2, 3"`, which the MA then turns into `cert_1, 2, 3`.
- `/api/ids/detect` returns `alerts[-5:]` (the global tail), not the alerts for the submitted message.
- **Fix:** use one `AttackType` enum; give each alert a `uuid`; return `run_detection_pipeline`'s own list; report Sybil members one by one.

---

## P2 — Performance, quality, maintainability

| # | Issue | Where | Fix |
|---|---|---|---|
| 19 | `model.predict()` per message costs about 20–60 ms in Keras overhead; it runs up to 3× per message (CNN, LSTM, FDI-LSTM) | [models/cnn_model.py:151](models/cnn_model.py#L151), [models/lstm_model.py:151](models/lstm_model.py#L151) | Use `model(X, training=False)` or a `tf.function`; better, export to **TFLite**/ONNX Runtime; micro-batch messages that arrive in the same 10 ms |
| 20 | K-Means (n_init=3) is refitted on **every** message | [detection/sybil_detector.py:78](detection/sybil_detector.py#L78) | Run it on a timer (e.g. every 1 s) over the latest state per vehicle |
| 21 | MA reporting is a synchronous HTTP call (2 s timeout) in the UDP loop, with no de-duplication | [ids_service.py:142-157](ids_service.py#L142-L157) | Use an async reporter thread with a queue and per-vehicle cool-down |
| 22 | Per-vehicle dicts grow without limit (preprocessor history, rate tracker, scores, last_features, trajectories, flagged groups). Random IDs from a Sybil/DoS attacker = memory exhaustion | all detectors | Use one TTL-based `VehicleState` store (e.g. `cachetools.TTLCache`), or Redis, which is already in compose and unused |
| 23 | `list.pop(0)` and `min()` eviction over 10 k entries on every message | [detection/signature_detector.py:150-154](detection/signature_detector.py#L150-L154), many `pop(0)` | `collections.deque(maxlen=…)`, `OrderedDict.popitem(last=False)` |
| 24 | Features 10–13 duplicate 6–9 ("for model compatibility") | [preprocessing/bsm_preprocessor.py:227-230](preprocessing/bsm_preprocessor.py#L227-L230) | Remove them as part of the feature-contract change; replace with useful features (claimed-vs-receive time skew, beacon interval jitter, neighbour-relative position error) |
| 25 | Absolute lat/lon used as model inputs, so the model learns *where*, not *how*, and won't generalise to new roads (VeReMi uses local metres; the simulator uses degrees near Augsburg) | preprocessor, generator | Use only relative/kinematic features; if position is needed, use deltas in metres |
| 26 | The online-normalization fallback silently changes the scale as it learns, and accepts attack traffic into its statistics | [preprocessing/bsm_preprocessor.py:258-272](preprocessing/bsm_preprocessor.py#L258-L272) | Remove it: no scaler → no ML scoring (fail closed and log loudly) |
| 27 | Spatial grid doesn't apply cos(lat) to longitude | [preprocessing/bsm_preprocessor.py:236](preprocessing/bsm_preprocessor.py#L236) | Project to local ENU metres once and reuse |
| 28 | The "signature detector" never verifies signatures; any sender can claim any `vehicle_id` | [detection/signature_detector.py](detection/signature_detector.py) | Verify the ECDSA signature against the pseudonym cert (and the PQC signature once it's real); alert on `invalid_signature` |
| 29 | Keras `validation_split` takes the *last* 20 % before shuffling, and there's no early stopping, no class weights, and a fixed 0.5 evaluation threshold | [models/cnn_model.py:107-113](models/cnn_model.py#L107-L113), [metrics/evaluator.py](metrics/evaluator.py) | Pass explicit `validation_data`; use `EarlyStopping(restore_best_weights=True)`; tune the threshold on validation; report MCC and per-attack recall |
| 30 | `CNNModel(model_path=…)` checks `os.path.exists(path)` without the `.keras` suffix, so it never loads; `predict_anomaly_score` returns `None` with no backend | [models/cnn_model.py:50](models/cnn_model.py#L50), [models/lstm_model.py:243](models/lstm_model.py#L243) | Check the right path; always return a float |
| 31 | Tests are out of date (10-dim), live in `notebooks/`, need `PYTHONPATH`, and hit the network (takes 6 min) | [notebooks/test_ids.py](notebooks/test_ids.py) | Move them to `ids/tests/`, run with `pytest`, mock `requests`, and derive dims from `FEATURE_NAMES`; add a **train↔serve contract test** (the same raw trajectory through the generator and the preprocessor must give identical vectors) |
| 32 | `ids/requirements.txt` has no `redis` and no pinned versions; `tensorflow-cpu>=2.13` with Python 3.9 pulls Keras 3 unpredictably | [requirements.txt](requirements.txt) | Pin exact versions to match the env the models were saved with |

---

## Improvements (after the fixes above)

1. **Deploy the real model.** ST-GAT (F1 0.991 on VeReMi NextGen) exists only in the notebook, while the service runs a weaker CNN/LSTM trained on synthetic data. Export ST-GAT (SavedModel → TFLite), port its feature engineering into `ids/core/features.py`, and serve it behind the same `predict_anomaly_score` interface. Keep CNN/LSTM only as lightweight fallbacks.
2. **Close the sim-to-real gap.** Make `vehicles/vehicle.py` send at 10 Hz in VeReMi-like units, and add an attacker mode (`--attack constPos|randomSpeed|delay|sybil|…`) that mirrors VeReMi's 14 attack types. That gives labelled live traffic for end-to-end evaluation in Docker.
3. **Plausibility checks in the F2MD style** as a deterministic layer before ML: range plausibility, position–speed consistency, beacon frequency, sudden appearance, and intersection/overlap checks. They are cheap and explainable, and they cover cases where the ML layer is weak.
4. **One fusion step.** Replace "every detector emits its own alert" with a per-vehicle evidence score (e.g. a weighted combination over a short time window). Emit one alert per vehicle per window with its contributing evidence. This removes duplicate alerts and makes MA decisions defensible.
5. **Observability.** Prometheus counters/histograms (messages, per-stage latency p50/p99, model errors, alerts by type), and expose the model manifest/version at `/health`.
6. **Persistence.** Store vehicle state, alerts, and the label buffer in Redis so restarts don't wipe detection history, and so several IDS instances (one per RSU) can share state.
7. **Adaptive security link to the PQC layer** (the project's title promise): have the IDS's per-region risk score drive the crypto policy, e.g. require PQC (Dilithium) signatures on CAMs as well as DENMs when the risk is high. Today nothing in the IDS feeds back into the crypto layer.

## Suggested order of work

1. Feature contract (`features.py` + manifest + load-time validation) → issues 1, 5, 24–26
2. SI units and one heading convention across the vehicle, preprocessor, and FDI → 2, 9
3. Background CRL refresh, using receive time, unauthenticated endpoints locked down → 3, 12, 13
4. MA evidence flow instead of auto-revocation; disable `/adapt` until labels are independent → 6, 15
5. Rebuild the loader with a vehicle-ID split and retrain → 17
6. Tests moved to `ids/tests/` with a contract test → 31
7. Then the improvements list, starting with ST-GAT deployment

---

## N — ST-GAT notebook (`notebooks/main.ipynb`): problems that invalidate the current Paper 2 numbers

Found on 2026-11-06 while porting the notebook's features into `ids/core/features.py`. Each finding was checked against `dataset/veremi_ng_train.csv`.

| # | Problem | Evidence | Effect on results |
|---|---|---|---|
| N1 | **Windows are labelled by scenario, not by attacker.** Cell 8: `lbl = 0.0 if atype == 'normal' else 1.0` | 93.9 % of rows are in attack-scenario files, but only **21.6 %** carry `label == 1`. Every benign vehicle in the 14 attack scenarios is labelled "attack" | The model learns *which simulation file a window came from*, not misbehaviour. F1 0.9913 / AUC 0.9923 do not measure attack detection |
| N2 | **Heading used as radians, math convention.** `np.cos(df['hed'])`, `np.arctan2(dy, dx)` | `hed` ∈ [0, 363]; movement direction matches `hed` as **compass degrees** within 2.7° (median), and is off by 88° under the notebook's convention | `kinematic_error` and `heading_consistency` are noise |
| N3 | **`rcvTime` is nanoseconds, used as seconds.** `dt = rcvTime.diff().clip(lower=0.05)`, `rcvTime / TIME_BIN_S` | median per-sender `rcvTime` step = 999,094,630 (≈1 s in ns); the cast overflows (`RuntimeWarning: invalid value encountered in cast` in the notebook output) | all rate/consistency features are scaled by 1e-9; time bins are per-message, so spatial density ≈ 1 and the graph stream finds almost no neighbours — consistent with the ablation showing **no effect from Stream C** |
| N4 | **Every message appears twice.** The CSV merges two receivers' logs | 619,097 rows → 315,261 after removing identical content heard ~300 ns apart | windows contain each message twice; neighbour lists contain the vehicle's own duplicate copies |
| N5 | `inter_msg_gap` is latency (rcvTime − sendTime ≈ 1.4 ms), not the gap between messages | `convert_veremi_nextgen.py` | feature name/meaning in the paper is wrong |
| N6 | Absolute `pos_x`, `pos_y` are model features | Cell 6 `FEATURE_COLS` | the model can learn road geometry of one highway; hurts generalisation (cross-scenario) |

**What to do:** don't report the current ST-GAT numbers. Retrain (Week 3) on `features.extract_veremi` output, which fixes N1–N6 by construction, using the vehicle-ID split. The vehicle split itself (Cell 9) is sound and should be kept.

### First valid result: rule layer alone on VeReMi NextGen (no ML)

`python -m ids.experiments.evaluate --csv dataset/veremi_ng_train.csv` → `ids/experiments/results/pipeline_rules_veremi.json`. Vehicle level, deduplicated, labels from the attacker flag:

| | Benign vehicles alerted (FAR) | Attacker vehicles detected | Median time to detect |
|---|---|---|---|
| dosAttack, randomPositionOffset, randomSpeedOffset, reversedHeading, dataReplay | 1.3–2.3 % | 97–100 % | 0.2–3 s |
| suddenStop, zeroSpeedReport, suddenConstantSpeed, accelerationMultiplication, feignedBraking | 1.8–5.5 % | 70–95 % | 1–24 s |
| positionMirroring, timeDelayAttack, constantPositionOffset, trafficCongestionSybil | 2.1–2.6 % | 0–19 % | — |
| normal scenario | 2.1 % | — | — |

The last row group is where an ML layer has to add value. That framing for the paper ("rules cover X, ML is needed for Y") is defensible.
