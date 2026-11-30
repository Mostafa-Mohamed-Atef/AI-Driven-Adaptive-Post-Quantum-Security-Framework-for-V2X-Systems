# IDS Layer — Recommended Implementation Plan (Project + Paper 2)

Related files: [audit.md](audit.md) (issue numbers referenced as `#n`) · [paper2_outline.md](paper2_outline.md)

## 1. Recommendation in one paragraph

Build the IDS as a **layered, evidence-based detection pipeline that plugs into the PQA-SCMS from Paper 1**. Write Paper 2 as the **system paper (Outline option A)**: *"PQC proves who sent a message; the IDS checks whether its content is true; the MA combines both to revoke."* Use **XGBoost on window features as the primary real-time detector**, because it is the best model in your own notebook (F1 0.9946, AUC 0.9969), and it is small and runs on CPU. Use **ST-GAT as the heavyweight detector at the RSU/back end** and as the deep-learning contribution, evaluated honestly per attack type. Close the loop with an **adaptive crypto policy**: high IDS risk in an area → require PQC signatures on CAMs as well. This delivers the "Adaptive" in the project title and gives Paper 2 a contribution that no baseline table can undercut.

## 2. Target architecture

```
 UDP / REST ingest (receive-time stamped, bounded queue, single worker)
   │
 L0  Schema + crypto check   pydantic schema (SI units), ECDSA / Dilithium verify against
   │                         pseudonym cert, CRL lookup (background refresh)        ← Paper 1 link
 L1  Plausibility checks     range, position–speed, heading, beacon frequency, sudden
   │                         appearance, overlap, claimed-vs-receive time skew      (deterministic, explainable)
 L2  ML detectors            features.py (one feature definition for training and serving)
   │                         ├─ XGBoost on window features        (OBU/RSU, CPU, < 5 ms)
   │                         └─ ST-GAT (window + neighbour graph)  (RSU/back end, batched)
 L3  Evidence fusion         per-pseudonym score over a sliding time window;
   │                         one alert per vehicle per window with contributing evidence
 L4  Reporting & response    async evidence reports → MA /ids_alert; MA revokes only on
                             multi-source agreement → PCA/CRL;  regional risk → crypto policy
```

### Code layout (replaces the current CNN/LSTM service)

```
ids/
  schema.py          message model + unit conventions (m/s, rad, ENU metres, math heading)
  features.py        FEATURE_NAMES, per-message + window + neighbour features (ported from main.ipynb)
  state.py           TTL-bounded per-pseudonym state (in-memory, Redis optional)
  l0_crypto.py       signature + CRL (background thread)
  plausibility.py    L1 checks
  detectors/         xgb_detector.py, stgat_detector.py (common interface: score(window) -> float)
  fusion.py          evidence aggregation + alert policy
  reporting.py       async MA client, de-duplication, cool-down
  service.py         ingest, worker loop, REST (token-protected)
  artifacts/         model files + manifest.json (feature names, dim, window, scaler hash, metrics)
  experiments/       reproducible scripts for every number in the paper
  tests/             pytest (unit + train/serve contract + integration)
```

The old `models/cnn_model.py`, `lstm_model.py`, `generate_training_data.py`, and the current detectors are retired. CNN/LSTM survive only as baselines inside `experiments/`.

## 3. Phased plan

Durations assume about 2–3 people working part-time. Run tracks A (system) and B (experiments) in parallel after Phase 0.

### Phase 0 — Freeze decisions and repair the evidence (week 1)
- Team meeting on [paper2_outline.md](paper2_outline.md) §0; confirm option A, venue, and owners.
- Remove all placeholder numbers from `paper_stgat_ids.tex` and `generate_figures.py`.
- **Rule from now on:** every number in the paper comes from a JSON file written by a script in `ids/experiments/`, and the LaTeX tables are generated from those JSON files.
- **Done when:** the draft has no number without a source file.

### Phase 1 — Foundations: one definition for features and units (weeks 1–2)
- `schema.py`: fix units and the heading convention; update `vehicles/vehicle.py` and `infrastructure/rse.py` to match. Vehicles include `certificate_id`. → #2, #4, #9
- `features.py`: port the notebook's feature engineering (raw, physics, window aggregates, neighbour features) as pure functions. The notebook then imports them, so Colab and the service share one implementation. → #1, #24–27
- `manifest.json` written at training time; the service refuses to load mismatched artifacts. → #1
- `tests/test_contract.py`: the same raw VeReMi rows through the training path and the serving path must give identical vectors.
- **Done when:** the contract test passes, and old tests are rewritten and passing in < 30 s with no network access. → #31

### Phase 2 — Deterministic layers L0 + L1 (weeks 2–3)
- Background CRL refresh; signature verification (ECDSA now, Dilithium via `liboqs-python` to match Paper 1). → #3, #28
- Plausibility checks; flag out-of-range values instead of clamping them; use receive-time windows. → #8, #12
- TTL-bounded state store. → #22
- **Done when:** benign simulated traffic → 0 alerts; p99 latency < 5 ms with ML off.

### Phase 3 — ML detectors L2 (track B, weeks 2–5)
- Rebuild the training pipeline in `experiments/`: sort by sender, compute features per sender, **vehicle-ID split**, fit the scaler on train only. → #17
- Train XGBoost (primary) and ST-GAT; tune each one's threshold on validation.
- Export ST-GAT to TFLite/ONNX, and XGBoost to its native JSON format. → #19
- Serving wrappers with a common `score(window)` interface; micro-batching for ST-GAT.
- **Done when:** service-side scores on the test split match notebook scores (|Δ| < 1e-4), and XGBoost runs in < 5 ms on CPU.

### Phase 4 — Fusion, reporting, MA loop (weeks 4–6)
- `fusion.py`: per-pseudonym evidence score; one alert per vehicle per window. → #7, #16, #18
- `reporting.py`: async, de-duplicated reports to MA `/ids_alert`. → #21
- MA side: an evidence store; revoke only when ≥ 2 independent sources (detector types or RSUs) agree within T seconds. → #6
- Disable `/adapt` online fine-tuning; replace it with offline periodic retraining on independently labelled data. → #10, #15
- Token auth on control endpoints; single training lock; worker-queue concurrency. → #13, #14
- **Done when:** in end-to-end Docker runs, benign vehicles are never revoked, and attackers are revoked within a measured time.

### Phase 5 — Attack simulator + end-to-end testbed (weeks 4–6, in parallel)
- Add `--attack {constPos, constPosOffset, randomPos, constSpeed, randomSpeed, eventualStop, dataReplay, delayedMessages, DoS, Sybil, …}` to `vehicles/vehicle.py`, mirroring VeReMi NextGen types; run at 10 Hz.
- Ground-truth labels are logged by the simulator (never taken from the IDS).
- docker-compose profiles: `benign`, `mixed-attack`, `scale-N` (10/50/100 vehicles).
- **Done when:** one command runs a scenario and writes a JSON results file.

### Phase 6 — Adaptive crypto policy (weeks 6–7) — the novelty hook
- The IDS publishes a regional risk level (e.g. per RSU cell): `low | elevated | high`.
- The policy engine (in the RA/PCA or a small `policy` service) maps risk to signing requirements: `low` keeps Paper 1's selective scheme (ECDSA CAMs); `high` requires Dilithium on CAMs too (or hybrid ECDSA+Dilithium).
- Measure the trade-off: bandwidth/latency cost (reuse Paper 1's equations) vs detection and forgery resistance under attack.
- **Done when:** a figure shows that the policy switches under attack, with its overhead.

### Phase 7 — Paper experiments and writing (weeks 5–9)

| Experiment | Script | Paper § |
|---|---|---|
| Baselines (RF, XGB, MLP, LSTM, CNN, rule-based L1, ST-GAT), 5 seeds, same split | `exp_baselines.py` | VIII-A |
| Per-attack recall/F1 for every model | `exp_per_attack.py` | VIII-B |
| Retrain-based ablation of ST-GAT streams | `exp_ablation.py` | VIII-C |
| Threshold / window / neighbour sensitivity | `exp_sensitivity.py` | VIII-D |
| Leakage study: random split vs vehicle split | `exp_leakage.py` | V / VIII |
| Cross-scenario generalisation | `exp_cross_scenario.py` | VIII-E |
| Latency: CPU vs GPU, p50/p99, throughput vs N vehicles | `exp_latency.py` | VIII-F |
| End-to-end: detection-to-revocation time, false revocations, MA load | `exp_e2e.py` (Docker) | VIII-G |
| L1 + L2 + fusion vs each layer alone | `exp_layers.py` | VIII-G |
| Adaptive policy overhead vs protection | `exp_policy.py` | VIII-H |

- Write sections in the order V → VI → VII → VIII → IV → III → II → IX → I → X → abstract.
- **Done when:** a full draft exists in which every table and figure is regenerated by `make paper-results`.

## 4. What Paper 2 can then honestly claim

1. A layered, evidence-based IDS integrated with a PQ-aware SCMS, with revocation decided by multi-source evidence rather than single alerts.
2. A leakage-free evaluation on VeReMi NextGen: the vehicle-stratified split, plus a quantified leakage effect.
3. A fair comparison of deep (ST-GAT) and classical (XGBoost) detectors, including the per-attack, latency, and deployment trade-offs that determine which runs where.
4. An adaptive crypto policy driven by IDS risk, with measured overhead and benefit (extends Paper 1).
5. An end-to-end prototype with an attack simulator and reproducible results.

## 5. Risks and mitigations

| Risk | Mitigation |
|---|---|
| ST-GAT never beats XGBoost | The paper doesn't depend on it (claims 1, 2, 4, 5); report it as a trade-off |
| Sim traffic ≠ VeReMi distribution (sim-to-real gap) | Make the simulator VeReMi-like (10 Hz, same attacks); report both offline (VeReMi) and live (sim) results separately |
| liboqs build issues on Windows/Docker | Use the `liboqs-python` Docker image; keep SHA-512 simulation as a flagged fallback |
| Low normal specificity (0.91) → false revocations | Fusion + multi-source revocation rule; report false-revocation rate explicitly |
| Time | Phase 6 can be cut to a smaller version (risk flag + overhead calculation only) without breaking the paper |

## 6. First concrete steps (this week)

1. Meeting: approve option A and this plan; assign owners per phase.
2. Strip placeholder numbers from the draft (Phase 0).
3. Create `ids/core/schema.py` + `ids/core/features.py` + the contract test (Phase 1). Everything else depends on these.
4. In parallel: set up `ids/experiments/exp_baselines.py` with the vehicle split and 5 seeds (Phase 3).
