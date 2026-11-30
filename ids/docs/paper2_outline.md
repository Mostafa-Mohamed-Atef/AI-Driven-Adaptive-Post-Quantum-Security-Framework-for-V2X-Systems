# Paper 2 — AI-Driven IDS for V2X: Outline for Discussion

**Series:** Paper 1 = *A Post-Quantum Aware SCMS for V2X Using Selective Cryptographic Methodology* (done) → **Paper 2 = the behavioural IDS layer** (this outline).
**Authors / affiliation:** same team as Paper 1 (E-JUST). Format: IEEE conference, same template as Paper 1.
**Existing material:** draft `ids/notebooks/paper_stgat_ids.tex` (newer of the two drafts; `ids/ai paper.tex` is older), notebook `ids/notebooks/main.ipynb`, cross-scenario notebook `cross_scenario_eval.ipynb`, figures in the Colab Drive folder `V2X_IDS_STGAT/`.

---

## 0. Decide before writing

### 0.1 Results in the draft don't match the notebook

| Claim in `paper_stgat_ids.tex` | What `main.ipynb` actually produced |
|---|---|
| Baselines: RF F1 0.910, XGBoost 0.930, LSTM 0.940, all "mean ± std across 5 seeds" | **RF 0.9916, XGBoost 0.9946 (AUC 0.9969), CNN 0.9929, LSTM 0.9873, MLP 0.9770**. ST-GAT is 0.9913, so XGBoost and CNN beat it on F1 and AUC |
| Multi-seed runs (5 seeds) | Cell 20 is a **stub**: never run |
| Ablation: w/o Stream C (graph) → F1 0.931 | **0.9910** (vs 0.9911 full): the graph stream adds ~nothing |
| Ablation: w/o Stream A → 0.942, w/o B → 0.978 | A+B zeroed together → 0.1358; not run separately |
| Ablation: w/o Stream D → 0.955 | **0.9881** (MCC 0.8690 → 0.8095), the only stream with a clear effect |

The draft numbers look like the placeholders in `generate_figures.py` ("Replace these dummy values…"). **These can't be submitted.** The notebook's ablation also only zeroes inputs at inference time; a proper ablation retrains the model without the stream.

### 0.2 So, what is the paper's contribution? (pick one)

- **A. A layered security system paper (recommended).** This continues Paper 1. The contribution is the *two-layer framework*: PQA-SCMS for authenticity, plus the IDS for content plausibility, with the MA closing the loop. ML model choice becomes one evaluated component, reported honestly (XGBoost and ST-GAT both viable; the trade-offs are latency, size, and per-attack behaviour). This needs the integrated prototype to work end to end (see `ids/docs/audit.md`, P0 items).
- **B. A model paper (ST-GAT).** This keeps the current draft's framing, but needs new evidence that ST-GAT beats strong baselines *somewhere that matters*: per-attack (e.g. `timeDelayAttack`, Sybil), cross-scenario generalisation, unseen attack types, or robustness. If it can't be shown, the novelty claim fails at review.
- **C. A benchmark / methodology paper.** Vehicle-stratified splitting, leakage analysis, and fair baselines on VeReMi NextGen, showing that leakage inflates results reported in the literature. This is a smaller but solid paper, and the material is mostly there already.

### 0.3 Other open decisions
- Target venue and deadline (same venue as Paper 1? a journal extension?).
- Title (depends on 0.2). Candidates:
  - A: *An Adaptive Two-Layer Security Framework for V2X: Integrating Behavioural Intrusion Detection with a Post-Quantum Aware SCMS*
  - B: *ST-GAT: Spatio-Temporal Graph Attention for Misbehaviour Detection in V2X Networks*
  - C: *Leakage-Free Evaluation of Deep Misbehaviour Detection on VeReMi NextGen*
- Binary detection only, or add multi-class attack identification? Multi-class gives the MA more to work with.
- How to report latency: T4 GPU (23.4 ms) vs a CPU/edge (RSU/OBU) measurement. Reviewers will ask for the edge number.
- Who owns which section (see the bottom of this file).

---

## Outline (structure mirrors Paper 1)

### Abstract
- The problem: valid credentials ≠ truthful content; PQC (Paper 1) doesn't stop insiders.
- The approach (per 0.2), the dataset, headline metrics, and latency.
- One sentence on integration with PQA-SCMS.

### I. Introduction
- V2X safety relies on BSM/CAM content; insider attackers sign with valid pseudonyms.
- Paper 1 recap in one paragraph: what PQA-SCMS solves and what it leaves open (content falsification, Sybil with valid certs, timing manipulation).
- **A. Problem statement**: real-time detection (10 Hz, ≤100 ms budget) of 14 misbehaviour types, without leakage-inflated evaluation.
- **B. Contributions** (3–4 bullets; final wording depends on 0.2).
- **C. Paper organisation.**

### II. Related Work
- Rule-based and plausibility-check misbehaviour detection (F2MD, VeReMi baselines).
- ML/DL detection on VeReMi / VeReMi Extension / NextGen (tree models, LSTM, CNN, Transformers).
- Graph neural networks for vehicular networks.
- Evaluation pitfalls: random row splits, sender-ID leakage.
- Positioning table (like Paper 1's Table I): dataset, number of attacks, split method, real-time constraint, crypto integration.

### III. Background and System Model
- V2X message types (CAM/BSM, DENM) and what each field means; link to Paper 1 §III.
- SCMS roles relevant here: PCA pseudonyms, MA, LA, CRL.
- Where the IDS sits: OBU vs RSU vs back-end MA. *Discuss: which deployment do we claim?*

### IV. Threat Model
- Attacker capabilities: insider with valid pseudonym certs; can forge content, delay, replay, and create Sybil identities.
- Out of scope: crypto breaks (handled in Paper 1), jamming.
- Attack taxonomy: the 14 VeReMi NextGen types grouped as position / speed / timing / Sybil / DoS.
- Coverage matrix: which layer (PQA-SCMS vs IDS) addresses each class. (A draft version exists in the draft's Table "Complementary Coverage", but re-check every cell.)

### V. Dataset and Feature Engineering
- VeReMi NextGen highway: 619,097 BSMs, ~422 senders, 14 attacks; class balance.
- Raw features and physics-based engineered features (kinematic, speed, heading, and acceleration consistency; inter-message gap).
- Spatial neighbourhood construction (for the graph stream).
- Window aggregates (Stream D), the stream the ablation shows matters.
- **Vehicle-ID-stratified split** and why it matters (leakage analysis; central if 0.2 = C).
- Normal-class upsampling.

### VI. Proposed IDS Architecture
- **A. System pipeline** (if 0.2 = A): ingest → plausibility checks → ML detector → evidence fusion → MA report → revocation via PQA-SCMS. One figure.
- **B. Detection model**: ST-GAT, four streams (temporal Transformer, iTransformer feature attention, 2-layer GAT, window-aggregate MLP) → fusion head.
- **C. Training**: Stage 1 per-attack weighted focal loss; Stage 2 targeted fine-tuning (`timeDelayAttack` ×5).
- **D. Threshold selection** on validation (0.687).
- **E. Adaptive feedback loop with the MA** (only if implemented properly; see `audit.md` #6 and #15).

### VII. Experimental Methodology
- Setup: hardware (T4 Colab + edge CPU), software versions, hyperparameters.
- Metrics: F1, precision, recall, ROC-AUC, **MCC**, normal-class specificity, per-attack recall, latency (p50/p99).
- Baselines: RF, XGBoost, MLP, LSTM, CNN, plus a rule-based plausibility baseline, all on the **same split and features**.
- Protocol: 5 seeds (mean ± std), retrain-based ablation, threshold sensitivity, window-size and neighbour-count sensitivity (runs exist in `cross_scenario_eval.ipynb`).
- Integrated prototype test (if 0.2 = A): Docker testbed with simulated attackers.

### VIII. Evaluation Results
- **A. Overall detection performance** vs baselines (real numbers, with seeds).
- **B. Per-attack-type performance**: where each model fails; `timeDelayAttack` is the hard class (F1 0.9348).
- **C. Ablation study** (retrained).
- **D. Sensitivity analysis**: threshold, window size, neighbour count.
- **E. Cross-scenario / generalisation**, if the cross-scenario notebook gives usable results.
- **F. Latency and resource cost**: GPU vs CPU, model size, throughput at N vehicles.
- **G. End-to-end framework results** (if A): detection-to-revocation time, false revocations, load on the MA.
- **H. Complementary coverage with PQA-SCMS** (the coverage table, verified).

### IX. Discussion and Open Challenges
- Why the architecture choices do or don't pay off (be honest about the graph stream).
- Low normal specificity (0.9125) and MCC 0.87 vs F1 0.99: what this means for false revocations at fleet scale.
- Single highway scenario; urban generalisation.
- Out-of-taxonomy / adaptive attackers; adversarial robustness; poisoning of the feedback loop.
- Privacy: pseudonym changes break per-vehicle windows.
- Open challenges numbered like Paper 1 (RG1–RG5 style) to keep the series consistent.

### X. Conclusion
- Summary of contribution, key numbers, link back to Paper 1, and future work (Paper 3? e.g. IDS-driven adaptive crypto policy, the "adaptive" in the project title).

### References
- Reuse the Paper 1 bib for the SCMS/PQC background; add misbehaviour detection, VeReMi, GAT, iTransformer, focal loss. `refs_stgat.bib` exists.

---

## Evidence checklist

| Item | Status |
|---|---|
| ST-GAT main results (F1 0.9913, AUC 0.9923, MCC 0.8699) | ✅ in notebook |
| Per-attack F1 / recall | ✅ in notebook |
| Training curves, evaluation plots, per-attack plot | ✅ in Drive (`stgat_*.png`) |
| Baselines (single seed) | ✅ in notebook; **draft table must be replaced** |
| Multi-seed runs | ❌ not run |
| Retrain-based ablation | ❌ only inference-time zeroing exists |
| Threshold / window / neighbour sensitivity | ⚠️ runs exist; need to be collected into figures |
| Cross-scenario evaluation | ⚠️ notebook exists; results not checked |
| Edge/CPU latency | ❌ |
| Integrated PQA-SCMS + IDS end-to-end results | ❌ blocked by the runtime IDS issues (`ids/docs/audit.md`) |
| Rule-based plausibility baseline | ❌ |

## Section owners (fill in at the meeting)

| Section | Owner | Due |
|---|---|---|
| 0 decisions | all | |
| I, X | | |
| II | | |
| III, IV | | |
| V | | |
| VI | | |
| VII, VIII | | |
| IX | | |
| Figures / tables | | |
