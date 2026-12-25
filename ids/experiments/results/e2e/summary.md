# End-to-end revocation, live

Deployed system (`<attack>_published.json`): the published Paper 1 SCMS (scms/pca.py, real Dilithium2 DENMs) + MA + IDS (model `ids/artifacts`, xgb_sim_robust) + IDS testbed vehicles (vehicles/ids_vehicle.py: honest 1, 2 + attacker 9) as local processes; attack starts at t+20 s; times are seconds after the attacker's first malicious message; IDS CRL refresh 10 s; MA policy: 2 layers / 2 reporters / 3 reports in 120 s. Honest vehicles: 0 alerts, 0 revocations in every run. Processing 2.9–6.5 ms/message on average, p99 33–37 ms (Dilithium2 verification of DENMs).

Rules only (`<attack>.json`): measured before the ring road and the published-code merge. Older ML runs: `<attack>_ml.json` (clean-sensor model), `<attack>_ml_robust.json` (before the merge).

Docker, published stack (`suddenStop_docker_published.json`): 7 published demo vehicles + IDS + testbed vehicles 21, 22 + attacker 29 — alert 0.0 s, revoked 10.1 s, revoked certificate flagged 20.1 s; over 7.5 min the IDS verified 1,072 CAM certificates/signatures and 106 Dilithium2 DENMs (0 failures); honest testbed vehicles: 0 alerts.

| Attack | Rules only: revoked (s) | **Deployed, published SCMS**: first alert (s) | revoked (s) | revoked cert flagged (s) | Result |
|---|---|---|---|---|---|
| sybil | 1.3 | 0.0 | 0.1 | 10.4 | PASS |
| suddenStop | — | 0.0 | 10.0 | 19.3 | PASS |
| timeDelay | 21.3 | 0.0 | 10.1 | 20.1 | PASS |
| dos | 20.3 | 0.0 | 10.2 | 19.3 | PASS |
| randomSpeedOffset | 24.1 | 0.0 | 10.2 | 20.5 | PASS |
| feignedBraking | 21.1 | 0.0 | 10.3 | 20.2 | PASS |
| zeroSpeed | 22.5 | 0.0 | 10.3 | 20.2 | PASS |
| randomPosOffset | 21.2 | 0.0 | 11.0 | 19.4 | PASS |
| constSpeedOffset | 21.0 | 0.0 | 11.1 | 20.3 | PASS |
| constPosOffset | — | 0.0 | 11.5 | 19.3 | PASS |
| accelMultiplication | 29.1 | 0.0 | 11.5 | 20.1 | PASS |
| reversedHeading | 23.3 | 1.0 | 12.5 | 19.3 | PASS |
| replay | 41.1 | 20.0 | 31.3 | 39.2 | PASS |
| tamper | n/a | 0.0 | — | — | PASS (forged: alerted, correctly not revoked) |

**Correction (2026-12-24):** the replay times above are 20 s too high (the clock started at the replayed message's original timestamp). Corrected runs: `replay_published_fixed1-3.json` (alert 0.0 s, revoked 10.1-10.4 s) and `replay_rules_fixed.json` (revoked 22.3 s).

**Rerun (2026-12-25)** with the corrected `position_overlap` check (`<attack>_overlapfix.json`, one run each): all 14 PASS, no honest vehicle alerted; 12 insider attacks revoked after 10.1-12.5 s, sybil after 0.3 s, forger not revoked. Average 3.2-6.6 ms/message, p99 31-57 ms (other jobs ran on the machine). (Superseded by the second rerun below.)

**Rerun (2026-12-25, second)** with the 10 Hz sampling and the model `xgb_live` (`<attack>_ratefix.json`, one run each): all 14 PASS, no honest vehicle alerted; 12 insider attacks revoked after 10.0-11.4 s, sybil after 0.2 s, forger not revoked. Average 1.9-3.1 ms/message, p99 22-29 ms. (Table VI now uses `table/`, below.)

**Table VI, final (2026-12-25)**: `table/summary.json` (e2e_table.py): 15 insider attacks + forgery, with and without ML, 10 honest vehicles, 6 runs each. Replaces all values above for the paper, except the latency, which is from the `_ratefix` runs.
