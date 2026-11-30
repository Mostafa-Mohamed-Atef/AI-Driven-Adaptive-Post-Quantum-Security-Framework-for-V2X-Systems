# End-to-end revocation, live simulator

Local processes (PCA, MA, IDS, vehicles 1, 2 honest + 9 attacker); attack starts at t+20 s; times are seconds after the attacker's first malicious message; IDS CRL refresh 10 s; MA policy: 2 layers / 2 reporters / 3 reports in 120 s.

- Rules only: `<attack>.json` (straight-road simulator, before the ring road).
- xgb_sim (clean-sensor model): `<attack>_ml.json`.
- Live model xgb_sim_robust (+ adaptation): `<attack>_ml_robust.json`. Honest vehicles: 0 alerts, 0 revocations in every run.

Docker, full stack, live model: `suddenStop_docker_ml_robust.json` — alert 0.0 s, revoked 11.0 s, revoked certificate flagged 13.2 s; honest vehicles 1 and 2: 0 alerts over ~13 min.

| Attack | Rules only: revoked | xgb_sim: revoked | **Live (xgb_sim_robust)**: first alert | revoked | revoked cert flagged | Result |
|---|---|---|---|---|---|---|
| sybil | 1.3 | 0.3 | 0.0 | 0.1 | 9.1 | PASS |
| dos | 20.3 | 11.3 | 0.0 | 10.4 | 19.0 | PASS |
| constPosOffset | — | 11.0 | 0.0 | 10.4 | 19.1 | PASS |
| constSpeedOffset | 21.0 | 11.2 | 0.0 | 11.3 | 19.0 | PASS |
| suddenStop | — | 11.0 | 0.0 | 11.3 | 19.1 | PASS |
| feignedBraking | 21.1 | 11.4 | 0.0 | 10.0 | 20.4 | PASS |
| randomPosOffset | 21.2 | 10.2 | 0.0 | 11.5 | 19.1 | PASS |
| randomSpeedOffset | 24.1 | 10.3 | 0.0 | 11.4 | 20.4 | PASS |
| timeDelay | 21.3 | 11.1 | 0.0 | 11.4 | 19.4 | PASS |
| zeroSpeed | 22.5 | 11.0 | 0.0 | 11.3 | 19.0 | PASS |
| reversedHeading | 23.3 | 12.5 | 1.0 | 11.1 | 20.0 | PASS |
| accelMultiplication | 29.1 | 11.2 | 0.0 | 11.2 | 18.5 | PASS |
| replay | 41.1 | 31.3 | 20.0 | 30.4 | 39.0 | PASS |
| tamper | n/a | n/a | 0.0 | — | — | PASS (forged: alerted, correctly not revoked) |
