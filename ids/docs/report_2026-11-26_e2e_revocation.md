# Report — end-to-end revocation and the sustained-evidence fix (2026-11-26)

## 1. What was done

1. **End-to-end test of the whole chain**: attacker → IDS alert → report to the Misbehavior Authority (MA) → MA revokes the pseudonym certificate → certificate on the CRL → the IDS pulls the CRL and flags every later message from that certificate.
   - Script: `ids/experiments/e2e_revocation.py`. It starts the PCA, MA, IDS, two honest vehicles and one attacker as local processes, or observes a running Docker stack.
   - The test was run for all 14 simulator attacks.
2. **A fix for a gap found by that test**: an attacker sending a constant speed lie was alerted once but never revoked.
3. **VeReMi re-check**: the held-out vehicles were evaluated again with the fix off and on, now also counting **revocations**, not only alerts.
   - This replays each vehicle's alerts through the MA's real revocation policy.
4. **A labelling error found in VeReMi** (`suddenConstantSpeed`).

## 2. End-to-end results (live simulator; physics rules only, no ML)

Times are seconds after the attacker's first malicious message. The IDS pulls the CRL every 10 s.

| Attack | First alert | Revoked | IDS flags the revoked certificate | Result |
|---|---|---|---|---|
| sybil | 1.0 | 1.3 | 9.2 | ✅ attacker + 3 ghost identities alerted |
| dos | 0.0 | 20.3 | 29.2 | ✅ |
| constSpeedOffset | 0.0 | 21.0 | 29.2 | ✅ **after the fix** (before: alert only) |
| feignedBraking | 1.0 | 21.1 | 29.4 | ✅ |
| randomPosOffset | 0.0 | 21.2 | 29.0 | ✅ |
| timeDelay | 0.0 | 21.3 | 29.0 | ✅ |
| zeroSpeed | 0.0 | 22.5 | 29.0 | ✅ |
| reversedHeading | 1.0 | 23.3 | 29.4 | ✅ |
| randomSpeedOffset | 2.0 | 24.1 | 29.0 | ✅ |
| accelMultiplication | 8.0 | 29.1 | 39.4 | ✅ |
| replay | 20.0 | 41.1 | 49.9 | ✅ |
| tamper (forged signature) | 0.0 | — | — | ✅ alerted; correctly **not** revoked (a forgery proves nothing about the certificate holder) |
| constPosOffset | 0.0 | — | — | ❌ alert only |
| suddenStop | 0.0 | — | — | ❌ alert only |

- **Score: 12 of 14 correct.**
- **Honest vehicles: 0 alerts and 0 revocations in all 14 runs.**
- **Why the last two fail.** After the first jump, the false track is physically self-consistent: a constant position offset, or a car that "stopped" and stays stopped. No single-vehicle physics check can see that. It needs the road map ("this car is off the road") or comparison with neighbours, which is what the ML layer adds. On VeReMi the ML layer detects constant position offsets at 95.7 % and sudden stops at 93.3 %. This is the case for enabling ML in the live demo (next phase).
- Raw results: `ids/experiments/results/e2e/*.json` and `summary.md`.

## 3. The fix: sustained weak evidence

**Problem.** In the evidence-combining layer (L3), a weak check that fires repeatedly counts only once. This rule exists so that sensor noise on honest vehicles does not add up to an alert. As a side effect, a vehicle that lies about its speed on **every** message got one alert, never reached the MA's "3 reports" threshold, and was never revoked.

**Fix** (`ids/layers/l3_fusion.py`):
- A weak kind present in ≥ 80 % of a sender's messages in the 10 s window, and in at least 8 of them, now counts as strong evidence.
- Noise is intermittent; a lie that never stops is not.
- Alerts now list the sustained kinds (`sustained_kinds`).
- The thresholds `SUSTAINED_WEAK_MIN_MSGS` and `SUSTAINED_WEAK_FRACTION` are in `config.py`; setting `SUSTAINED_WEAK_MIN_MSGS=0` turns the rule off.
- Two new tests:
  - a weak check that never stops keeps alerting, enough for revocation;
  - a weak check firing on every third message never alerts.
- **87/87 tests pass.**

## 4. VeReMi re-check (held-out test vehicles)

Same model and test vehicles as before. The fix was switched off and on through the config. "Revoked" means the MA policy would revoke the vehicle (2 detection layers, 2 reporters, or 3 reports within 120 s).

| Configuration | Attackers alerted (excl. Sybil) | Attackers **revoked** (excl. Sybil) | Median time to revocation | Sybil ghosts alerted | Honest vehicles alerted | Honest vehicles revoked |
|---|---|---|---|---|---|---|
| Rules only, fix off | 69.6 % | 40.5 % | 20.5 s | 0 % | 1.5 % | 0 |
| Rules only, **fix on** | **70.9 %** | **43.7 %** | **18.5 s** | 0 % | 1.5 % | 1* |
| Rules + XGBoost, fix off | 90.7 % | 76.5 % | 5.5 s | 92.2 % | 1.7 % | 1* |
| Rules + XGBoost, **fix on** | 90.7 % | 76.5 % | 5.5 s | 92.2 % | 1.7 % | 1* |

\* Not a real honest vehicle (§5).

**Findings:**
- **The fix is safe.** It doesn't change the alert rates or false alarms at all.
- **It helps when the system runs on rules only.**
  - The biggest gain is `zeroSpeedReport`: revocations rise from 8 to 15 of 24 attackers.
  - Revocation is 2 s faster.
- **With ML on, the fix changes nothing on VeReMi.** The ML layer already supplies the second, independent layer for these attackers.
- **New metric: revocation.** With ML, 76.5 % of attackers are revoked, at a median of 5.5 s. The MA's "two independent layers" rule applies as soon as both ML and physics report the vehicle. Rules alone need three reports, which takes about 20 s.
  - Some detected attackers are never revoked because they leave the trace before collecting enough independent evidence.
- **Sybil ghosts are alerted but not revoked here.** Each VeReMi ghost sends a single message under its own identity. In the live simulator, the ghosts share the attacker's certificate, so revoking that certificate removes them all (Sybil row in §2: revoked 1.3 s after the attack starts).

## 5. VeReMi labelling error in `suddenConstantSpeed`

- **Where the one "honest" revocation comes from.** It is vehicle `veh_1963` in the `suddenConstantSpeed` file. Its reported speed is frozen at 21.19 m/s, while the same messages in the `normal` file show its real, changing speed (12–19 m/s). That is exactly the `suddenConstantSpeed` attack, yet all its messages carry `label = 0`.
- **How widespread it is.** The `suddenConstantSpeed` file has **1,285 altered messages labelled honest, against 738 labelled as attacks**. 25 "honest" senders are really attacking, 7 of them among our test vehicles. In the other scenarios this mislabelling is negligible (at most a few hundred messages; no mislabelled sender with more than 20 % altered messages).
- **Effect on our numbers.** Counting the 7 hidden attackers as attackers:
  - the false-alarm rate in that scenario drops from **5.7 % to 1.2 %**, the same as the other scenarios;
  - **no truly honest vehicle is revoked in any configuration.**
- **For the paper:**
  - the result means the reported false-alarm rate slightly overstates the real one;
  - the method (comparing each scenario file with `normal`, since all files replay the same traffic) is a contribution;
  - the ST-GAT notebook used labels taken from the scenario name, so it never saw this problem.

## 6. Still open

- **Docker run:** blocked by disk space. Drive C: has 0.2 GB free, and Docker's virtual disk (23.5 GB) is there. All images build; the containers cannot start.
  - Fix: move Docker's disk to E: (Docker Desktop → Settings → Resources → Advanced → Disk image location), or free space.
  - The same check then runs with `python -m ids.experiments.e2e_revocation --attacker 9`.
- **Roadside unit** (`infrastructure/rse.py`): listens on port 5009 while vehicles broadcast on 5020, and truncates messages over 1,024 bytes. It is not needed for the demo, but it would be the second independent reporter the MA policy can use.
- **Next phase:** ML in the live demo (a road map of the simulated road), which closes the constPosOffset and suddenStop gaps.

## Files changed

- `ids/layers/l3_fusion.py`, `ids/config.py` — the sustained-evidence rule.
- `ids/experiments/evaluate.py` — now also reports revocations under the MA policy (`benign_revoked`, `attackers_revoked`, `median_time_to_revoke_s`).
- `ids/experiments/e2e_revocation.py` — new: the end-to-end test.
- `ids/tests/test_pipeline.py` — 2 new tests.
- `ids/experiments/results/e2e/`, `ids/experiments/results/sustained_fix/` — raw results.
- `ids/README.md`, `CLAUDE.md` — the new commands and the VeReMi labelling note.
- Nothing is committed.
