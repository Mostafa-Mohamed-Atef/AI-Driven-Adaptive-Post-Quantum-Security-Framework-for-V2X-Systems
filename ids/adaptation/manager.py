"""
Drift monitor and bounded threshold controller for the ML layer.

Benign sample. For every scored message the manager knows whether its sender
is *presumed benign*: no physics/crypto evidence against it for ADAPT_CLEAN_S
and never part of a corroborated alert (>= 2 layers, or crypto). Each vehicle
keeps only its ADAPT_PER_VEHICLE latest scores, so no single vehicle — and no
small group — can dominate the sample. Vehicles the model currently flags on
most of their messages (median score above the live threshold) are left out of
the sample too: they are attackers or false alarms, and learning from them is
the poisoning path. Vehicles not heard for ADAPT_HORIZON_S drop out.

Every ADAPT_UPDATE_EVERY_S of traffic:
  1. drift: PSI of the sample's window features against the reference;
  2. freeze if >= ADAPT_FREEZE_SHARE of recent vehicles had corroborated
     alerts (do not learn while under attack), or if fewer than
     ADAPT_MIN_VEHICLES presumed-benign vehicles were heard;
  3. otherwise compare the sample's benign score quantile with the reference
     (logit units). If benign traffic now scores higher (e.g. noisier GPS),
     the threshold moves up by that shift — at most ADAPT_MAX_STEP_LOGIT per
     update and never outside [t0 - ADAPT_MAX_DOWN_LOGIT, t0 + ADAPT_MAX_UP_LOGIT];
     the shift is the median of the last ADAPT_SMOOTH_UPDATES updates, and
     shifts smaller than ADAPT_DEADBAND_LOGIT are ignored (no oscillation).
  4. fallback: if drift is confirmed and >= ADAPT_FALLBACK_SHARE of recent
     uncorroborated vehicles were flagged by the model at all (normally ~1 %;
     far more than any plausible attack wave), the model is out of its depth: ML
     evidence drops to WEAK, so it can only add to physics evidence, until the
     drift has been gone for ADAPT_RECOVER_UPDATES updates.
Every change is logged; reset() returns to the trained threshold and full ML weight.
"""

from __future__ import annotations

import logging
from collections import deque
from dataclasses import dataclass, field

import numpy as np

from ids import config
from ids.adaptation.reference import Reference, drift_values, logit, sigmoid
from ids.adaptation.shadow import ShadowEvaluator
from ids.core.evidence import WEAK

logger = logging.getLogger(__name__)


@dataclass
class _Vehicle:
    samples: deque = field(default_factory=lambda: deque(maxlen=config.ADAPT_PER_VEHICLE))
    last_seen: float = float("-inf")
    last_non_ml: float = float("-inf")
    last_corroborated: float | None = None


def corroborated(alert: dict | None) -> bool:
    return bool(alert) and (len(alert["layers"]) >= 2 or "crypto" in alert["layers"])


class AdaptationManager:
    def __init__(self, detector, reference: Reference | None, shadow: ShadowEvaluator | None = None):
        """`reference=None` is collection mode (used to build the reference with
        exactly the live sampling): updates only record the benign sample."""
        self.detector, self.reference, self.shadow = detector, reference, shadow
        self.collected: list = []
        self.ml_weight = config.ML_EVIDENCE_WEIGHT     # WEAK while in fallback
        self.flagged_share = None
        self._calm_updates = 0
        self._shifts: deque = deque(maxlen=config.ADAPT_SMOOTH_UPDATES)
        self.t0 = float(detector.threshold)
        self.threshold = self.t0
        self._vehicles: dict[str, _Vehicle] = {}
        self._last_update: float | None = None
        self.state, self.reason = "warming_up", "no update yet"
        self.psi: dict = {}
        self.drift = "unknown"
        self.score_shift = None
        self.changes: deque = deque(maxlen=500)
        self.updates = 0
        self._previous = None

    # ── per message ──────────────────────────────────────────────────────────

    def observe(self, sender: str, now: float, window: np.ndarray, score: float,
                evidence: list, alert: dict | None) -> None:
        v = self._vehicles.get(sender)
        if v is None:
            v = self._vehicles[sender] = _Vehicle()
        v.last_seen = now
        if any(ev.layer != "ml" for ev in evidence):
            v.last_non_ml = now
        if corroborated(alert):
            v.last_corroborated = now
        presumed_benign = v.last_corroborated is None and now - v.last_non_ml > config.ADAPT_CLEAN_S
        if presumed_benign:
            v.samples.append((logit(score), drift_values(window)))
        if self.shadow is not None:
            self.shadow.observe(window, score >= self.threshold, presumed_benign, v.last_corroborated is not None)

        if self._last_update is None:
            self._last_update = now
        elif now - self._last_update >= config.ADAPT_UPDATE_EVERY_S:
            self._last_update = now
            self.update(now)

    # ── periodic ─────────────────────────────────────────────────────────────

    def update(self, now: float) -> None:
        self.updates += 1
        horizon = now - config.ADAPT_HORIZON_S
        self._vehicles = {s: v for s, v in self._vehicles.items() if v.last_seen >= horizon}
        active = list(self._vehicles.values())
        under_alert = sum(v.last_corroborated is not None and v.last_corroborated >= horizon for v in active)
        uncorroborated = [v for v in active if v.samples and v.last_corroborated is None]
        if len(uncorroborated) < config.ADAPT_MIN_VEHICLES:
            self.state = "insufficient_data"
            self.reason = f"{len(uncorroborated)} presumed-benign vehicles < {config.ADAPT_MIN_VEHICLES}"
            self.drift = "unknown"
            return
        values = np.stack([s[1] for v in uncorroborated for s in v.samples])
        cut = logit(self.threshold)
        benign = [v for v in uncorroborated if float(np.median([s[0] for s in v.samples])) < cut]
        logits = np.array([s[0] for v in benign for s in v.samples])
        if self.reference is None:                       # collection mode
            if len(benign) >= config.ADAPT_MIN_VEHICLES:
                self.collected.append((float(np.quantile(logits, config.ADAPT_QUANTILE)), values))
            return

        # drift: watch every uncorroborated vehicle
        self.psi = self.reference.psi(values)
        worst = max(self.psi.values())
        self.drift = ("drift" if worst >= config.DRIFT_PSI_ALERT else
                      "warning" if worst >= config.DRIFT_PSI_WARN else "stable")
        recent = [v for v in uncorroborated if v.last_seen >= now - config.ADAPT_FALLBACK_RECENT_S]
        # share of recent uncorroborated vehicles the model flagged at all
        self.flagged_share = (sum(any(s[0] >= cut for s in v.samples) for v in recent) / max(len(recent), 1))
        self._update_fallback(now)

        if len(benign) < config.ADAPT_MIN_VEHICLES:
            self.state = "insufficient_data"
            self.reason = f"{len(benign)} presumed-benign vehicles < {config.ADAPT_MIN_VEHICLES}"
            return
        share = under_alert / len(active)
        if share >= config.ADAPT_FREEZE_SHARE:
            self.state = "frozen"
            self.reason = f"{share:.0%} of vehicles under corroborated alerts: not learning during an attack"
            return

        self._shifts.append(float(np.quantile(logits, self.reference.quantile)) - self.reference.score_quantile_logit)
        self.score_shift = float(np.median(self._shifts))
        base = logit(self.t0)
        shift = 0.0 if abs(self.score_shift) < config.ADAPT_DEADBAND_LOGIT else self.score_shift
        target = base + float(np.clip(shift, -config.ADAPT_MAX_DOWN_LOGIT, config.ADAPT_MAX_UP_LOGIT))
        cur = logit(self.threshold)
        new = cur + float(np.clip(target - cur, -config.ADAPT_MAX_STEP_LOGIT, config.ADAPT_MAX_STEP_LOGIT))
        self.state = "adapting" if abs(target - base) > 1e-9 else "nominal"
        self.reason = f"benign score shift {self.score_shift:+.2f} logit, {len(benign)} vehicles"
        if abs(new - cur) > 1e-9:
            self._set(sigmoid(new), now, self.reason)

    def _update_fallback(self, now: float) -> None:
        full = config.ML_EVIDENCE_WEIGHT
        if self.drift == "drift" and self.flagged_share >= config.ADAPT_FALLBACK_SHARE:
            self._calm_updates = 0
            if self.ml_weight != WEAK:
                self.ml_weight = WEAK
                self.changes.append({"time": now, "event": "fallback: ML evidence weak (needs corroboration)",
                                     "flagged_share": round(self.flagged_share, 3), "drift": self.drift})
                logger.warning("ML fallback: %.0f%% of vehicles flagged under drift", 100 * self.flagged_share)
        elif self.ml_weight != full:
            calm = self.drift != "drift" and self.flagged_share < config.ADAPT_FALLBACK_SHARE / 2
            self._calm_updates = self._calm_updates + 1 if calm else 0
            if self._calm_updates >= config.ADAPT_RECOVER_UPDATES:
                self.ml_weight = full
                self.changes.append({"time": now, "event": "ML evidence back to full weight",
                                     "flagged_share": round(self.flagged_share, 3), "drift": self.drift})

    def _set(self, threshold: float, now: float, reason: str) -> None:
        self.changes.append({"time": now, "from": round(self.threshold, 4), "to": round(threshold, 4),
                             "reason": reason, "drift": self.drift})
        logger.info("ML threshold %.4f -> %.4f (%s)", self.threshold, threshold, reason)
        self.threshold = threshold

    # ── operator actions ─────────────────────────────────────────────────────

    def reset(self, now: float) -> None:
        if self.threshold != self.t0:
            self._set(self.t0, now, "reset to the trained threshold")
        self.ml_weight = config.ML_EVIDENCE_WEIGHT

    def promote(self, now: float) -> dict:
        if self.shadow is None:
            return {"promoted": False, "reasons": ["no candidate model in shadow"]}
        ok, reasons = self.shadow.gate()
        if not ok:
            return {"promoted": False, "reasons": reasons, "shadow": self.shadow.rates()}
        self._previous = (self.detector, self.reference, self.t0, self.threshold)
        cand = self.shadow
        self.detector = cand.candidate
        self.reference = cand.reference or self.reference
        self.t0 = self.threshold = float(self.detector.threshold)
        self.shadow = None
        for v in self._vehicles.values():
            v.samples.clear()
        self.changes.append({"time": now, "event": "promoted candidate model", "shadow": cand.rates()})
        return {"promoted": True, "shadow": cand.rates()}

    def rollback(self, now: float) -> dict:
        if self._previous is None:
            return {"rolled_back": False, "reason": "nothing to roll back"}
        self.detector, self.reference, self.t0, self.threshold = self._previous
        self._previous = None
        for v in self._vehicles.values():
            v.samples.clear()
        self.changes.append({"time": now, "event": "rolled back to the previous model"})
        return {"rolled_back": True}

    def status(self) -> dict:
        return {
            "state": self.state, "reason": self.reason,
            "ml_mode": "full" if self.ml_weight == config.ML_EVIDENCE_WEIGHT else "fallback",
            "ml_weight": self.ml_weight, "flagged_vehicle_share": self.flagged_share,
            "threshold": round(self.threshold, 4), "trained_threshold": round(self.t0, 4),
            "bounds": [round(sigmoid(logit(self.t0) - config.ADAPT_MAX_DOWN_LOGIT), 4),
                       round(sigmoid(logit(self.t0) + config.ADAPT_MAX_UP_LOGIT), 4)],
            "score_shift_logit": self.score_shift, "drift": self.drift,
            "psi": {k: round(v, 4) for k, v in self.psi.items()},
            "tracked_vehicles": len(self._vehicles), "updates": self.updates,
            "recent_changes": list(self.changes)[-20:],
            "shadow": None if self.shadow is None else dict(self.shadow.rates(), gate=self.shadow.gate()),
            "can_roll_back": self._previous is not None,
        }
