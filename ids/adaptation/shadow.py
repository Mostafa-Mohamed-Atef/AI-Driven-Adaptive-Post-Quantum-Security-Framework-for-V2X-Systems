"""
Shadow evaluation of a candidate model: it scores the same live windows as the
active model but never produces evidence. A promotion is allowed only when the
gate passes:

  * enough live messages were scored (SHADOW_MIN_MSGS);
  * on presumed-benign traffic the candidate flags no more often than
    SHADOW_MAX_BENIGN_FLAG_RATIO x the active model (+0.1 percentage point);
  * on traffic from vehicles with corroborated alerts (independent evidence of
    an attack) it keeps >= SHADOW_MIN_ATTACK_RECALL_RATIO of the active model's
    flag rate, when there were at least 50 such messages.

The candidate must use the same road map as the active model: features are
computed once, with the active model's map.
"""

from __future__ import annotations

import numpy as np

from ids import config

MIN_ATTACK_MSGS = 50


def same_road_map(a, b) -> bool:
    if a is None or b is None:
        return a is None and b is None
    if a.cell_m != b.cell_m or a._cells.keys() != b._cells.keys():
        return False
    return all(np.array_equal(a._cells[k], b._cells[k]) for k in a._cells)


class ShadowEvaluator:
    def __init__(self, candidate, reference=None):
        self.candidate, self.reference = candidate, reference
        self.n = self.agree = 0
        self.benign_n = self.benign_active = self.benign_cand = 0
        self.attack_n = self.attack_active = self.attack_cand = 0

    def observe(self, window: np.ndarray, active_flag: bool, presumed_benign: bool, corroborated: bool) -> None:
        cand = self.candidate.score(window) >= self.candidate.threshold
        self.n += 1
        self.agree += int(cand == active_flag)
        if presumed_benign:
            self.benign_n += 1
            self.benign_active += int(active_flag)
            self.benign_cand += int(cand)
        if corroborated:
            self.attack_n += 1
            self.attack_active += int(active_flag)
            self.attack_cand += int(cand)

    def rates(self) -> dict:
        r = lambda a, n: a / n if n else None  # noqa: E731
        return {"messages": self.n, "agreement": r(self.agree, self.n),
                "benign_messages": self.benign_n,
                "benign_flag_rate_active": r(self.benign_active, self.benign_n),
                "benign_flag_rate_candidate": r(self.benign_cand, self.benign_n),
                "attack_messages": self.attack_n,
                "attack_flag_rate_active": r(self.attack_active, self.attack_n),
                "attack_flag_rate_candidate": r(self.attack_cand, self.attack_n)}

    def gate(self) -> tuple[bool, list[str]]:
        reasons = []
        if self.n < config.SHADOW_MIN_MSGS:
            reasons.append(f"only {self.n} of {config.SHADOW_MIN_MSGS} messages scored in shadow")
        if self.benign_n:
            a, c = self.benign_active / self.benign_n, self.benign_cand / self.benign_n
            if c > max(a * config.SHADOW_MAX_BENIGN_FLAG_RATIO, a + 0.001):
                reasons.append(f"candidate flags {c:.2%} of presumed-benign messages vs {a:.2%} for the active model")
        else:
            reasons.append("no presumed-benign traffic scored yet")
        if self.attack_n >= MIN_ATTACK_MSGS and self.attack_active:
            a, c = self.attack_active / self.attack_n, self.attack_cand / self.attack_n
            if c < a * config.SHADOW_MIN_ATTACK_RECALL_RATIO:
                reasons.append(f"candidate flags {c:.2%} of corroborated-attacker messages vs {a:.2%}")
        return not reasons, reasons
