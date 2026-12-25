"""
L3 — evidence fusion.

Evidence from all layers is accumulated per sender over a sliding window of
receive time. Each kind of evidence contributes at most its own weight (a
weak check that keeps firing is still one weak observation, which needs a
different kind to corroborate it) except kinds in `CUMULATIVE_KINDS`, whose
repetition is itself the attack (flooding), and except a weak kind that is
*sustained* — present in nearly every message of the window (a constant
speed offset, say). Noise is intermittent; a lie that never stops is not. When the score reaches
`ALERT_SCORE` one alert is raised for that sender, listing every contributing
piece of evidence; the sender is then quiet for `ALERT_COOLDOWN_S`. One alert
per vehicle per window, never one per detector.
"""

from __future__ import annotations

import time
import uuid
from collections import deque
from dataclasses import dataclass, field

from ids import config
from ids.core.evidence import STRONG, Evidence
from ids.core.schema import BSM
from ids.core.state import VehicleTable


# Kinds whose repetition is itself the signature: flooding, and sustained
# acceleration lies (rarely seen in benign VeReMi traffic, unlike position noise).
CUMULATIVE_KINDS = frozenset({"beacon_rate", "accel_mismatch"})


def sustained_kinds(items, n_messages: int,
                    min_msgs: int = config.SUSTAINED_WEAK_MIN_MSGS,
                    fraction: float = config.SUSTAINED_WEAK_FRACTION) -> set[str]:
    """Kinds seen in >= `fraction` of the sender's `n_messages` in the window (and >= `min_msgs`)."""
    if min_msgs <= 0 or n_messages < min_msgs:
        return set()
    times: dict[str, set] = {}
    for t, ev in items:
        times.setdefault(ev.kind, set()).add(t)
    return {k for k, ts in times.items() if len(ts) >= min_msgs and len(ts) >= fraction * n_messages}


def fused_score(items, n_messages: int = 0) -> float:
    """Score of (recv_time, Evidence) items: per-kind max, except cumulative kinds;
    a sustained kind (see `sustained_kinds`) weighs at least STRONG."""
    sustained = sustained_kinds(items, n_messages) if n_messages else set()
    per_kind: dict[str, float] = {}
    total = 0.0
    for _, ev in items:
        if ev.kind in CUMULATIVE_KINDS:
            total += ev.weight
        else:
            w = max(ev.weight, STRONG) if ev.kind in sustained else ev.weight
            per_kind[ev.kind] = max(per_kind.get(ev.kind, 0.0), w)
    return total + sum(per_kind.values())


@dataclass
class _Track:
    evidence: deque = field(default_factory=deque)   # (recv_time, Evidence)
    messages: deque = field(default_factory=deque)   # recv_time of every message in the window
    last_alert: float = float("-inf")
    certificate_id: str = ""


def severity(score: float, layers: set[str]) -> str:
    if "crypto" in layers or score >= 3.0:
        return "critical"
    if score >= 2.0 or len(layers) >= 2:
        return "high"
    return "medium"


class EvidenceFusion:
    def __init__(self, window_s: float = config.EVIDENCE_WINDOW_S,
                 alert_score: float = config.ALERT_SCORE,
                 cooldown_s: float = config.ALERT_COOLDOWN_S):
        self._window = window_s
        self._alert_score = alert_score
        self._cooldown = cooldown_s
        self._tracks: VehicleTable[_Track] = VehicleTable(_Track)

    def add(self, bsm: BSM, evidence: list[Evidence], count: bool = True) -> dict | None:
        """Record evidence for `bsm`'s sender; return an alert dict if one fires.
        `count=False`: a message that was not analysed in full (core/beacons.py) and showed
        nothing; it must not dilute the share of messages a sustained lie appears in."""
        now = bsm.recv_time
        track = self._tracks.touch(bsm.sender_id, now)
        if bsm.certificate_id and bsm.certificate_id != track.certificate_id:
            # New pseudonym certificate: evidence belongs to the certificate it was
            # observed under (the MA revokes certificates), so start afresh.
            if track.certificate_id:
                track.evidence.clear()
                track.messages.clear()
                track.last_alert = float("-inf")
            track.certificate_id = bsm.certificate_id
        if count:
            track.messages.append(now)
        for ev in evidence:
            track.evidence.append((now, ev))
        while track.evidence and now - track.evidence[0][0] > self._window:
            track.evidence.popleft()
        while track.messages and now - track.messages[0] > self._window:
            track.messages.popleft()

        score = fused_score(track.evidence, len(track.messages))
        if score < self._alert_score or now - track.last_alert < self._cooldown:
            return None

        track.last_alert = now
        items = list(track.evidence)
        sustained = sorted(sustained_kinds(items, len(track.messages)))
        track.evidence.clear()
        track.messages.clear()
        layers = {ev.layer for _, ev in items}
        kinds = sorted({ev.kind for _, ev in items})
        return {
            "alert_id": uuid.uuid4().hex,
            "vehicle_id": bsm.sender_id,
            "certificate_id": track.certificate_id,
            "score": round(score, 3),
            "severity": severity(score, layers),
            "attack_type": kinds[0] if len(kinds) == 1 else "multiple",
            "kinds": kinds,
            "layers": sorted(layers),
            "sustained_kinds": sustained,
            "evidence": [dict(ev.to_dict(), recv_time=t) for t, ev in items],
            "first_evidence_time": items[0][0],
            "timestamp": time.time(),
            "description": "; ".join(ev.detail for _, ev in items[:5]),
        }

    def current_score(self, sender_id: str, now: float) -> float:
        track = self._tracks.get(sender_id)
        if track is None:
            return 0.0
        return fused_score([(t, ev) for t, ev in track.evidence if now - t <= self._window],
                           sum(now - t <= self._window for t in track.messages))
