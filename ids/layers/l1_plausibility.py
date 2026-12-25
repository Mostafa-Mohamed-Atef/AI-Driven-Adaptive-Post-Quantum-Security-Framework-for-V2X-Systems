"""
L1 — deterministic plausibility checks that turn a message into evidence.

Nothing here raises an alert on its own: fusion (ids/layers/l3_fusion.py) accumulates
evidence per sender and decides. Thresholds live in ids/config.py and were
calibrated on VeReMi NextGen benign traffic.
"""

from __future__ import annotations

from collections import OrderedDict

from ids import config
from ids.core.evidence import STRONG, WEAK, Evidence
from ids.core.features import MessageFeatures
from ids.core.schema import BSM


class PlausibilityChecker:
    def __init__(self, replay_cache_size: int = config.REPLAY_CACHE_SIZE):
        self._seen_signatures: OrderedDict[str, float] = OrderedDict()
        self._cache_size = replay_cache_size

    def check(self, bsm: BSM, feats: MessageFeatures | None) -> list[Evidence]:
        ev: list[Evidence] = []
        self._check_time(bsm, ev)
        self._check_replay(bsm, ev)
        if bsm.has_kinematics:
            self._check_range(bsm, ev)
        if feats is not None:
            self._check_physics(feats, ev)
        return ev

    def physics(self, feats: MessageFeatures) -> list[Evidence]:
        """The checks that need the sender's previous message."""
        ev: list[Evidence] = []
        self._check_physics(feats, ev)
        return ev

    # ── checks ───────────────────────────────────────────────────────────────

    @staticmethod
    def _check_time(bsm: BSM, ev: list[Evidence]) -> None:
        latency = bsm.recv_time - bsm.send_time
        if latency < -config.MAX_FUTURE_S:
            ev.append(Evidence("future_timestamp", STRONG,
                               f"sent {-latency:.2f}s in the future"))
        elif latency > config.MAX_LATENCY_S:
            ev.append(Evidence("stale_message", WEAK,
                               f"latency {latency:.2f}s > {config.MAX_LATENCY_S}s"))

    def _check_replay(self, bsm: BSM, ev: list[Evidence]) -> None:
        if not bsm.signature:
            return
        first = self._seen_signatures.get(bsm.signature)
        if first is not None:
            ev.append(Evidence("replay", STRONG,
                               f"signature first seen {bsm.recv_time - first:.1f}s ago"))
            return
        self._seen_signatures[bsm.signature] = bsm.recv_time
        if len(self._seen_signatures) > self._cache_size:
            self._seen_signatures.popitem(last=False)

    @staticmethod
    def _check_range(bsm: BSM, ev: list[Evidence]) -> None:
        if not (0.0 <= bsm.speed <= config.MAX_SPEED_MPS):
            ev.append(Evidence("implausible_speed", STRONG, f"speed {bsm.speed:.1f} m/s"))
        if bsm.accel is not None and abs(bsm.accel) > config.MAX_ABS_ACCEL:
            ev.append(Evidence("implausible_accel", STRONG, f"accel {bsm.accel:.1f} m/s²"))

    @staticmethod
    def _check_physics(f: MessageFeatures, ev: list[Evidence]) -> None:
        if f.closest_now < config.MIN_NEIGHBOR_DIST_M:
            ev.append(Evidence("position_overlap", WEAK,
                               f"{f.closest_now:.1f} m from another vehicle"))
        if not f["has_prev"]:
            return
        if f["beacon_interval"] < config.MIN_BEACON_INTERVAL_S:
            ev.append(Evidence("beacon_rate", WEAK,
                               f"beacon interval {f['beacon_interval']:.2f}s"))
        if f["beacon_interval"] > config.FRESH_PREV_S:
            return  # previous state too old to predict from
        if f["kinematic_error"] > config.MAX_KINEMATIC_ERR_M:
            ev.append(Evidence("position_jump", WEAK,
                               f"{f['kinematic_error']:.1f} m from predicted position"))
        if f["speed_consistency"] > config.MAX_SPEED_INCONSISTENCY:
            ev.append(Evidence("speed_mismatch", WEAK,
                               f"claimed speed off by {f['speed_consistency']:.1f} m/s"))
        if (f["displacement"] >= config.MIN_DISPLACEMENT_FOR_HEADING_M
                and f["heading_consistency"] > config.MAX_HEADING_INCONSISTENCY_DEG):
            ev.append(Evidence("heading_mismatch", WEAK,
                               f"heading off movement by {f['heading_consistency']:.0f}°"))
        if f["accel_consistency"] > config.MAX_ACCEL_INCONSISTENCY:
            ev.append(Evidence("accel_mismatch", WEAK,
                               f"claimed accel off by {f['accel_consistency']:.1f} m/s²"))
