"""
Message rate: which CAMs are analysed in full, and which vehicles send too fast.

CAMs may be sent at 1-10 Hz, but the motion features and the classifier compare
messages about one second apart (at 0.1 s, GPS noise is as large as the motion).
So every CAM gets the checks that need no history of motion (signature, CRL, time,
replay, value ranges) and the two below, but only about one per vehicle and second
goes on to the physics checks and the ML layer. Which one is random (0.5-0.8 s after
the last one), so a sender cannot tell which messages it may falsify unseen.

  beacon_rate   the sender's own time stamps are closer than the legal rate allows,
                or far more messages than that arrive
  jump checks   a skipped message contradicts the last analysed one: position, speed
                or heading changed more than a vehicle can within that time

With `max_hz` = 1 (VeReMi, whose vehicles all send at 1 Hz) every message is analysed
and nothing here acts; the physics layer's own 1 Hz `beacon_rate` rule applies.
"""

from __future__ import annotations

import math
import random
from collections import deque
from dataclasses import dataclass, field

from ids import config
from ids.core.evidence import WEAK, Evidence
from ids.core.schema import BSM
from ids.core.state import VehicleTable


@dataclass
class _Sender:
    last_analysed: float = float("-inf")
    wait: float = 0.0
    last_send: float = float("-inf")
    arrivals: deque = field(default_factory=deque)


class BeaconMonitor:
    def __init__(self, max_hz: float, seed: int | None = None):
        self.max_hz = max_hz
        self.active = max_hz > 1.0
        self._rng = random.Random(seed) if seed is not None else random.SystemRandom()
        self._senders: VehicleTable[_Sender] = VehicleTable(_Sender)

    def due(self, bsm: BSM) -> bool:
        """Is it time to analyse this sender again? (`analysed` must be called if it is.)"""
        s = self._senders.touch(bsm.sender_id, bsm.recv_time)
        return bsm.recv_time - s.last_analysed >= s.wait

    def analysed(self, bsm: BSM) -> None:
        s = self._senders.touch(bsm.sender_id, bsm.recv_time)
        s.last_analysed = bsm.recv_time
        s.wait = self._rng.uniform(config.ANALYSE_MIN_S, config.ANALYSE_MAX_S)

    def check(self, bsm: BSM, last: BSM | None) -> list[Evidence]:
        """`last`: the sender's last analysed message."""
        ev: list[Evidence] = []
        s = self._senders.touch(bsm.sender_id, bsm.recv_time)
        gap = bsm.send_time - s.last_send
        s.last_send = max(s.last_send, bsm.send_time)
        s.arrivals.append(bsm.recv_time)
        while bsm.recv_time - s.arrivals[0] > config.RATE_WINDOW_S:
            s.arrivals.popleft()
        if 0.0 < gap < config.MIN_SEND_GAP_FRACTION / self.max_hz:
            ev.append(Evidence("beacon_rate", WEAK, f"messages {gap:.3f}s apart (at most {self.max_hz:g} Hz allowed)"))
        elif len(s.arrivals) > config.MAX_RATE_FACTOR * self.max_hz * config.RATE_WINDOW_S:
            ev.append(Evidence("beacon_rate", WEAK, f"{len(s.arrivals)} messages in {config.RATE_WINDOW_S:g}s"))
        if last is not None:
            self._check_jump(bsm, last, ev)
        return ev

    @staticmethod
    def _check_jump(bsm: BSM, last: BSM, ev: list[Evidence]) -> None:
        dt = bsm.send_time - last.send_time
        if not 0.0 < dt <= config.FRESH_PREV_S:
            return
        h = math.radians(last.heading)
        err = math.hypot(bsm.x - last.x - last.speed * math.sin(h) * dt, bsm.y - last.y - last.speed * math.cos(h) * dt)
        if err > config.MAX_KINEMATIC_ERR_M:
            ev.append(Evidence("position_jump", WEAK, f"{err:.1f} m from predicted position"))
        dv = abs(bsm.speed - last.speed)
        if dv > config.MAX_SPEED_INCONSISTENCY + config.MAX_ABS_ACCEL * dt:
            ev.append(Evidence("speed_mismatch", WEAK, f"speed changed by {dv:.1f} m/s in {dt:.1f}s"))
        turn = abs((bsm.heading - last.heading + 180.0) % 360.0 - 180.0)
        if turn > config.MAX_HEADING_JUMP_DEG and min(bsm.speed, last.speed) > 2.0:
            ev.append(Evidence("heading_mismatch", WEAK, f"heading changed by {turn:.0f}° in {dt:.1f}s"))
