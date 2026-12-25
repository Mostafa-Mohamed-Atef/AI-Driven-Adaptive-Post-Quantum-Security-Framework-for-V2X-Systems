"""
Feature contract — the single definition of IDS features.

Both the live service and offline training compute features by feeding BSMs,
in receive-time order, through `FeatureExtractor`. Training never re-implements
these formulas (`extract_veremi` just replays dataset rows through the same
extractor), so train/serve skew is impossible by construction.

Per-message features (`MESSAGE_FEATURES`) use only what a receiver observes:
the message itself, the sender's previous message, the latest messages of
nearby senders, and — when a `RoadMap` is supplied — how the message compares
with normal traffic at that place (ids/core/roadmap.py). Absolute position is
deliberately *not* a feature; the map turns position into "on the road, in the
right direction, at a normal speed for here". Without a map the map features
are NaN (XGBoost treats them as missing).

Window features (`WINDOW_FEATURES`) aggregate up to the last `WINDOW_SIZE`
message vectors of one sender (mean / std / max / last) plus `history_len`.
They exist from a sender's first message, so short-lived identities (Sybil
ghosts) are scored too.
"""

from __future__ import annotations

import math
import warnings
from collections import deque
from dataclasses import dataclass, field

import numpy as np

from ids import config
from ids.core.roadmap import MAP_FEATURES, RoadMap, query_or_nan
from ids.core.schema import BSM
from ids.core.state import VehicleTable

MESSAGE_FEATURES = [
    "speed",               # m/s, as claimed
    "accel",               # m/s², as claimed
    "latency",             # recv_time - send_time (s)
    "beacon_interval",     # recv_time - previous recv_time of this sender (s)
    "pos_conf",            # claimed confidence values
    "spd_conf",
    "hed_conf",
    "acl_conf",
    "displacement",        # metres moved since previous message
    "kinematic_error",     # |actual - predicted position| (m), prediction from previous state
    "speed_consistency",   # |position-implied speed - claimed speed| (m/s)
    "heading_consistency", # angle between movement direction and claimed heading (deg)
    "accel_consistency",   # |speed-delta accel - claimed accel| (m/s²)
    "speed_delta",         # speed - previous speed (m/s)
    "heading_delta",       # signed heading change (deg, -180..180)
    "neighbor_count",      # other senders heard within range recently
    "min_neighbor_dist",   # metres to the closest of them (range if none)
    "has_prev",            # 1 if a previous message from this sender exists
] + MAP_FEATURES
WINDOW_STATS = ["mean", "std", "max", "last"]
WINDOW_FEATURES = [f"{f}_{s}" for f in MESSAGE_FEATURES for s in WINDOW_STATS] + ["history_len"]

_IDX = {name: i for i, name in enumerate(MESSAGE_FEATURES)}


def idx(name: str) -> int:
    return _IDX[name]


@dataclass
class MessageFeatures:
    vector: np.ndarray            # shape (len(MESSAGE_FEATURES),)
    window: np.ndarray            # shape (len(WINDOW_FEATURES),), over the history so far
    # Metres to the closest neighbour at the moment this message was sent, for the
    # position_overlap check only. Not a model input: `min_neighbor_dist` compares with
    # where the neighbour was at its last message, up to NEIGHBOR_RECENCY_S earlier, so
    # a car driving over the spot its leader has just left looks 0 m away.
    closest_now: float = math.inf

    def __getitem__(self, name: str) -> float:
        return float(self.vector[_IDX[name]])


@dataclass
class _SenderState:
    last: BSM | None = None
    cell: tuple[int, int] | None = None
    history: deque = field(default_factory=lambda: deque(maxlen=config.WINDOW_SIZE))


def angle_diff(a: float, b: float) -> float:
    """Signed smallest difference a - b in degrees, in (-180, 180]."""
    d = (a - b + 180.0) % 360.0 - 180.0
    return 180.0 if d == -180.0 else d


def movement_heading(dx: float, dy: float) -> float:
    """Compass heading (deg) of a displacement with x east, y north."""
    return math.degrees(math.atan2(dx, dy)) % 360.0


class FeatureExtractor:
    """Streaming feature computation. Feed BSMs in receive-time order."""

    def __init__(self, window_size: int = config.WINDOW_SIZE,
                 neighbor_range: float = config.NEIGHBOR_RANGE_M,
                 neighbor_recency: float = config.NEIGHBOR_RECENCY_S,
                 ttl: float = config.VEHICLE_TTL_S,
                 max_vehicles: int = config.MAX_TRACKED_VEHICLES,
                 road_map: RoadMap | None = None):
        self.window_size = window_size
        self.road_map = road_map
        self._range = neighbor_range
        self._recency = neighbor_recency
        # grid cell -> {sender_id: its latest message}
        self._grid: dict[tuple[int, int], dict[str, BSM]] = {}
        self._senders: VehicleTable[_SenderState] = VehicleTable(
            lambda: _SenderState(history=deque(maxlen=window_size)),
            ttl=ttl, max_size=max_vehicles, on_evict=self._forget,
        )

    # ── public ───────────────────────────────────────────────────────────────

    def process(self, bsm: BSM, as_neighbour: bool = True) -> MessageFeatures | None:
        """Update state with `bsm` and return its features.

        Messages without kinematics (e.g. DENMs) update neighbour positions
        but produce no features. With `as_neighbour=False` (revoked senders) the
        sender itself is still judged, but other vehicles do not see it.
        """
        st = self._senders.touch(bsm.sender_id, bsm.recv_time)
        count, min_dist, closest_now = self._neighbours(bsm)
        if as_neighbour:
            self._register(bsm, st)
        else:
            self._hide(bsm.sender_id, st)
        if not bsm.has_kinematics:
            return None

        vec = self._message_vector(bsm, st.last, count, min_dist, self.road_map)
        st.last = bsm
        st.history.append(vec)
        return MessageFeatures(vec, window_vector(st.history), closest_now)

    def hide(self, sender_id: str) -> None:
        """Stop using the sender's reported position when judging other vehicles."""
        st = self._senders.get(sender_id)
        if st is not None:
            self._hide(sender_id, st)

    def last_message(self, sender_id: str) -> BSM | None:
        """The sender's last processed message with kinematics."""
        st = self._senders.get(sender_id)
        return st.last if st is not None else None

    def tracked_vehicles(self) -> int:
        return len(self._senders)

    def purge(self, now: float) -> None:
        self._senders.purge(now)

    # ── internals ────────────────────────────────────────────────────────────

    def _cell(self, x: float, y: float) -> tuple[int, int]:
        return int(math.floor(x / self._range)), int(math.floor(y / self._range))

    def _neighbours(self, bsm: BSM) -> tuple[int, float, float]:
        cx, cy = self._cell(bsm.x, bsm.y)
        count, best, best_now = 0, self._range, math.inf
        for gx in (cx - 1, cx, cx + 1):
            for gy in (cy - 1, cy, cy + 1):
                for sid, other in self._grid.get((gx, gy), {}).items():
                    if sid == bsm.sender_id or bsm.recv_time - other.recv_time > self._recency:
                        continue
                    d = math.hypot(other.x - bsm.x, other.y - bsm.y)
                    if d <= self._range:
                        count += 1
                        best = min(best, d)
                        best_now = min(best_now, self._distance_now(bsm, other))
        return count, best, best_now

    def _distance_now(self, bsm: BSM, other: BSM) -> float:
        """Distance to `other`, moved along its claimed velocity to `bsm`'s send time."""
        dt = max(-self._recency, min(self._recency, bsm.send_time - other.send_time))
        step = other.speed * dt if other.has_kinematics else 0.0
        h = math.radians(other.heading) if step else 0.0
        return math.hypot(other.x + step * math.sin(h) - bsm.x, other.y + step * math.cos(h) - bsm.y)

    def _register(self, bsm: BSM, st: _SenderState) -> None:
        cell = self._cell(bsm.x, bsm.y)
        if st.cell is not None and st.cell != cell:
            self._drop_from_cell(bsm.sender_id, st.cell)
        self._grid.setdefault(cell, {})[bsm.sender_id] = bsm
        st.cell = cell

    def _drop_from_cell(self, sender_id: str, cell: tuple[int, int]) -> None:
        bucket = self._grid.get(cell)
        if bucket is not None:
            bucket.pop(sender_id, None)
            if not bucket:
                del self._grid[cell]

    def _hide(self, sender_id: str, st: _SenderState) -> None:
        if st.cell is not None:
            self._drop_from_cell(sender_id, st.cell)
            st.cell = None

    def _forget(self, sender_id: str, st: _SenderState) -> None:
        self._hide(sender_id, st)

    @staticmethod
    def _message_vector(bsm: BSM, prev: BSM | None, n_count: int, n_min: float,
                        road_map: RoadMap | None = None) -> np.ndarray:
        v = np.zeros(len(MESSAGE_FEATURES), dtype=np.float64)
        m = query_or_nan(road_map, bsm.x, bsm.y, bsm.heading)
        for name, value in zip(MAP_FEATURES, m):
            v[_IDX[name]] = value
        v[_IDX["speed"]] = bsm.speed
        v[_IDX["accel"]] = bsm.accel or 0.0
        v[_IDX["latency"]] = bsm.recv_time - bsm.send_time
        v[_IDX["pos_conf"]] = bsm.pos_conf
        v[_IDX["spd_conf"]] = bsm.spd_conf
        v[_IDX["hed_conf"]] = bsm.hed_conf
        v[_IDX["acl_conf"]] = bsm.acl_conf
        v[_IDX["neighbor_count"]] = n_count
        v[_IDX["min_neighbor_dist"]] = n_min

        if prev is not None:
            dt = max(bsm.send_time - prev.send_time, config.MIN_DT_S)
            dx, dy = bsm.x - prev.x, bsm.y - prev.y
            dist = math.hypot(dx, dy)
            h_prev = math.radians(prev.heading)
            ex = prev.speed * math.sin(h_prev) * dt
            ey = prev.speed * math.cos(h_prev) * dt
            claimed_accel = bsm.accel if bsm.accel is not None else 0.0

            v[_IDX["beacon_interval"]] = bsm.recv_time - prev.recv_time
            v[_IDX["displacement"]] = dist
            v[_IDX["kinematic_error"]] = math.hypot(dx - ex, dy - ey)
            v[_IDX["speed_consistency"]] = abs(dist / dt - bsm.speed)
            if dist >= config.MIN_DISPLACEMENT_FOR_HEADING_M:
                v[_IDX["heading_consistency"]] = abs(angle_diff(movement_heading(dx, dy), bsm.heading))
            v[_IDX["accel_consistency"]] = abs((bsm.speed - prev.speed) / dt - claimed_accel)
            v[_IDX["speed_delta"]] = bsm.speed - prev.speed
            v[_IDX["heading_delta"]] = angle_diff(bsm.heading, prev.heading)
            v[_IDX["has_prev"]] = 1.0

        np.clip(v, -config.FEATURE_CLIP, config.FEATURE_CLIP, out=v)
        return v


def window_vector(history) -> np.ndarray:
    """Aggregate message vectors (1..WINDOW_SIZE of them) into one window vector."""
    m = np.asarray(history, dtype=np.float64)
    if np.isnan(m).any():  # map features are NaN when no road map is loaded
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", RuntimeWarning)
            stats = np.stack([np.nanmean(m, axis=0), np.nanstd(m, axis=0), np.nanmax(m, axis=0), m[-1]], axis=1)
    else:
        stats = np.stack([m.mean(axis=0), m.std(axis=0), m.max(axis=0), m[-1]], axis=1)
    # ordered feature-major, matching WINDOW_FEATURES
    return np.concatenate([stats.reshape(-1), [float(len(m))]])


# ── Offline: VeReMi NextGen ──────────────────────────────────────────────────

def veremi_row_to_bsm(row) -> BSM:
    """Convert one row of dataset/veremi_ng_train.csv (see convert_veremi_nextgen.py).

    Dataset conventions: pos in metres, spd m/s, hed compass degrees,
    rcvTime in nanoseconds, `inter_msg_gap` = rcvTime - sendTime in seconds,
    *_noise = the sender's claimed confidence values.
    """
    recv = row.rcvTime / 1e9
    return BSM(
        sender_id=str(row.sender_id), message_type="CAM",
        send_time=recv - row.inter_msg_gap, recv_time=recv,
        x=float(row.pos_x), y=float(row.pos_y),
        speed=float(row.spd), heading=float(row.hed) % 360.0, accel=float(row.acl),
        pos_conf=float(row.pos_noise_mag), spd_conf=float(row.spd_noise),
        hed_conf=float(row.hed_noise), acl_conf=float(row.acl_noise),
    )


def dedupe_veremi(df, scenario_col: str = "attack_type"):
    """Drop repeated receptions of the same broadcast.

    The CSV merges logs of several receivers, so ~50 % of rows are the same
    message heard twice (identical content, rcvTime ~300 ns apart). A single
    IDS hears each broadcast once, so keep the first reception only. A broadcast
    is identified by its sender and send time (ms), not by its content: in
    suddenStop and suddenConstantSpeed the dataset altered each receiver's copy
    separately, so two copies of one broadcast can claim different speeds or
    positions. Messages that repeat content at different times are kept.
    """
    send_ms = ((df["rcvTime"] - df["inter_msg_gap"] * 1e9) / 1e6).round().astype("int64")
    key = [c for c in (scenario_col, "sender_id") if c in df.columns] + ["_send_ms"]
    first = df.assign(_send_ms=send_ms).sort_values("rcvTime", kind="stable").drop_duplicates(subset=key).index
    return df.loc[df.index.isin(first)]


def build_veremi_road_map(df, senders=None, scenario_col: str = "attack_type",
                          cell_m: float = 5.0) -> RoadMap:
    """Learn the road map from benign messages (label 0) of `senders` only
    (pass the training vehicles, so test vehicles never shape the map).
    `df` must already be deduplicated."""
    part = df[df["label"] == 0]
    if senders is not None:
        part = part[part["sender_id"].astype(str).isin(set(map(str, senders)))]
    part = part.sort_values("rcvTime", kind="stable")
    first = ~part.duplicated(subset=[scenario_col, "sender_id"]) if scenario_col in part.columns \
        else ~part.duplicated(subset=["sender_id"])
    road_map = RoadMap(cell_m)
    for x, y, h, s, f in zip(part.pos_x.values, part.pos_y.values, part.hed.values % 360.0,
                             part.spd.values, first.values):
        road_map.add(float(x), float(y), float(h), float(s), bool(f))
    return road_map


def extract_veremi(df, scenario_col: str = "attack_type", window_only: bool = True,
                   dedupe: bool = True, road_map: RoadMap | None = None):
    """Replay a VeReMi NextGen frame through `FeatureExtractor`.

    Each scenario file is an independent simulation, so each gets its own
    extractor. Labels come from the per-message `label` column (attacker flag),
    never from the scenario name. Duplicate receptions are removed first
    (see `dedupe_veremi`). One row per message.

    Returns (X, y, meta): X has WINDOW_FEATURES columns (or MESSAGE_FEATURES if
    window_only=False), y is the label of the message, meta is a DataFrame with
    sender_id, scenario and recv_time per row.
    """
    import pandas as pd

    if dedupe:
        df = dedupe_veremi(df, scenario_col)
    rows_x, rows_y, meta = [], [], []
    groups = df.groupby(scenario_col, sort=True) if scenario_col in df.columns else [("all", df)]
    for scenario, part in groups:
        ext = FeatureExtractor(road_map=road_map)
        part = part.sort_values("rcvTime", kind="stable")
        for row in part.itertuples(index=False):
            feats = ext.process(veremi_row_to_bsm(row))
            if feats is None:
                continue
            x = feats.window if window_only else feats.vector
            rows_x.append(x)
            rows_y.append(int(row.label))
            meta.append((str(row.sender_id), scenario, row.rcvTime / 1e9))

    cols = WINDOW_FEATURES if window_only else MESSAGE_FEATURES
    X = np.asarray(rows_x, dtype=np.float32).reshape(-1, len(cols))
    y = np.asarray(rows_y, dtype=np.int8)
    meta_df = pd.DataFrame(meta, columns=["sender_id", "scenario", "recv_time"])
    return X, y, meta_df
