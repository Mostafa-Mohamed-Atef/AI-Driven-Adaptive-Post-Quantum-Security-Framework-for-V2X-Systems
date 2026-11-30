"""
Road map prior — the road geometry a roadside unit knows.

A grid of `cell_m` cells, each holding a histogram of travel directions and how
often vehicles *first appear* there (road entries). It stands in for the HD map
of the RSU's road and is learned from benign traffic of an attack-free
reference run. Directions are a histogram, not an average, because opposite
carriageways and ramps share cells. Deliberately *no* speed profile: a
per-location speed expectation would encode how particular vehicles drove,
not the road. A message is compared against the map:

    map_density      log(1 + benign messages nearby); 0 = off the road
    map_heading_dev  angle from the claimed heading to the nearest direction that
                     traffic commonly takes there (deg); large = wrong way / no lane
    map_entry_rate   share of benign messages nearby that were a vehicle's first

"Nearby" is the 3x3 cell neighbourhood, widened to 5x5 where traffic is thin.
The map ships with the model artifact.
"""

from __future__ import annotations

import math

import numpy as np

MAP_FEATURES = ["map_density", "map_heading_dev", "map_entry_rate"]
N_BINS = 16
BIN_DEG = 360.0 / N_BINS
MIN_SUPPORT = 30          # messages needed before trusting a 3x3 neighbourhood
MIN_DIR_SHARE = 0.05      # a direction is "common" with >= 5 % of nearby traffic ...
MIN_DIR_COUNT = 3         # ... and at least this many messages
_NAN = (float("nan"),) * len(MAP_FEATURES)
# cell vector layout: [count, first-appearances, dir counts x N_BINS, dir speed sums x N_BINS]
_COUNT, _FIRST, _DIRS, _SPEEDS = 0, 1, slice(2, 2 + N_BINS), slice(2 + N_BINS, 2 + 2 * N_BINS)
_WIDTH = 2 + 2 * N_BINS


def _bin(heading: float) -> int:
    return int((heading % 360.0) // BIN_DEG) % N_BINS


class RoadMap:
    def __init__(self, cell_m: float = 5.0):
        self.cell_m = cell_m
        self._cells: dict[tuple[int, int], np.ndarray] = {}

    def _key(self, x: float, y: float) -> tuple[int, int]:
        return int(math.floor(x / self.cell_m)), int(math.floor(y / self.cell_m))

    def add(self, x: float, y: float, heading: float, speed: float, first: bool) -> None:
        key = self._key(x, y)
        c = self._cells.get(key)
        if c is None:
            c = self._cells[key] = np.zeros(_WIDTH)
        b = _bin(heading)
        c[_COUNT] += 1.0
        c[_FIRST] += 1.0 if first else 0.0
        c[2 + b] += 1.0
        c[2 + N_BINS + b] += speed

    def _neighbourhood(self, cx: int, cy: int, r: int) -> np.ndarray:
        total = np.zeros(_WIDTH)
        for gx in range(cx - r, cx + r + 1):
            for gy in range(cy - r, cy + r + 1):
                c = self._cells.get((gx, gy))
                if c is not None:
                    total += c
        return total

    def query(self, x: float, y: float, heading: float) -> tuple[float, float, float]:
        cx, cy = self._key(x, y)
        agg = self._neighbourhood(cx, cy, 1)
        if agg[_COUNT] < MIN_SUPPORT:
            agg = self._neighbourhood(cx, cy, 2)
        n = agg[_COUNT]
        if n == 0:
            return 0.0, 180.0, 0.0

        dirs = agg[_DIRS]
        common = np.flatnonzero(dirs >= max(MIN_DIR_COUNT, MIN_DIR_SHARE * n))
        if common.size == 0:
            common = np.array([int(np.argmax(dirs))])
        centers = (common + 0.5) * BIN_DEG
        diffs = np.abs((heading - centers + 180.0) % 360.0 - 180.0)
        dev = max(0.0, float(diffs.min()) - BIN_DEG / 2)       # inside the bin counts as 0
        return math.log1p(n), dev, agg[_FIRST] / n

    def __len__(self) -> int:
        return len(self._cells)

    def save(self, path: str) -> None:
        keys = np.array(list(self._cells.keys()), dtype=np.int64).reshape(-1, 2)
        vals = np.array(list(self._cells.values()), dtype=np.float64).reshape(-1, _WIDTH)
        np.savez_compressed(path, cell_m=self.cell_m, n_bins=N_BINS, keys=keys, vals=vals)

    @classmethod
    def load(cls, path: str) -> "RoadMap":
        d = np.load(path)
        if int(d["n_bins"]) != N_BINS:
            raise ValueError(f"road map has {int(d['n_bins'])} direction bins, expected {N_BINS}")
        m = cls(float(d["cell_m"]))
        m._cells = {(int(k[0]), int(k[1])): v.copy() for k, v in zip(d["keys"], d["vals"])}
        return m


def query_or_nan(road_map: RoadMap | None, x, y, heading):
    return _NAN if road_map is None else road_map.query(x, y, heading)
