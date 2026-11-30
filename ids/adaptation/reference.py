"""
Reference profile of benign traffic for a deployed model, saved next to it as
`adaptation_ref.json`: the benign score quantile (logit) the threshold
controller compares against, and quantile-binned histograms of a few window
features for the drift monitor (PSI).
"""

from __future__ import annotations

import json
import math
import os
from dataclasses import dataclass

import numpy as np

from ids import config
from ids.core.features import WINDOW_FEATURES

REFERENCE_FILE = "adaptation_ref.json"

# Features watched for drift: the physics consistency the model relies on most,
# the road-map fit, traffic density and speed.
DRIFT_FEATURES = [
    "kinematic_error_mean", "speed_consistency_mean", "heading_consistency_mean",
    "accel_consistency_mean", "map_heading_dev_mean", "neighbor_count_mean", "speed_mean",
]
_DRIFT_IDX = [WINDOW_FEATURES.index(f) for f in DRIFT_FEATURES]
N_BINS = 10
_EPS = 1e-6


def logit(p: float) -> float:
    p = min(max(p, _EPS), 1.0 - _EPS)
    return math.log(p / (1.0 - p))


def sigmoid(x: float) -> float:
    return 1.0 / (1.0 + math.exp(-x))


def drift_values(window: np.ndarray) -> np.ndarray:
    return np.nan_to_num(np.asarray(window, dtype=np.float64)[_DRIFT_IDX], nan=0.0)


@dataclass
class Reference:
    quantile: float                 # which benign score quantile is tracked
    score_quantile_logit: float     # its value on the reference benign traffic
    edges: dict                     # feature -> inner bin edges (N_BINS - 1)
    props: dict                     # feature -> reference bin proportions (N_BINS)
    n_messages: int
    source: str = ""

    def psi(self, values: np.ndarray) -> dict:
        """Population stability index per drift feature; `values` is (n, len(DRIFT_FEATURES))."""
        out = {}
        for j, f in enumerate(DRIFT_FEATURES):
            counts = np.bincount(np.searchsorted(self.edges[f], values[:, j], side="right"), minlength=N_BINS)
            live = np.clip(counts / max(len(values), 1), _EPS, None)
            ref = np.clip(np.asarray(self.props[f]), _EPS, None)
            out[f] = float(np.sum((live - ref) * np.log(live / ref)))
        return out

    def save(self, artifact_dir: str) -> None:
        with open(os.path.join(artifact_dir, REFERENCE_FILE), "w", encoding="utf-8") as fh:
            json.dump(dict(self.__dict__, edges={k: np.asarray(v).tolist() for k, v in self.edges.items()}),
                      fh, indent=1)

    @classmethod
    def load(cls, artifact_dir: str) -> "Reference | None":
        path = os.path.join(artifact_dir, REFERENCE_FILE)
        if not os.path.exists(path):
            return None
        with open(path, encoding="utf-8") as fh:
            raw = json.load(fh)
        raw["edges"] = {k: np.asarray(v) for k, v in raw["edges"].items()}
        return cls(**raw)


def build_reference_from_stream(detector, windows, scores, senders, times, source: str = "") -> Reference:
    """Replay benign traffic (time-ordered) through the live sampling of
    AdaptationManager and summarise what it saw: the median of the per-update
    benign score quantile, and the pooled drift-feature values. Live and
    reference statistics are then computed the same way."""
    from ids.adaptation.manager import AdaptationManager
    mgr = AdaptationManager(detector, None)
    for w, s, sid, t in zip(windows, scores, senders, times):
        mgr.observe(str(sid), float(t), w, float(s), [], None)
    if not mgr.collected:
        raise ValueError("too little benign traffic for a reference (see ADAPT_MIN_VEHICLES)")
    qs = [q for q, _ in mgr.collected]
    vals = np.concatenate([v for _, v in mgr.collected])
    ref = _histograms(vals)
    return Reference(quantile=config.ADAPT_QUANTILE, score_quantile_logit=float(np.median(qs)),
                     edges=ref[0], props=ref[1], n_messages=int(len(windows)), source=source)


def _histograms(vals: np.ndarray):
    edges, props = {}, {}
    for j, f in enumerate(DRIFT_FEATURES):
        e = np.unique(np.quantile(vals[:, j], np.linspace(0, 1, N_BINS + 1)[1:-1]))
        counts = np.bincount(np.searchsorted(e, vals[:, j], side="right"), minlength=N_BINS)
        edges[f], props[f] = e.tolist(), (counts / len(vals)).tolist()
    return edges, props


def build_reference(windows: np.ndarray, scores: np.ndarray, source: str = "",
                    quantile: float = config.ADAPT_QUANTILE) -> Reference:
    """From benign window features and the model's scores on them, all messages
    weighted equally (tests; the deployed reference uses build_reference_from_stream)."""
    vals = np.nan_to_num(np.asarray(windows, dtype=np.float64)[:, _DRIFT_IDX], nan=0.0)
    edges, props = {}, {}
    for j, f in enumerate(DRIFT_FEATURES):
        e = np.unique(np.quantile(vals[:, j], np.linspace(0, 1, N_BINS + 1)[1:-1]))
        counts = np.bincount(np.searchsorted(e, vals[:, j], side="right"), minlength=N_BINS)
        edges[f], props[f] = e.tolist(), (counts / len(vals)).tolist()
    q = float(np.quantile([logit(s) for s in scores], quantile))
    return Reference(quantile=quantile, score_quantile_logit=q, edges=edges, props=props,
                     n_messages=int(len(vals)), source=source)
