"""
L2 — ML detectors loaded from versioned artifacts.

An artifact directory holds `manifest.json` plus the model file:

    {"model": "xgboost", "file": "xgb_model.json",
     "feature_names": [... must equal features.WINDOW_FEATURES ...],
     "window_size": 20, "threshold": 0.5,
     "road_map": "road_map.npz",          # optional: the map the model was trained with
     "trained_on": "...", "created": "...", "metrics": {...}}

The road map belongs to the model: the service builds its FeatureExtractor
with the detector's map, so map features at serving time come from the same
map as in training.

A model whose manifest does not match the running feature contract is refused
(logged as an error) instead of being fed misaligned inputs.
"""

from __future__ import annotations

import json
import logging
import os
from dataclasses import dataclass

import numpy as np

from ids import config
from ids.core.features import WINDOW_FEATURES
from ids.core.roadmap import RoadMap

logger = logging.getLogger(__name__)

MANIFEST = "manifest.json"


class ArtifactError(RuntimeError):
    pass


@dataclass
class Manifest:
    model: str
    file: str
    feature_names: list[str]
    window_size: int
    threshold: float
    raw: dict
    road_map: str | None = None

    @classmethod
    def load(cls, artifact_dir: str) -> "Manifest":
        path = os.path.join(artifact_dir, MANIFEST)
        with open(path, encoding="utf-8") as fh:
            raw = json.load(fh)
        try:
            return cls(model=raw["model"], file=raw["file"],
                       feature_names=list(raw["feature_names"]),
                       window_size=int(raw["window_size"]),
                       threshold=float(raw["threshold"]), raw=raw,
                       road_map=raw.get("road_map"))
        except (KeyError, TypeError, ValueError) as exc:
            raise ArtifactError(f"invalid manifest {path}: {exc}") from exc

    def validate(self) -> None:
        if self.feature_names != WINDOW_FEATURES:
            missing = set(WINDOW_FEATURES) - set(self.feature_names)
            extra = set(self.feature_names) - set(WINDOW_FEATURES)
            raise ArtifactError(
                f"feature contract mismatch (model has {len(self.feature_names)}, "
                f"service expects {len(WINDOW_FEATURES)}; missing={sorted(missing)[:5]}, "
                f"extra={sorted(extra)[:5]}, or order differs)")
        if self.window_size != config.WINDOW_SIZE:
            raise ArtifactError(f"window size {self.window_size} != {config.WINDOW_SIZE}")


class XGBDetector:
    name = "xgboost"

    def __init__(self, manifest: Manifest, artifact_dir: str):
        import xgboost as xgb  # optional dependency, only needed when a model is deployed

        self.manifest = manifest
        self.threshold = manifest.threshold
        self._booster = xgb.Booster()
        self._booster.load_model(os.path.join(artifact_dir, manifest.file))
        # one row at a time: starting a thread team costs more than the prediction (experiments/load_test.py)
        self._booster.set_param({"nthread": 1})
        self.road_map = (RoadMap.load(os.path.join(artifact_dir, manifest.road_map))
                         if manifest.road_map else None)

    def score(self, window: np.ndarray) -> float:
        pred = self._booster.inplace_predict(window.reshape(1, -1).astype(np.float32))
        return float(np.asarray(pred).reshape(-1)[0])


_DETECTORS = {"xgboost": XGBDetector}


def load_detector(artifact_dir: str = config.ARTIFACT_DIR):
    """Return a detector, or None (with the reason logged) if none can be used."""
    if not os.path.exists(os.path.join(artifact_dir, MANIFEST)):
        logger.warning("No ML artifact in %s — ML layer disabled, plausibility checks only",
                       artifact_dir)
        return None
    try:
        manifest = Manifest.load(artifact_dir)
        manifest.validate()
        cls = _DETECTORS.get(manifest.model)
        if cls is None:
            raise ArtifactError(f"unknown model type {manifest.model!r}")
        detector = cls(manifest, artifact_dir)
    except (ArtifactError, OSError, ImportError) as exc:
        logger.error("Refusing ML artifact in %s: %s", artifact_dir, exc)
        return None
    logger.info("Loaded %s detector (threshold %.3f)", manifest.model, manifest.threshold)
    return detector
