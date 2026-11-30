import logging
import os
import sys

import pandas as pd
import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
for p in (ROOT, os.path.join(ROOT, "vehicles")):
    if p not in sys.path:
        sys.path.insert(0, p)

FIXTURE = os.path.join(os.path.dirname(__file__), "data", "veremi_fixture.csv")
FULL_DATASET = os.path.join(ROOT, "dataset", "veremi_ng_train.csv")
T0 = 1_700_000_000.0

logging.getLogger("ids").setLevel(logging.ERROR)


@pytest.fixture(scope="session")
def veremi():
    """150 s slices of four VeReMi NextGen scenarios (normal, reversedHeading,
    dosAttack, randomPositionOffset), raw rows including duplicate receptions."""
    return pd.read_csv(FIXTURE)


def cam(vid="1", t=T0, x=0.0, y=0.0, speed=20.0, heading=90.0, accel=0.0, sig=None, **extra):
    data = {"message_type": "CAM", "vehicle_id": vid, "timestamp": t, "position_xy": [x, y],
            "speed": speed, "heading": heading, "acceleration": accel}
    data.update(extra)
    return {"data": data, "signature": sig if sig is not None else f"sig-{vid}-{t}", "crypto": "classical"}
