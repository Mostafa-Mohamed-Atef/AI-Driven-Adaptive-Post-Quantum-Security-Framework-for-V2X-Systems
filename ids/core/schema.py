"""
V2X message schema and unit conventions.

All IDS code works in these units — convert at the edge (here), never inside
detectors:

    position   x east / y north, metres, local tangent plane (see config.ORIGIN_*)
    speed      m/s
    heading    compass degrees [0, 360): 0 = north, clockwise (as in VeReMi and SAE J2735)
    accel      m/s²
    time       seconds (float, Unix epoch); send_time from the message,
               recv_time stamped by the IDS on arrival

Wire format (published Paper 1 format; vehicles/ids_vehicle.py, vehicles/vehicle.py):

    {"data": {"message_type": "CAM", "vehicle_id": "7", "certificate_id": "...",
              "timestamp": <send time s>, "position": [lat, lon],
              "speed": m/s, "heading": compass deg, "acceleration": m/s²,
              "pos_confidence": m, "speed_confidence": m/s,
              "heading_confidence": deg, "accel_confidence": m/s²},
     "signature": "...", "crypto": "classical" | "post_quantum"}

`position_xy` ([x, y] metres) may replace `position` (used when replaying VeReMi).
"""

from __future__ import annotations

import math
import time
from dataclasses import dataclass, field

from ids import config

_M_PER_DEG_LAT = 111_320.0


class SchemaError(ValueError):
    """The message cannot be parsed into a BSM."""


@dataclass
class BSM:
    sender_id: str
    message_type: str
    send_time: float
    recv_time: float
    x: float
    y: float
    speed: float | None
    heading: float | None
    accel: float | None
    pos_conf: float = 0.0
    spd_conf: float = 0.0
    hed_conf: float = 0.0
    acl_conf: float = 0.0
    certificate_id: str = ""
    signature: str = ""
    crypto: str = ""
    raw: dict = field(default_factory=dict, repr=False)

    @property
    def has_kinematics(self) -> bool:
        return self.speed is not None and self.heading is not None


def latlon_to_xy(lat: float, lon: float,
                 origin_lat: float = config.ORIGIN_LAT,
                 origin_lon: float = config.ORIGIN_LON) -> tuple[float, float]:
    """Equirectangular projection — accurate to < 0.1 % within tens of km."""
    x = (lon - origin_lon) * _M_PER_DEG_LAT * math.cos(math.radians(origin_lat))
    y = (lat - origin_lat) * _M_PER_DEG_LAT
    return x, y


def wrap_heading(deg: float) -> float:
    return deg % 360.0


def _num(payload: dict, key: str, default=None):
    v = payload.get(key, default)
    if v is None:
        return None
    v = float(v)
    if not math.isfinite(v):
        raise SchemaError(f"{key} is not finite")
    return v


def parse_message(raw: dict, recv_time: float | None = None) -> BSM:
    """Parse a wire message. Raises SchemaError on malformed input.

    Values are *not* clamped: implausible values are evidence and are judged by
    the plausibility layer.
    """
    if not isinstance(raw, dict):
        raise SchemaError("message is not a JSON object")
    payload = raw["data"] if isinstance(raw.get("data"), dict) else raw

    sender = payload.get("vehicle_id", raw.get("vehicle_id"))
    if sender is None or str(sender) == "":
        raise SchemaError("missing vehicle_id")

    try:
        send_time = _num(payload, "timestamp")
        if send_time is None:
            raise SchemaError("missing timestamp")

        if "position_xy" in payload:
            x, y = (float(v) for v in payload["position_xy"][:2])
        elif "position" in payload:
            lat, lon = (float(v) for v in payload["position"][:2])
            if not (-90.0 <= lat <= 90.0 and -180.0 <= lon <= 180.0):
                raise SchemaError(f"invalid lat/lon {lat}, {lon}")
            x, y = latlon_to_xy(lat, lon)
        else:
            raise SchemaError("missing position")
        if not (math.isfinite(x) and math.isfinite(y)):
            raise SchemaError("position is not finite")

        heading = _num(payload, "heading")
        bsm = BSM(
            sender_id=str(sender),
            message_type=str(payload.get("message_type", payload.get("type", "CAM"))),
            send_time=send_time,
            recv_time=time.time() if recv_time is None else recv_time,
            x=x,
            y=y,
            speed=_num(payload, "speed"),
            heading=None if heading is None else wrap_heading(heading),
            accel=_num(payload, "acceleration"),
            pos_conf=_num(payload, "pos_confidence", 0.0),
            spd_conf=_num(payload, "speed_confidence", 0.0),
            hed_conf=_num(payload, "heading_confidence", 0.0),
            acl_conf=_num(payload, "accel_confidence", 0.0),
            certificate_id=str(payload.get("certificate_id", raw.get("certificate_id", "")) or ""),
            signature=str(raw.get("signature", "") or ""),
            crypto=str(raw.get("crypto", "") or ""),
            raw=raw,
        )
    except SchemaError:
        raise
    except (KeyError, TypeError, ValueError) as exc:
        raise SchemaError(str(exc)) from exc
    return bsm
