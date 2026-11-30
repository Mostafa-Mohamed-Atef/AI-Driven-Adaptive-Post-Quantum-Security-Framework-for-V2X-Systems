import pytest

from conftest import T0, cam
from ids.core.schema import SchemaError, latlon_to_xy, parse_message


def test_parses_nested_vehicle_message():
    raw = {"data": {"message_type": "CAM", "vehicle_id": 7, "certificate_id": "pc-7",
                    "timestamp": T0, "position": [48.37, 10.89], "speed": 25.0,
                    "heading": 90.0, "acceleration": 0.5},
           "signature": "abc", "crypto": "classical"}
    bsm = parse_message(raw, recv_time=T0 + 0.01)
    assert bsm.sender_id == "7"
    assert bsm.certificate_id == "pc-7"
    assert (bsm.x, bsm.y) == pytest.approx((0.0, 0.0), abs=1e-6)
    assert bsm.speed == 25.0 and bsm.heading == 90.0
    assert bsm.recv_time - bsm.send_time == pytest.approx(0.01)


def test_parses_flat_message_and_position_xy():
    bsm = parse_message({"vehicle_id": "a", "timestamp": T0, "position_xy": [10.0, -5.0],
                         "speed": 3.0, "heading": 0.0})
    assert (bsm.x, bsm.y) == (10.0, -5.0)


def test_latlon_projection_is_metric():
    x, y = latlon_to_xy(48.37 + 1 / 111_320.0, 10.89)
    assert y == pytest.approx(1.0, rel=1e-6) and x == pytest.approx(0.0, abs=1e-9)


def test_heading_is_wrapped_not_clamped():
    assert parse_message(cam(heading=370.0)).heading == pytest.approx(10.0)
    assert parse_message(cam(heading=-90.0)).heading == pytest.approx(270.0)


def test_implausible_values_are_kept_for_the_detectors():
    bsm = parse_message(cam(speed=300.0, accel=-40.0))
    assert bsm.speed == 300.0 and bsm.accel == -40.0


def test_denm_without_kinematics_is_accepted():
    bsm = parse_message({"data": {"message_type": "DENM", "vehicle_id": "1", "timestamp": T0,
                                  "position": [48.37, 10.89]}})
    assert not bsm.has_kinematics


@pytest.mark.parametrize("raw", [
    "not a dict",
    {"data": {"timestamp": T0, "position": [48.0, 10.0]}},                     # no vehicle_id
    {"data": {"vehicle_id": "1", "position": [48.0, 10.0]}},                   # no timestamp
    {"data": {"vehicle_id": "1", "timestamp": T0}},                            # no position
    {"data": {"vehicle_id": "1", "timestamp": T0, "position": [200.0, 10.0]}},  # invalid latitude
    {"data": {"vehicle_id": "1", "timestamp": T0, "position": [48.0, 10.0], "speed": "fast"}},
    {"data": {"vehicle_id": "1", "timestamp": float("nan"), "position": [48.0, 10.0]}},
])
def test_malformed_messages_are_rejected(raw):
    with pytest.raises(SchemaError):
        parse_message(raw)
