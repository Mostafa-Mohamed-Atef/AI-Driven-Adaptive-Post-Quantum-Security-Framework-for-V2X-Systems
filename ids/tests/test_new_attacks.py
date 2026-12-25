"""positionMirroring and suddenConstantSpeed (vehicles/ids_vehicle.py) behave as in VeReMi NextGen."""

import math
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "vehicles"))

import ids_vehicle as sim  # noqa: E402
from ids.core.schema import parse_message  # noqa: E402
from ids.experiments.evaluate import alert_time, revoked_vehicles  # noqa: E402

T0 = 1.8e9


def drive(attack, lane=1, direction=1, seconds=40, start=10):
    """[(second, what the sensors say (x, y, speed, heading), sent BSM, malicious)] and the car."""
    car, out = sim.Vehicle("5", attack=attack, attack_start=start, seed=4, start_time=T0, lane=lane, direction=direction), []
    for k in range(1, seconds):
        msg, bad = car.step(T0 + k)[0]
        out.append((k, car.obs, parse_message(msg, T0 + k), bad))
    return car, out


@pytest.mark.parametrize("direction", [1, -1])
@pytest.mark.parametrize("lane,shift", [(0, 3.5), (1, 10.5), (2, 17.5)])
def test_mirrored_position_lies_in_the_opposite_lane(direction, lane, shift):
    _, rows = drive("positionMirroring", lane, direction)
    for k, (x, y, speed, heading, _), sent, bad in rows:
        d = math.hypot(sent.x - x, sent.y - y)
        assert bad == (k >= 10)
        assert d == pytest.approx(shift if bad else 0.0, abs=1.2)
        assert (sent.speed, sent.heading) == (pytest.approx(speed, abs=0.01), pytest.approx(heading, abs=0.01))
        if bad:
            assert math.hypot(sent.x, sent.y) == pytest.approx(sim.lane_radius(-direction, lane), abs=1.0)


def test_claimed_speed_freezes_while_the_car_slows_down():
    car, rows = drive("suddenConstantSpeed")
    lied = [(obs, sent) for _, obs, sent, bad in rows if bad]
    assert len({b.speed for _, b in lied}) == 1 and lied[0][1].speed - car.speed > 3.0
    assert not any(bad for k, _, _, bad in rows if k < 10)
    assert all(math.hypot(b.x - o[0], b.y - o[1]) < 0.1 for o, b in lied)       # the position stays true


def test_the_earlier_experiments_keep_their_attack_list():
    from ids.experiments import adaptation_eval, sim_dataset
    new = {"positionMirroring", "suddenConstantSpeed"}
    assert new <= set(sim.ATTACKS) and not new & set(sim.FIRST_ATTACKS)
    assert not new & set(adaptation_eval.MIXED_ATTACKS) and not new & set(sim_dataset.ATTACKS)


def test_revocation_time_is_when_the_second_report_is_sent():
    def alert(first, last):
        return {"vehicle_id": "v", "layers": ["ml", "plausibility"], "kinds": ["x"], "first_evidence_time": first,
                "evidence": [{"recv_time": first}, {"recv_time": last}]}
    assert alert_time(alert(3.0, 9.0)) == 9.0
    assert revoked_vehicles([alert(0.0, 1.0), alert(2.0, 11.0)]) == {"v": 11.0}
