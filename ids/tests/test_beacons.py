"""Message-rate handling (ids/core/beacons.py) inside the pipeline: 1-10 Hz traffic."""

import random
import sys
from dataclasses import replace
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "vehicles"))

import ids_vehicle as sim  # noqa: E402
from ids import config  # noqa: E402
from ids.core.schema import parse_message  # noqa: E402
from ids.layers.l0_crypto import CRLCache  # noqa: E402
from ids.service import IDSPipeline  # noqa: E402

T0 = 1.8e9


def drive(hz, attack="none", seconds=40, max_hz=10.0, tamper=None, jitter=0.0, seed=3):
    """One car through a pipeline; returns (pipeline, alerts)."""
    rng = random.Random(seed)
    v = sim.Vehicle("7", attack=attack, attack_start=5.0, seed=seed, start_time=T0)
    pipe, alerts = IDSPipeline(crl=CRLCache(), max_beacon_hz=max_hz, seed=seed), []
    for k in range(1, int(seconds * hz)):
        now = T0 + k / hz + rng.uniform(-jitter, jitter)
        for m, _ in v.step(now):
            if m["data"]["message_type"] == "CAM":
                bsm = parse_message(m, recv_time=now + 0.0015)
                alerts += pipe.process_bsm(tamper(bsm, rng) if tamper else bsm)
    return pipe, alerts


@pytest.mark.parametrize("hz", [1, 2, 5, 10])
def test_honest_cars_at_legal_rates_are_not_alerted(hz):
    pipe, alerts = drive(hz, seconds=60, jitter=0.015 if hz > 1 else 0.0)
    assert alerts == [] and pipe.evidence_counts["beacon_rate"] == 0


@pytest.mark.parametrize("hz", [2, 5, 10])
def test_about_one_message_per_second_is_analysed(hz):
    pipe, _ = drive(hz)
    analysed = (pipe.processed - pipe.skipped) / 40
    assert 0.8 <= analysed <= 1.7


def test_a_1_hz_car_is_never_skipped():
    assert drive(1, jitter=0.05)[0].skipped == 0


def test_dataset_mode_analyses_everything_and_keeps_the_1_hz_rule():
    pipe, alerts = drive(5, max_hz=1.0)
    assert pipe.skipped == 0 and alerts and pipe.evidence_counts["beacon_rate"] > 100
    assert IDSPipeline(crl=CRLCache()).beacons.active is False      # the default is dataset mode


def test_the_service_allows_10_hz():
    assert config.MAX_BEACON_HZ == 10.0


@pytest.mark.parametrize("hz", [1, 10])
def test_flooding_is_still_detected(hz):
    _, alerts = drive(hz, attack="dos")
    assert any("beacon_rate" in a["kinds"] for a in alerts)


def test_a_flood_with_forged_legal_time_stamps_is_detected():
    """40 messages per second whose time stamps pretend to be 0.1 s apart."""
    v = sim.Vehicle("7", seed=1, start_time=T0)
    pipe, alerts = IDSPipeline(crl=CRLCache(), max_beacon_hz=10.0, seed=1), []
    for k in range(1, 200):
        m, _ = v.step(T0 + k * 0.1)[0]
        alerts += pipe.process_bsm(parse_message(m, recv_time=T0 + k * 0.025))
    assert any("beacon_rate" in a["kinds"] for a in alerts)


@pytest.mark.parametrize("attack", ["constSpeedOffset", "reversedHeading", "randomPosOffset", "zeroSpeed"])
def test_lies_are_detected_at_10_hz(attack):
    assert drive(10, attack=attack)[1]


def test_lies_in_random_messages_are_detected_at_10_hz():
    """A sender that falsifies one message in five, 60 m off, cannot rely on the skipped ones."""
    def lie(bsm, rng):
        return replace(bsm, x=bsm.x + 60.0) if rng.random() < 0.2 else bsm
    pipe, _ = drive(10, tamper=lie)
    assert pipe.evidence_counts["position_jump"] > 20


def test_which_message_is_analysed_is_unpredictable():
    gaps = []
    for seed in (1, 2):
        pipe = IDSPipeline(crl=CRLCache(), max_beacon_hz=10.0, seed=seed)
        v, got = sim.Vehicle("7", seed=5, start_time=T0), []
        for k in range(1, 200):
            before = pipe.skipped
            pipe.process_bsm(parse_message(v.step(T0 + k / 10)[0][0], recv_time=T0 + k / 10))
            if pipe.skipped == before:
                got.append(k)
        gaps.append([b - a for a, b in zip(got, got[1:])])
    assert gaps[0] != gaps[1] and len(set(gaps[0])) > 1
