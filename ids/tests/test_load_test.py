"""Bookkeeping of ids/experiments/load_test.py (no services are started)."""

import math

import pytest

from ids.experiments import load_test as lt


def test_cars_are_evenly_spaced_and_never_overlap():
    import ids_vehicle as sim
    for n in (7, 50, 400):
        places = [lt.placement(i, n) for i in range(n)]
        assert len(set(places)) == n
        for d, lane in {(d, lane) for d, lane, _ in places}:
            degs = sorted(a for x, y, a in places if (x, y) == (d, lane))
            gaps = [b - a for a, b in zip(degs, degs[1:])] + [360 - degs[-1] + degs[0]]
            assert min(gaps) * math.pi / 180 * sim.lane_radius(d, lane) > 30


def msg(t, vehicle, kind="CAM"):
    return t, f'{{"data": {{"message_type": "{kind}", "vehicle_id": "{vehicle}"}}}}'.encode(), vehicle, 1000.0 + t


STATS = {"messages_received": 4, "queue_drops": 1, "queue_depth": 0, "messages_rejected": 0, "messages_forged": 0}


def test_delay_loss_and_budget_are_counted_per_message():
    msgs = [msg(5, "a"), msg(11, "a"), msg(12, "b"), msg(13, "a", "DENM"), msg(14, "c")]   # t = 5 is warm-up
    sent = [105.0, 111.0, 112.0, 113.0, 114.0]
    records = [("a", 1005.0, "CAM", 105.0, 105.5), ("a", 1011.0, "CAM", 111.0, 111.01),
               ("b", 1012.0, "CAM", 112.2, 112.25), ("a", 1013.0, "DENM", 113.0, 113.03)]      # c was never handled
    r = lt.measure("x", 3, 1, True, msgs, sent, 100.0, records, STATS)
    assert r["lost_in_socket_buffer"] == 1 and r["queue_drops"] == 1
    assert r["handled_within_100ms"] == 0.5 and r["cams_within_100ms"] == pytest.approx(1 / 3, abs=1e-3)
    assert r["never_handled_share"] == 0.25
    assert r["delay_ms"]["max"] == 250.0
    assert r["work_ms"] == {"cam": 30.0, "denm": 30.0, "all": 30.0}


def test_signed_traffic_is_on_schedule_and_verifies():
    from ids.core.schema import parse_message
    from ids.layers.l0_crypto import SignatureVerifier
    from scms.pca import PseudonymCA
    import json
    import time
    pca, epoch = PseudonymCA(), time.time()
    msgs = lt.sign_cars(([(i, pca.issue(f"car{i}")) for i in range(2)], 2, 5, False, epoch, 2.0))
    assert len(msgs) == 20 and all(0 <= t < 2.0 and ts == pytest.approx(epoch + t) for t, _, _, ts in msgs)
    verifier = SignatureVerifier(pca_public_hex=pca.signing_pub_hex)
    assert all(verifier.check(parse_message(json.loads(data), epoch + 3)) == [] for _, data, _, _ in msgs)
