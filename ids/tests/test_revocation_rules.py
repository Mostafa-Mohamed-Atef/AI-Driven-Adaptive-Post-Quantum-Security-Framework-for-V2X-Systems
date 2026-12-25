"""The candidate MA rules (ids/experiments/revocation_rules.py)."""
from ids.experiments.revocation_rules import RULES, revocations
from scms.misbehavior_authority import EvidenceStore

CURRENT, FRESH = list(RULES)[:2]


def alert(t, *layers, v="a"):
    return {"vehicle_id": v, "time": float(t), "layers": sorted(layers), "kinds": ["x"]}


GLITCH = [alert(0, "ml", "plausibility"), alert(9, "ml")]                    # one glitch, echoed by the ML window
LIAR = [alert(0, "ml", "plausibility"), alert(10, "ml", "plausibility")]     # physics violated again


def test_glitch_echo_revokes_only_under_the_current_rule():
    assert revocations(GLITCH, RULES[CURRENT]) == {"a": 9.0}
    assert revocations(GLITCH, RULES[FRESH]) == {}


def test_repeated_physics_and_sustained_ml_still_revoke():
    assert revocations(LIAR, RULES[FRESH]) == {"a": 10.0}
    assert revocations([alert(t, "ml") for t in (0, 10, 20)], RULES[FRESH]) == {"a": 20.0}


def test_reports_outside_the_window_do_not_count():
    assert revocations([alert(0, "ml", "plausibility"), alert(121, "ml")], RULES[CURRENT]) == {}


def test_current_rule_matches_the_live_authority():
    for alerts in (GLITCH, LIAR, [alert(0, "ml")], [alert(t, "ml") for t in (0, 50, 119)], [alert(t, "ml") for t in (0, 90, 130)]):
        store, live = EvidenceStore(), {}
        for a in alerts:
            r = store.add_report(dict(a, certificate_id="c", reporter="ids-1"), now=a["time"])
            if r["decision"] == "revoked":
                live["a"] = a["time"]
        assert revocations(alerts, RULES[CURRENT]) == live
