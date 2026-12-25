"""The end-to-end clock must start when the attack goes on the air."""
import json

from ids.experiments.e2e_revocation import first_malicious_time


def test_replayed_message_does_not_backdate_the_attack(tmp_path):
    log = tmp_path / "groundtruth_9.jsonl"
    rows = [{"send_time": 1000.0 + k, "sent_at": 1000.0 + k, "malicious": False} for k in range(20)]
    rows += [{"send_time": 1000.0, "sent_at": 1020.0 + k, "malicious": True} for k in range(5)]
    log.write_text("\n".join(map(json.dumps, rows)), encoding="utf-8")
    assert first_malicious_time(log, since=999.0, before=1020.0) == 1020.0


def test_old_logs_without_sent_at_still_work(tmp_path):
    log = tmp_path / "groundtruth_9.jsonl"
    log.write_text(json.dumps({"send_time": 1005.0, "malicious": True}), encoding="utf-8")
    assert first_malicious_time(log, since=999.0) == 1005.0
