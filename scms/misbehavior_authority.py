#!/usr/bin/env python3
"""
Misbehavior Authority (MA) for the V2X SCMS.

The IDS reports *evidence*; the MA decides. Alerts are stored per pseudonym
certificate, and a certificate is revoked only when the evidence inside
REVOCATION_WINDOW_S is independent or sustained:

  * >= 2 reports that come from >= 2 different detection layers
    (e.g. physics plausibility + ML) or >= 2 different reporters (IDS/RSU), or
  * >= SUSTAINED_REPORTS reports (the vehicle kept misbehaving across
    several IDS cool-down periods), or
  * a report showing a revoked certificate still in use.

Revocations go on the CRL, which the IDS pulls (GET /crl), and are forwarded to
the PCA in the background. Nothing is sent back to the IDS as a training label:
IDS alerts are not ground truth.
"""

import logging
import os
import threading
import time
from collections import defaultdict, deque
from datetime import datetime
from typing import Dict, List, Optional

import requests as req
from flask import Flask, jsonify, request

app = Flask(__name__)
logging.basicConfig(level=logging.INFO, format="%(asctime)s - MA - %(levelname)s - %(message)s")
logger = logging.getLogger(__name__)

PCA_URL = os.getenv("PCA_URL", "http://pca:5005")   # published PCA port
REVOCATION_WINDOW_S = float(os.getenv("REVOCATION_WINDOW_S", "120"))
SUSTAINED_REPORTS = int(os.getenv("SUSTAINED_REPORTS", "3"))
MAX_REPORTS_PER_CERT = 50


class EvidenceStore:
    """Per-certificate evidence and the revocation decision. Thread-safe."""

    def __init__(self, window_s: float = REVOCATION_WINDOW_S, sustained: int = SUSTAINED_REPORTS):
        self.window_s = window_s
        self.sustained = sustained
        self.reports: Dict[str, deque] = defaultdict(lambda: deque(maxlen=MAX_REPORTS_PER_CERT))
        self.crl: List[dict] = []
        self._revoked = set()
        self.stats = {"reports_received": 0, "reports_without_certificate": 0,
                      "revocations": 0, "attack_breakdown": defaultdict(int)}
        self._lock = threading.Lock()

    def is_revoked(self, cert_id: str) -> bool:
        return cert_id in self._revoked

    def add_report(self, alert: dict, now: Optional[float] = None) -> dict:
        """Store one IDS alert; return the decision for its certificate."""
        now = time.time() if now is None else now
        cert = alert.get("certificate_id") or ""
        with self._lock:
            self.stats["reports_received"] += 1
            for kind in alert.get("kinds", []) or [alert.get("attack_type", "unknown")]:
                self.stats["attack_breakdown"][kind] += 1
            if not cert:
                self.stats["reports_without_certificate"] += 1
                return {"status": "recorded", "decision": "no_certificate"}
            if cert in self._revoked:
                return {"status": "recorded", "decision": "already_revoked", "certificate_id": cert}

            entry = {"time": now, "reporter": alert.get("reporter", "unknown"),
                     "layers": list(alert.get("layers", [])), "kinds": list(alert.get("kinds", [])),
                     "severity": alert.get("severity", "medium"), "score": alert.get("score"),
                     "vehicle_id": alert.get("vehicle_id"), "alert_id": alert.get("alert_id")}
            q = self.reports[cert]
            q.append(entry)
            while q and now - q[0]["time"] > self.window_s:
                q.popleft()

            reason = self.revocation_reason(list(q))
            if reason is None:
                return {"status": "recorded", "decision": "pending", "certificate_id": cert,
                        "reports_in_window": len(q)}
            crl_entry = self._revoke(cert, entry.get("vehicle_id"), reason, list(q), now)
        threading.Thread(target=_notify_pca, args=(cert,), daemon=True).start()
        return {"status": "recorded", "decision": "revoked", "certificate_id": cert, "crl_entry": crl_entry}

    def revocation_reason(self, reports: List[dict]) -> Optional[str]:
        if any("revoked_certificate" in r["kinds"] for r in reports):
            return "revoked certificate still in use"
        if len(reports) >= 2:
            layers = {layer for r in reports for layer in r["layers"]}
            reporters = {r["reporter"] for r in reports}
            if len(layers) >= 2:
                return f"{len(reports)} reports from independent detection layers {sorted(layers)}"
            if len(reporters) >= 2:
                return f"{len(reports)} reports from independent reporters {sorted(reporters)}"
        if len(reports) >= self.sustained:
            return f"sustained misbehaviour: {len(reports)} reports within {self.window_s:.0f}s"
        return None

    def revoke_manual(self, cert: str, vehicle_id, reason: str) -> Optional[dict]:
        with self._lock:
            if cert in self._revoked:
                return None
            return self._revoke(cert, vehicle_id, reason, [], time.time())

    def _revoke(self, cert, vehicle_id, reason, evidence, now) -> dict:
        entry = {"certificate_id": cert, "vehicle_id": vehicle_id, "reason": reason,
                 "timestamp": datetime.fromtimestamp(now).isoformat(), "revoked_by": "MA",
                 "evidence": evidence}
        self.crl.append(entry)
        self._revoked.add(cert)
        self.stats["revocations"] += 1
        self.reports.pop(cert, None)
        logger.warning("REVOKED %s (vehicle %s): %s", cert, vehicle_id, reason)
        return entry

    def snapshot(self) -> dict:
        with self._lock:
            return {
                "pending": {c: list(q) for c, q in self.reports.items() if q},
                "revoked": len(self._revoked),
                "stats": dict(self.stats, attack_breakdown=dict(self.stats["attack_breakdown"])),
                "policy": {"window_s": self.window_s, "sustained_reports": self.sustained},
            }


def _notify_pca(cert: str) -> None:
    try:
        req.post(f"{PCA_URL}/revoke_certificate", json={"certificate_id": cert}, timeout=2)
    except Exception as exc:
        logger.debug("PCA notification failed for %s: %s", cert, exc)


store = EvidenceStore()


@app.route("/health", methods=["GET"])
def health():
    return jsonify({
        "service": "Misbehavior Authority",
        "status": "running",
        "revoked_certificates": len(store.crl),
        "ids_alerts_received": store.stats["reports_received"],
    }), 200


@app.route("/ids_alert", methods=["POST"])
def receive_ids_alert():
    """Evidence from the IDS (ids/layers/l4_reporting.py)."""
    alert = request.get_json(silent=True)
    if not isinstance(alert, dict):
        return jsonify({"error": "JSON object required"}), 400
    return jsonify(store.add_report(alert)), 200


@app.route("/report_misbehavior", methods=["POST"])
def report_misbehavior():
    """Direct revocation request (operator or PCA)."""
    data = request.get_json(silent=True) or {}
    cert = data.get("certificate_id")
    if not cert:
        return jsonify({"error": "Missing certificate_id"}), 400
    entry = store.revoke_manual(cert, data.get("vehicle_id"), data.get("reason", "unspecified"))
    if entry is None:
        return jsonify({"status": "already_revoked", "certificate_id": cert}), 200
    return jsonify({"status": "revoked", "certificate_id": cert, "crl_entry": entry}), 200


@app.route("/crl", methods=["GET"])
def get_crl():
    return jsonify({"count": len(store.crl), "crl": store.crl}), 200


@app.route("/evidence", methods=["GET"])
def evidence():
    return jsonify(store.snapshot()), 200


@app.route("/ids_stats", methods=["GET"])
def get_ids_stats():
    return jsonify(store.snapshot()["stats"]), 200


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.getenv("MA_PORT", "5004")), debug=False, threaded=True)
