#!/usr/bin/env python3
"""
IDS service — layered, evidence-based misbehaviour detection.

    UDP :5011 ─► bounded queue ─► single worker ─► IDSPipeline.process()
                                                    L0 crypto  (CRL)
                                                    L1 plausibility
                                                    L2 ML      (if a valid artifact is deployed)
                                                    L3 fusion  → alert
                                                    L4 report  → MA /ids_alert (async)
    HTTP :5010 ─► read-only status + token-protected control endpoints

Run:  python -m ids.service
"""

from __future__ import annotations

import json
import logging
import os
import queue
import socket
import threading
import time
from collections import Counter, deque
from dataclasses import replace
from datetime import datetime
from functools import wraps

import numpy as np
from flask import Flask, jsonify, request

from ids import __version__, config
from ids.adaptation.manager import AdaptationManager
from ids.adaptation.reference import REFERENCE_FILE, Reference
from ids.adaptation.shadow import ShadowEvaluator, same_road_map
from ids.layers.l0_crypto import CRLCache, SignatureVerifier
from ids.layers.l2_ml import load_detector
from ids.core.evidence import Evidence
from ids.core.beacons import BeaconMonitor
from ids.core.features import FeatureExtractor
from ids.layers.l3_fusion import EvidenceFusion
from ids.layers.l1_plausibility import PlausibilityChecker
from ids.layers.l4_reporting import MAReporter
from ids.core.schema import BSM, SchemaError, parse_message

logger = logging.getLogger("ids")

_PURGE_EVERY = 1_000
FORGERY_KINDS = frozenset({"invalid_signature", "invalid_certificate", "certificate_mismatch"})


class IDSPipeline:
    """All detection state. Not thread-safe: call from one thread (or under a lock)."""

    def __init__(self, crl: CRLCache | None = None, detector=None, reporter: MAReporter | None = None,
                 verifier: SignatureVerifier | None = None, adaptation: AdaptationManager | None = None,
                 max_beacon_hz: float = 1.0, seed: int | None = None):
        """`max_beacon_hz`: highest legal message rate; 1 = VeReMi traffic, every message is
        analysed. `seed` fixes which messages are analysed (experiments only)."""
        self.beacons = BeaconMonitor(max_beacon_hz, seed)
        self.extractor = FeatureExtractor(road_map=getattr(detector, "road_map", None))
        self.plausibility = PlausibilityChecker()
        self.fusion = EvidenceFusion()
        self.crl = crl or CRLCache()
        self.verifier = verifier
        self.detector = detector
        self.adaptation = adaptation     # safe threshold adaptation / shadow model (ids/adaptation)
        self.reporter = reporter
        self.alerts: deque[dict] = deque(maxlen=config.MAX_ALERTS)
        self.evidence_counts: Counter = Counter()
        self.alert_kinds: Counter = Counter()
        self.skipped = 0                 # messages checked quickly only (core/beacons.py)
        self.processed = self.rejected = self.forged = self.ml_errors = self.alert_total = 0
        self._latencies: deque[float] = deque(maxlen=2_000)

    def process(self, raw: dict, recv_time: float | None = None) -> list[dict]:
        try:
            bsm = parse_message(raw, recv_time)
        except SchemaError as exc:
            self.rejected += 1
            logger.debug("Rejected message: %s", exc)
            return []
        return self.process_bsm(bsm)

    def process_bsm(self, bsm: BSM) -> list[dict]:
        t0 = time.perf_counter()
        score = feats = None
        analysed = True
        crypto_ev = self.verifier.check(bsm) if self.verifier is not None else []
        if any(ev.kind in FORGERY_KINDS for ev in crypto_ev):
            # Not authenticated: it may name someone else's identity, so it must
            # neither enter that vehicle's behavioural history nor carry a
            # certificate the MA could revoke.
            self.forged += 1
            bsm = replace(bsm, sender_id=f"unauthenticated:{bsm.sender_id}", certificate_id="")
            evidence = crypto_ev
        else:
            revoked = self.crl.check(bsm)
            evidence = crypto_ev + revoked
            if revoked:
                # A proven liar's claimed position must not count against the vehicles
                # beside it (also when this message is not analysed in full).
                self.extractor.hide(bsm.sender_id)
            if self.beacons.active and bsm.has_kinematics:
                quick = (self.plausibility.check(bsm, None)
                         + self.beacons.check(bsm, self.extractor.last_message(bsm.sender_id)))
                evidence += quick
                analysed = bool(quick) or self.beacons.due(bsm)   # anything suspicious is always looked at
                if analysed:
                    self.beacons.analysed(bsm)
                    feats = self.extractor.process(bsm, as_neighbour=not revoked)
                    evidence += self.plausibility.physics(feats)
            else:
                feats = self.extractor.process(bsm, as_neighbour=not revoked)
                evidence += self.plausibility.check(bsm, feats)
            if self.detector is not None and feats is not None:
                score, ml_ev = self._ml_evidence(feats.window)
                evidence += ml_ev
        for ev in evidence:
            self.evidence_counts[ev.kind] += 1

        self.skipped += not analysed
        alert = self.fusion.add(bsm, evidence, count=analysed or bool(evidence))
        if score is not None and self.adaptation is not None:
            self.adaptation.observe(bsm.sender_id, bsm.recv_time, feats.window, score, evidence, alert)
        self.processed += 1
        if self.processed % _PURGE_EVERY == 0:
            self.extractor.purge(bsm.recv_time)
        self._latencies.append((time.perf_counter() - t0) * 1000.0)

        if alert is None:
            return []
        alert["latency_ms"] = round(self._latencies[-1], 3)
        self.alerts.append(alert)
        self.alert_total += 1
        for kind in alert["kinds"]:
            self.alert_kinds[kind] += 1
        if self.reporter is not None:
            self.reporter.submit(alert)
        logger.warning("ALERT [%s] vehicle=%s score=%.1f kinds=%s",
                       alert["severity"].upper(), alert["vehicle_id"], alert["score"], alert["kinds"])
        return [alert]

    @property
    def ml_threshold(self) -> float | None:
        if self.adaptation is not None:
            return self.adaptation.threshold
        return None if self.detector is None else self.detector.threshold

    def _ml_evidence(self, window: np.ndarray) -> tuple[float | None, list[Evidence]]:
        try:
            score = self.detector.score(window)
        except Exception as exc:
            self.ml_errors += 1
            if self.ml_errors in (1, 10, 100) or self.ml_errors % 1000 == 0:
                logger.error("ML scoring failed (%d times): %s", self.ml_errors, exc)
            return None, []
        thr = self.ml_threshold
        if score >= thr:
            weight = self.adaptation.ml_weight if self.adaptation is not None else config.ML_EVIDENCE_WEIGHT
            return score, [Evidence("ml_anomaly", weight,
                                    f"{self.detector.name} score {score:.3f} >= {thr:.3f}", layer="ml")]
        return score, []

    def promote_candidate(self, now: float) -> dict:
        if self.adaptation is None:
            return {"promoted": False, "reasons": ["adaptation is not enabled"]}
        result = self.adaptation.promote(now)
        self.detector = self.adaptation.detector
        return result

    def rollback_model(self, now: float) -> dict:
        if self.adaptation is None:
            return {"rolled_back": False, "reason": "adaptation is not enabled"}
        result = self.adaptation.rollback(now)
        self.detector = self.adaptation.detector
        return result

    def stats(self) -> dict:
        lat = np.asarray(self._latencies) if self._latencies else np.zeros(1)
        return {
            "messages_processed": self.processed,
            "messages_rejected": self.rejected,
            "messages_forged": self.forged,
            "messages_quick_check_only": self.skipped,
            "alerts_generated": self.alert_total,
            "attacks_detected": dict(self.alert_kinds),
            "evidence_counts": dict(self.evidence_counts),
            "avg_latency_ms": round(float(lat.mean()), 3),
            "p99_latency_ms": round(float(np.percentile(lat, 99)), 3),
            "tracked_vehicles": self.extractor.tracked_vehicles(),
            "ml_enabled": self.detector is not None,
            "ml_threshold": self.ml_threshold,
            "adaptation": None if self.adaptation is None else self.adaptation.state,
            "models_trained": self.detector is not None,   # kept for the dashboard proxy
            "ml_errors": self.ml_errors,
        }


# ── Service wiring ───────────────────────────────────────────────────────────

class IDSService:
    def __init__(self):
        self.reporter = MAReporter()
        self.crl = CRLCache()
        self.verifier = SignatureVerifier()
        detector = load_detector(config.ARTIFACT_DIR)
        self.pipeline = IDSPipeline(crl=self.crl, detector=detector, reporter=self.reporter,
                                    verifier=self.verifier, adaptation=build_adaptation(detector),
                                    max_beacon_hz=config.MAX_BEACON_HZ)
        self.lock = threading.Lock()
        self.ingest: queue.Queue = queue.Queue(maxsize=config.INGEST_QUEUE_SIZE)
        self.received = self.queue_drops = self.invalid_json = 0
        self.started = datetime.now().isoformat()

    def start_background(self) -> None:
        self.crl.start()
        self.verifier.start()
        self.reporter.start()
        threading.Thread(target=self._udp_listener, name="udp-ingest", daemon=True).start()
        threading.Thread(target=self._worker, name="pipeline-worker", daemon=True).start()

    def _udp_listener(self) -> None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("0.0.0.0", config.IDS_UDP_PORT))
        logger.info("UDP ingest on :%d", config.IDS_UDP_PORT)
        while True:
            data, _ = sock.recvfrom(65535)
            self.received += 1
            try:
                self.ingest.put_nowait((data, time.time()))
            except queue.Full:
                self.queue_drops += 1

    def _worker(self) -> None:
        while True:
            data, recv_time = self.ingest.get()
            try:
                raw = json.loads(data.decode())
            except (UnicodeDecodeError, json.JSONDecodeError):
                self.invalid_json += 1
                continue
            with self.lock:
                try:
                    self.pipeline.process(raw, recv_time)
                except Exception:
                    logger.exception("Pipeline error")

    def stats(self) -> dict:
        with self.lock:
            s = self.pipeline.stats()
        s.update(messages_received=self.received, queue_drops=self.queue_drops,
                 invalid_json=self.invalid_json, queue_depth=self.ingest.qsize(),
                 start_time=self.started)
        return s


def build_adaptation(detector) -> AdaptationManager | None:
    """Adaptation needs a deployed model and its reference profile; a candidate
    in SHADOW_DIR is evaluated in shadow if it uses the same road map."""
    if detector is None or not config.ADAPT_ENABLED:
        return None
    reference = Reference.load(config.ARTIFACT_DIR)
    if reference is None:
        logger.warning("No %s next to the model: ML threshold adaptation disabled", REFERENCE_FILE)
        return None
    shadow = None
    candidate = load_detector(config.SHADOW_DIR) if os.path.isdir(config.SHADOW_DIR) else None
    if candidate is not None:
        if same_road_map(candidate.road_map, detector.road_map):
            shadow = ShadowEvaluator(candidate, Reference.load(config.SHADOW_DIR))
            logger.info("Candidate model in %s runs in shadow", config.SHADOW_DIR)
        else:
            logger.warning("Candidate model in %s uses a different road map: not run in shadow", config.SHADOW_DIR)
    return AdaptationManager(detector, reference, shadow)


def create_app(service: IDSService) -> Flask:
    app = Flask(__name__)

    def require_token(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            if config.IDS_API_TOKEN:
                given = request.headers.get("X-IDS-Token", "")
                auth = request.headers.get("Authorization", "")
                if auth.startswith("Bearer "):
                    given = auth[7:]
                if given != config.IDS_API_TOKEN:
                    return jsonify({"error": "unauthorized"}), 401
            return fn(*args, **kwargs)
        return wrapper

    @app.get("/health")
    def health():
        det = service.pipeline.detector
        return jsonify({
            "service": "IDS — layered evidence-based misbehaviour detection",
            "version": __version__,
            "status": "running",
            "ml_enabled": det is not None,
            "models_trained": det is not None,
            "model": det.manifest.raw if det is not None else None,
            "crl": service.crl.status(),
            "signatures": service.verifier.status(),
            "ma_reporting": service.reporter.status(),
            "timestamp": datetime.now().isoformat(),
        })

    @app.get("/api/ids/stats")
    def stats():
        return jsonify(service.stats())

    @app.get("/api/ids/alerts")
    def alerts():
        limit = request.args.get("limit", 50, type=int)
        sev = request.args.get("severity")
        vid = request.args.get("vehicle_id")
        with service.lock:
            items = list(service.pipeline.alerts)
        if sev:
            items = [a for a in items if a["severity"] == sev]
        if vid:
            items = [a for a in items if a["vehicle_id"] == vid]
        items = items[-limit:]
        return jsonify({"count": len(items), "alerts": items})

    @app.post("/api/ids/alerts/clear")
    @require_token
    def clear_alerts():
        with service.lock:
            service.pipeline.alerts.clear()
        return jsonify({"status": "cleared"})

    @app.get("/api/ids/metrics")
    def metrics():
        det = service.pipeline.detector
        return jsonify({"model": det.manifest.raw if det is not None else None,
                        "evidence_counts": dict(service.pipeline.evidence_counts)})

    @app.get("/api/ids/sybil/summary")
    def sybil_summary():
        with service.lock:
            p = service.pipeline
            return jsonify({"active_vehicles": p.extractor.tracked_vehicles(),
                            "window_size": p.extractor.tracked_vehicles(),
                            "position_overlap_evidence": p.evidence_counts.get("position_overlap", 0),
                            "flagged_groups": p.alert_kinds.get("position_overlap", 0)})

    @app.post("/api/ids/detect")
    @require_token
    def detect():
        raw = request.get_json(silent=True)
        if raw is None:
            return jsonify({"error": "JSON body required"}), 400
        with service.lock:
            fired = service.pipeline.process(raw)
        return jsonify({"status": "processed", "alerts": fired})

    @app.get("/api/ids/adaptation")
    def adaptation_status():
        with service.lock:
            a = service.pipeline.adaptation
            return jsonify({"enabled": False} if a is None else dict(a.status(), enabled=True))

    @app.post("/api/ids/adaptation/<action>")
    @require_token
    def adaptation_action(action):
        now = time.time()
        with service.lock:
            p = service.pipeline
            if action == "promote":
                return jsonify(p.promote_candidate(now))
            if action == "rollback":
                return jsonify(p.rollback_model(now))
            if action == "reset":
                if p.adaptation is None:
                    return jsonify({"reset": False, "reason": "adaptation is not enabled"})
                p.adaptation.reset(now)
                return jsonify({"reset": True, "threshold": p.adaptation.threshold})
        return jsonify({"error": "unknown action " + action}), 404

    @app.post("/api/ids/train")
    def train():
        return jsonify({"error": "training runs offline (ids/experiments, Colab); "
                                 "deploy the resulting artifact to ids/artifacts/"}), 501

    return app


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s - IDS - %(levelname)s - %(message)s")
    if not config.IDS_API_TOKEN:
        logger.warning("IDS_API_TOKEN not set — control endpoints are open (development mode)")
    service = IDSService()
    service.start_background()
    create_app(service).run(host=config.IDS_HOST, port=config.IDS_HTTP_PORT,
                            debug=False, use_reloader=False, threaded=True)


if __name__ == "__main__":
    main()
