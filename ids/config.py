"""
Central configuration for the IDS. Every value can be overridden by an
environment variable of the same name.
"""

import os


def _f(name: str, default: float) -> float:
    return float(os.getenv(name, default))


def _i(name: str, default: int) -> int:
    return int(os.getenv(name, default))


# ── Service ──────────────────────────────────────────────────────────────────
IDS_HOST = os.getenv("IDS_HOST", "0.0.0.0")
IDS_HTTP_PORT = _i("IDS_HTTP_PORT", 5010)
IDS_UDP_PORT = _i("IDS_UDP_PORT", 5011)
MA_URL = os.getenv("MA_URL", "http://ma:5004")
PCA_URL = os.getenv("PCA_URL", "http://pca:5005")   # published PCA port
# Identifies this IDS (e.g. one per RSU) in MA reports; the MA counts distinct reporters.
IDS_INSTANCE_ID = os.getenv("IDS_INSTANCE_ID", "ids-1")
# Shared secret for control endpoints. Empty = development mode (open).
IDS_API_TOKEN = os.getenv("IDS_API_TOKEN", "")
INGEST_QUEUE_SIZE = _i("INGEST_QUEUE_SIZE", 10_000)
MAX_ALERTS = _i("MAX_ALERTS", 500)

# ── Geography ────────────────────────────────────────────────────────────────
# Local tangent-plane origin used to project lat/lon to metres (x east, y north).
ORIGIN_LAT = _f("ORIGIN_LAT", 48.37)
ORIGIN_LON = _f("ORIGIN_LON", 10.89)

# ── State ────────────────────────────────────────────────────────────────────
VEHICLE_TTL_S = _f("VEHICLE_TTL_S", 30.0)      # forget a pseudonym after this silence
MAX_TRACKED_VEHICLES = _i("MAX_TRACKED_VEHICLES", 5_000)

# ── Features ─────────────────────────────────────────────────────────────────
WINDOW_SIZE = _i("WINDOW_SIZE", 20)            # messages per window (ML input)
MIN_DT_S = 0.05                                # floor for time deltas
NEIGHBOR_RANGE_M = _f("NEIGHBOR_RANGE_M", 300.0)
NEIGHBOR_RECENCY_S = _f("NEIGHBOR_RECENCY_S", 1.5)  # neighbour must have sent within this
FEATURE_CLIP = 1e4

# ── Plausibility thresholds (L1) ─────────────────────────────────────────────
# Calibrated on deduplicated VeReMi NextGen benign traffic: each physics rule
# fires on <= 0.45 % of benign messages (see ids/tests/test_plausibility.py).
MAX_SPEED_MPS = _f("MAX_SPEED_MPS", 70.0)
MAX_ABS_ACCEL = _f("MAX_ABS_ACCEL", 12.0)
FRESH_PREV_S = _f("FRESH_PREV_S", 1.5)         # physics checks need a recent previous message
MAX_KINEMATIC_ERR_M = _f("MAX_KINEMATIC_ERR_M", 20.0)
MAX_SPEED_INCONSISTENCY = _f("MAX_SPEED_INCONSISTENCY", 5.0)
MAX_HEADING_INCONSISTENCY_DEG = _f("MAX_HEADING_INCONSISTENCY_DEG", 45.0)
MIN_DISPLACEMENT_FOR_HEADING_M = 2.0
MAX_ACCEL_INCONSISTENCY = _f("MAX_ACCEL_INCONSISTENCY", 3.0)
MIN_BEACON_INTERVAL_S = _f("MIN_BEACON_INTERVAL_S", 0.5)  # for 1 Hz traffic (VeReMi); faster traffic: core/beacons.py
# ── Message rate (core/beacons.py) ───────────────────────────────────────────
# Highest legal CAM rate for the live service. IDSPipeline itself defaults to 1 Hz, the rate of VeReMi.
MAX_BEACON_HZ = _f("MAX_BEACON_HZ", 10.0)
ANALYSE_MIN_S = _f("ANALYSE_MIN_S", 0.5)       # a vehicle's next full analysis comes a random time in
ANALYSE_MAX_S = _f("ANALYSE_MAX_S", 0.8)       # this range after the last one (below 1 s: 1 Hz cars are never skipped)
MIN_SEND_GAP_FRACTION = _f("MIN_SEND_GAP_FRACTION", 0.6)   # of the legal period; leaves room for timer jitter
RATE_WINDOW_S = _f("RATE_WINDOW_S", 2.0)
MAX_RATE_FACTOR = _f("MAX_RATE_FACTOR", 1.5)   # x the legal rate, received within RATE_WINDOW_S
MAX_HEADING_JUMP_DEG = _f("MAX_HEADING_JUMP_DEG", 90.0)
# Distance at the same instant (MessageFeatures.closest_now). Tuned on the urban Train and
# Validation traffic (experiments/tune_overlap.py); 1.0 m misses the simulator's ghosts, 1.1 m apart.
MIN_NEIGHBOR_DIST_M = _f("MIN_NEIGHBOR_DIST_M", 1.5)
MAX_LATENCY_S = _f("MAX_LATENCY_S", 1.0)
MAX_FUTURE_S = _f("MAX_FUTURE_S", 0.5)
REPLAY_CACHE_SIZE = _i("REPLAY_CACHE_SIZE", 50_000)

# ── Fusion (L3) ──────────────────────────────────────────────────────────────
EVIDENCE_WINDOW_S = _f("EVIDENCE_WINDOW_S", 10.0)
ALERT_SCORE = _f("ALERT_SCORE", 1.0)
ALERT_COOLDOWN_S = _f("ALERT_COOLDOWN_S", 10.0)
ML_EVIDENCE_WEIGHT = _f("ML_EVIDENCE_WEIGHT", 1.0)
# A weak kind present in >= SUSTAINED_WEAK_FRACTION of a sender's messages in the
# window (and in >= SUSTAINED_WEAK_MIN_MSGS of them) counts as strong: a lie that
# never stops, unlike sensor noise. SUSTAINED_WEAK_MIN_MSGS = 0 disables the rule.
SUSTAINED_WEAK_MIN_MSGS = _i("SUSTAINED_WEAK_MIN_MSGS", 8)
SUSTAINED_WEAK_FRACTION = _f("SUSTAINED_WEAK_FRACTION", 0.8)

# ── ML (L2) ──────────────────────────────────────────────────────────────────
_IDS_ROOT = os.path.dirname(os.path.abspath(__file__))
ARTIFACT_DIR = os.getenv("ARTIFACT_DIR", os.path.join(_IDS_ROOT, "artifacts"))

# ── Safe adaptation of L2 (ids/adaptation) ──────────────────────────────────
ADAPT_ENABLED = _i("ADAPT_ENABLED", 1)
ADAPT_HORIZON_S = _f("ADAPT_HORIZON_S", 600.0)        # vehicles heard this recently form the benign sample
ADAPT_PER_VEHICLE = _i("ADAPT_PER_VEHICLE", 10)        # latest scores kept per vehicle: caps one vehicle's influence
ADAPT_MIN_VEHICLES = _i("ADAPT_MIN_VEHICLES", 30)      # fewer presumed-benign vehicles: no adaptation
ADAPT_QUANTILE = _f("ADAPT_QUANTILE", 0.90)            # benign score quantile tracked against the reference
ADAPT_DEADBAND_LOGIT = _f("ADAPT_DEADBAND_LOGIT", 0.5)   # smaller shifts are sampling noise: no change
ADAPT_SMOOTH_UPDATES = _i("ADAPT_SMOOTH_UPDATES", 5)     # shift = median of the last N updates
ADAPT_UPDATE_EVERY_S = _f("ADAPT_UPDATE_EVERY_S", 30.0)
ADAPT_MAX_STEP_LOGIT = _f("ADAPT_MAX_STEP_LOGIT", 0.25)   # per update
ADAPT_MAX_UP_LOGIT = _f("ADAPT_MAX_UP_LOGIT", 2.0)       # bounds around the trained threshold (logit units)
ADAPT_MAX_DOWN_LOGIT = _f("ADAPT_MAX_DOWN_LOGIT", 0.5)
ADAPT_CLEAN_S = _f("ADAPT_CLEAN_S", 60.0)              # no non-ML evidence for this long = presumed benign
ADAPT_FREEZE_SHARE = _f("ADAPT_FREEZE_SHARE", 0.15)    # freeze while this share of vehicles has corroborated alerts
DRIFT_PSI_WARN = _f("DRIFT_PSI_WARN", 0.10)
DRIFT_PSI_ALERT = _f("DRIFT_PSI_ALERT", 0.25)
# Fallback: under confirmed drift, if this share of recent uncorroborated vehicles was
# flagged by ML at all, ML evidence drops to WEAK (needs physics corroboration)
# until the drift subsides for ADAPT_RECOVER_UPDATES updates.
ADAPT_FALLBACK_SHARE = _f("ADAPT_FALLBACK_SHARE", 0.30)
ADAPT_RECOVER_UPDATES = _i("ADAPT_RECOVER_UPDATES", 4)
ADAPT_FALLBACK_RECENT_S = _f("ADAPT_FALLBACK_RECENT_S", 120.0)  # flagged share over vehicles heard this recently
SHADOW_DIR = os.getenv("SHADOW_DIR", os.path.join(_IDS_ROOT, "artifacts_candidate"))
SHADOW_MIN_MSGS = _i("SHADOW_MIN_MSGS", 2000)          # live messages scored before a promotion is considered
SHADOW_MAX_BENIGN_FLAG_RATIO = _f("SHADOW_MAX_BENIGN_FLAG_RATIO", 1.2)
SHADOW_MIN_ATTACK_RECALL_RATIO = _f("SHADOW_MIN_ATTACK_RECALL_RATIO", 0.95)

# ── CRL (L0) ─────────────────────────────────────────────────────────────────
CRL_REFRESH_S = _f("CRL_REFRESH_S", 10.0)
CRL_MAX_BACKOFF_S = _f("CRL_MAX_BACKOFF_S", 120.0)

# ── Reporting (L4) ───────────────────────────────────────────────────────────
REPORT_QUEUE_SIZE = _i("REPORT_QUEUE_SIZE", 1_000)
REPORT_TIMEOUT_S = _f("REPORT_TIMEOUT_S", 2.0)
