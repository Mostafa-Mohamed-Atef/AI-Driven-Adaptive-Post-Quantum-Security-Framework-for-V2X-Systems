"""
Layered, evidence-based Intrusion Detection System for V2X.

L0 crypto (CRL) → L1 plausibility → L2 ML → L3 evidence fusion → L4 MA reporting.
Feature definitions live in ids/core/features.py and are shared by the service and
offline training. Entry point: `python -m ids.service`.
"""

__version__ = "2.0.0"
