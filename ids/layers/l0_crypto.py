"""
L0 — credential checks.

* `CRLCache`: the CRL is pulled from the Misbehavior Authority by a background
  thread with exponential backoff; the message path only reads an in-memory set.
* `SignatureVerifier`: checks the pseudonym certificate attached to a message
  (PCA signature, expiry, matching certificate id) and the message signature
  made with the certificate's key (scms/pca.py, vehicles/vehicle.py). The PCA
  public key is fetched in the background; verified certificates are cached.

Neither ever blocks the message path on the network.
"""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import threading
import time
from collections import OrderedDict

import requests
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from ids import config
from ids.core.evidence import STRONG, WEAK, Evidence
from ids.core.schema import BSM

logger = logging.getLogger(__name__)

_ECDSA = ec.ECDSA(hashes.SHA256())


def _canonical_cert(body: dict) -> bytes:
    return json.dumps(body, sort_keys=True, separators=(",", ":")).encode()


def _canonical_message(data: dict) -> bytes:
    return json.dumps(data, sort_keys=True).encode()


class SignatureVerifier:
    def __init__(self, pca_url: str = config.PCA_URL, pca_public_pem: str | None = None,
                 cache_size: int = 10_000):
        self._url = f"{pca_url}/public_key"
        self._pca_key = serialization.load_pem_public_key(pca_public_pem.encode()) if pca_public_pem else None
        self._certs: OrderedDict[str, tuple] = OrderedDict()   # cert_id -> (public key, expires, pca_verified)
        self._cache_size = cache_size
        self.verified = self.failed = 0
        self._thread: threading.Thread | None = None

    # ── PCA key ──────────────────────────────────────────────────────────────

    def start(self) -> None:
        if self._thread is None and self._pca_key is None:
            self._thread = threading.Thread(target=self._fetch_pca_key, name="pca-key", daemon=True)
            self._thread.start()

    def _fetch_pca_key(self) -> None:
        delay = 2.0
        while self._pca_key is None:
            try:
                resp = requests.get(self._url, timeout=3)
                resp.raise_for_status()
                self._pca_key = serialization.load_pem_public_key(resp.json()["public_key"].encode())
                self._certs.clear()   # re-verify certificates cached before the key was known
                logger.info("PCA public key loaded")
            except Exception as exc:
                logger.warning("PCA key fetch failed (%s); retrying in %.0fs", exc, delay)
                time.sleep(delay)
                delay = min(delay * 2, config.CRL_MAX_BACKOFF_S)

    # ── checks ───────────────────────────────────────────────────────────────

    def check(self, bsm: BSM) -> list[Evidence]:
        raw, crypto = bsm.raw, bsm.crypto
        data = raw.get("data") if isinstance(raw.get("data"), dict) else None
        if data is None or crypto not in ("classical", "pqc"):
            return []   # not a signed V2X message (e.g. dataset replay)
        if crypto == "pqc":
            return self._check_pqc_sim(raw, data)

        cert = raw.get("certificate")
        if not isinstance(cert, dict) or not isinstance(cert.get("body"), dict):
            return [Evidence("missing_certificate", WEAK, "signed message without a certificate", "crypto")]
        body = cert["body"]
        if body.get("certificate_id") != data.get("certificate_id"):
            return [Evidence("certificate_mismatch", STRONG,
                             "message names a different certificate than it carries", "crypto")]
        entry = self._certificate(body, cert.get("signature", ""))
        if entry is None:
            self.failed += 1
            return [Evidence("invalid_certificate", STRONG, "certificate not signed by the PCA", "crypto")]
        key, expires, _ = entry
        ev = []
        if bsm.recv_time > expires:
            ev.append(Evidence("expired_certificate", STRONG, "pseudonym certificate expired", "crypto"))
        try:
            key.verify(base64.b64decode(bsm.signature), _canonical_message(data), _ECDSA)
            self.verified += 1
        except (InvalidSignature, ValueError, TypeError):
            self.failed += 1
            ev.append(Evidence("invalid_signature", STRONG, "message signature does not verify", "crypto"))
        return ev

    def _certificate(self, body: dict, signature: str):
        cid = body.get("certificate_id", "")
        hit = self._certs.get(cid)
        if hit is not None and (hit[2] or self._pca_key is None):
            self._certs.move_to_end(cid)
            return hit
        try:
            if self._pca_key is not None:
                self._pca_key.verify(base64.b64decode(signature), _canonical_cert(body), _ECDSA)
            key = serialization.load_pem_public_key(body["public_key"].encode())
            entry = (key, float(body.get("expires", float("inf"))), self._pca_key is not None)
        except (InvalidSignature, ValueError, TypeError, KeyError):
            return None
        self._certs[cid] = entry
        if len(self._certs) > self._cache_size:
            self._certs.popitem(last=False)
        return entry

    def _check_pqc_sim(self, raw: dict, data: dict) -> list[Evidence]:
        # Dilithium is simulated by the vehicles (SHA-512 over the canonical data).
        expected = hashlib.sha512(_canonical_message(data)).hexdigest()
        if raw.get("signature") != expected:
            self.failed += 1
            return [Evidence("invalid_signature", STRONG, "PQC (simulated) signature does not verify", "crypto")]
        self.verified += 1
        return []

    def status(self) -> dict:
        return {"pca_key_loaded": self._pca_key is not None, "verified": self.verified,
                "failed": self.failed, "cached_certificates": len(self._certs)}


class CRLCache:
    def __init__(self, ma_url: str = config.MA_URL,
                 refresh_s: float = config.CRL_REFRESH_S,
                 max_backoff_s: float = config.CRL_MAX_BACKOFF_S):
        self._url = f"{ma_url}/crl"
        self._refresh_s = refresh_s
        self._max_backoff_s = max_backoff_s
        self._revoked: frozenset[str] = frozenset()
        self.last_refresh: float | None = None
        self.last_error: str | None = None
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        if self._thread is None:
            self._thread = threading.Thread(target=self._run, name="crl-refresh", daemon=True)
            self._thread.start()

    def stop(self) -> None:
        self._stop.set()

    def set_revoked(self, cert_ids) -> None:
        self._revoked = frozenset(cert_ids)

    def is_revoked(self, cert_id: str) -> bool:
        return bool(cert_id) and cert_id in self._revoked

    def check(self, bsm: BSM) -> list[Evidence]:
        if self.is_revoked(bsm.certificate_id):
            return [Evidence("revoked_certificate", STRONG,
                             f"certificate {bsm.certificate_id} is on the CRL", layer="crypto")]
        return []

    def refresh_once(self) -> bool:
        try:
            resp = requests.get(self._url, timeout=3)
            resp.raise_for_status()
            entries = resp.json().get("crl", [])
            self.set_revoked(e["certificate_id"] for e in entries if e.get("certificate_id"))
            self.last_refresh, self.last_error = time.time(), None
            return True
        except Exception as exc:  # network errors must never reach the message path
            self.last_error = str(exc)
            return False

    def _run(self) -> None:
        delay = self._refresh_s
        while not self._stop.is_set():
            if self.refresh_once():
                delay = self._refresh_s
            else:
                logger.warning("CRL refresh failed (%s); retrying in %.0fs", self.last_error, delay)
                delay = min(delay * 2, self._max_backoff_s)
            self._stop.wait(delay)

    def status(self) -> dict:
        return {"revoked": len(self._revoked), "last_refresh": self.last_refresh,
                "last_error": self.last_error}
