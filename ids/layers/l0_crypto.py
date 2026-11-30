"""
L0 — credential checks, on the published Paper 1 message formats.

* `CRLCache`: the CRL is pulled from the Misbehavior Authority by a background
  thread with exponential backoff; the message path only reads an in-memory set.
* `SignatureVerifier`:
  - CAM (`crypto: classical`): the attached pseudonym certificate must be signed
    by the PCA (scms/pca.py: ECDSA-P256 over the sorted JSON of the certificate
    fields, hex), unexpired and name the same certificate id as the message; the
    message signature (hex ECDSA over the sorted JSON data) must verify under the
    certificate's pseudonym public key. The PCA public key comes from the PCA's
    `/health` (`pca_public_key`, compressed point, hex) in the background;
    verified certificates are cached.
  - DENM (`crypto: post_quantum`): real CRYSTALS-Dilithium2 signatures are
    verified with dilithium-py against the public key the message carries (the
    published scheme does not certify Dilithium keys, so this proves integrity,
    not identity); the published SHA-512 stand-in is checked as such.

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
from datetime import datetime, timezone

import requests
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from ids import config
from ids.core.evidence import STRONG, WEAK, Evidence
from ids.core.schema import BSM

try:
    from dilithium_py.dilithium import Dilithium2
except ImportError:   # pragma: no cover - the IDS image installs it
    Dilithium2 = None

logger = logging.getLogger(__name__)

_ECDSA = ec.ECDSA(hashes.SHA256())
# The certificate fields the published PCA signs (scms/pca.py, PseudonymCA.verify_cert).
CERT_SIGNED_FIELDS = ("certificate_id", "vehicle_id", "issuer", "not_before", "not_after",
                      "crypto_algorithm", "pseudonym_public_key")


def _canonical_cert(cert: dict) -> bytes:
    return json.dumps({k: cert[k] for k in CERT_SIGNED_FIELDS}, sort_keys=True).encode()


def _canonical_message(data: dict) -> bytes:
    return json.dumps(data, sort_keys=True).encode()


def _point(hex_key: str) -> ec.EllipticCurvePublicKey:
    return ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), bytes.fromhex(hex_key))


def _utc_ts(iso: str) -> float:
    return datetime.fromisoformat(iso).replace(tzinfo=timezone.utc).timestamp()


class SignatureVerifier:
    def __init__(self, pca_url: str = config.PCA_URL, pca_public_hex: str | None = None,
                 cache_size: int = 10_000):
        self._url = f"{pca_url}/health"
        self._pca_key = _point(pca_public_hex) if pca_public_hex else None
        self._certs: OrderedDict[str, tuple] = OrderedDict()   # cert_id -> (public key, expires, pca_verified)
        self._cache_size = cache_size
        self.verified = self.failed = self.pqc_verified = 0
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
                self._pca_key = _point(resp.json()["pca_public_key"])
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
        if data is None or crypto not in ("classical", "post_quantum"):
            return []   # not a signed V2X message (e.g. dataset replay)
        if crypto == "post_quantum":
            return self._check_pqc(raw, data)

        cert = raw.get("certificate")
        if not isinstance(cert, dict) or not all(k in cert for k in CERT_SIGNED_FIELDS):
            return [Evidence("missing_certificate", WEAK, "signed message without a PCA certificate", "crypto")]
        if cert["certificate_id"] != data.get("certificate_id"):
            return [Evidence("certificate_mismatch", STRONG,
                             "message names a different certificate than it carries", "crypto")]
        entry = self._certificate(cert)
        if entry is None:
            self.failed += 1
            return [Evidence("invalid_certificate", STRONG, "certificate not signed by the PCA", "crypto")]
        key, expires, _ = entry
        ev = []
        if bsm.recv_time > expires:
            ev.append(Evidence("expired_certificate", STRONG, "pseudonym certificate expired", "crypto"))
        try:
            key.verify(bytes.fromhex(bsm.signature), _canonical_message(data), _ECDSA)
            self.verified += 1
        except (InvalidSignature, ValueError, TypeError):
            self.failed += 1
            ev.append(Evidence("invalid_signature", STRONG, "message signature does not verify", "crypto"))
        return ev

    def _certificate(self, cert: dict):
        cid = cert["certificate_id"]
        hit = self._certs.get(cid)
        if hit is not None and (hit[2] or self._pca_key is None):
            self._certs.move_to_end(cid)
            return hit
        try:
            if self._pca_key is not None:
                self._pca_key.verify(bytes.fromhex(cert.get("pca_signature", "")), _canonical_cert(cert), _ECDSA)
            entry = (_point(cert["pseudonym_public_key"]), _utc_ts(cert["not_after"]), self._pca_key is not None)
        except (InvalidSignature, ValueError, TypeError, KeyError):
            return None
        self._certs[cid] = entry
        if len(self._certs) > self._cache_size:
            self._certs.popitem(last=False)
        return entry

    def _check_pqc(self, raw: dict, data: dict) -> list[Evidence]:
        body = _canonical_message(data)
        algorithm = raw.get("pqc_algorithm", "")
        if algorithm == "CRYSTALS-DILITHIUM2":
            if Dilithium2 is None:
                return []   # cannot verify without dilithium-py: no evidence either way
            try:
                ok = Dilithium2.verify(base64.b64decode(raw.get("public_key", "")), body,
                                       base64.b64decode(raw.get("signature", "")))
            except Exception:
                ok = False
        elif algorithm == "SHA512-SIM":
            ok = raw.get("signature") == hashlib.sha512(body).hexdigest()
        else:
            return [Evidence("invalid_signature", STRONG, f"unknown PQC algorithm {algorithm!r}", "crypto")]
        if not ok:
            self.failed += 1
            return [Evidence("invalid_signature", STRONG, f"{algorithm} signature does not verify", "crypto")]
        self.pqc_verified += 1
        return []

    def status(self) -> dict:
        return {"pca_key_loaded": self._pca_key is not None, "verified": self.verified,
                "pqc_verified": self.pqc_verified, "failed": self.failed,
                "cached_certificates": len(self._certs), "dilithium2": Dilithium2 is not None}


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
