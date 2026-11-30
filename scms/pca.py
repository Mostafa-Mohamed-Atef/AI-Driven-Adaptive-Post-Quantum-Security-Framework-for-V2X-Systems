#!/usr/bin/env python3
"""
Pseudonym Certificate Authority (PCA) for the V2X SCMS.

Issues short-lived pseudonym certificates: a compact JSON body
{certificate_id, public_key, issued, expires, algorithm} signed with the PCA's
ECDSA P-256 key. Receivers (vehicles, the IDS) verify a certificate with the
PCA public key from GET /public_key, then verify each message with the
certificate's public key.

The canonical signed form of a certificate body is
json.dumps(body, sort_keys=True, separators=(",", ":")).
"""

import base64
import json
import logging
import os
import time

import requests
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from flask import Flask, jsonify, request

app = Flask(__name__)
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(name)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

ICA_URL = os.getenv('ICA_URL', 'http://intermediate-ca:5002')
MA_URL = os.getenv('MA_URL', 'http://ma:5004')
PSEUDONYM_LIFETIME_S = float(os.getenv('PSEUDONYM_LIFETIME_S', str(7 * 24 * 3600)))

PCA_KEY = ec.generate_private_key(ec.SECP256R1())
PCA_PUBLIC_PEM = PCA_KEY.public_key().public_bytes(
    serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()


def canonical(body):
    return json.dumps(body, sort_keys=True, separators=(",", ":")).encode()


def issue_certificate(public_key_pem, now=None):
    """Return a signed pseudonym certificate for `public_key_pem`."""
    now = time.time() if now is None else now
    body = {
        "certificate_id": f"pc_{os.urandom(6).hex()}",
        "public_key": public_key_pem,
        "issued": now,
        "expires": now + PSEUDONYM_LIFETIME_S,
        "algorithm": "ECDSA_P256_SHA256",
        "issuer": "PCA",
    }
    sig = PCA_KEY.sign(canonical(body), ec.ECDSA(hashes.SHA256()))
    return {"body": body, "signature": base64.b64encode(sig).decode()}


@app.route('/health', methods=['GET'])
def health_check():
    return jsonify({"service": "PCA", "status": "running", "ica_url": ICA_URL}), 200


@app.route('/public_key', methods=['GET'])
def public_key():
    return jsonify({"public_key": PCA_PUBLIC_PEM, "algorithm": "ECDSA_P256_SHA256"}), 200


@app.route('/issue_pseudonym_cert', methods=['POST'])
def issue_pseudonym_cert():
    data = request.get_json(silent=True) or {}
    vehicle_id = data.get('vehicle_id')
    public_key_pem = data.get('public_key')
    if not vehicle_id or not public_key_pem:
        return jsonify({"error": "Missing vehicle_id or public_key"}), 400
    try:
        serialization.load_pem_public_key(public_key_pem.encode())
    except ValueError:
        return jsonify({"error": "public_key is not a valid PEM public key"}), 400

    cert = issue_certificate(public_key_pem)
    logger.info("Issued pseudonym certificate %s", cert["body"]["certificate_id"])
    return jsonify({
        "certificate_id": cert["body"]["certificate_id"],
        "certificate": cert,
        "issuer": "PCA",
        "crypto_algorithm": "ECDSA_P256",
        "status": "issued",
    }), 201


@app.route('/revoke_certificate', methods=['POST'])
def revoke_certificate():
    """Revocation notice (from the MA). Forwarding back to the MA is idempotent there."""
    data = request.get_json(silent=True) or {}
    cert_id = data.get('certificate_id')
    if not cert_id:
        return jsonify({"error": "Missing certificate_id"}), 400
    logger.warning("Revoking certificate: %s", cert_id)
    try:
        requests.post(f"{MA_URL}/report_misbehavior",
                      json={'certificate_id': cert_id, 'reason': 'revoked_by_pca'}, timeout=5)
    except requests.RequestException:
        logger.warning("Could not reach Misbehavior Authority")
    return jsonify({"certificate_id": cert_id, "status": "revoked",
                    "timestamp": __import__('datetime').datetime.now().isoformat()}), 200


if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5006, debug=False)
