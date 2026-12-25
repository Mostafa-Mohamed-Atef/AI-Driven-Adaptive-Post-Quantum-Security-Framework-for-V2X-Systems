#!/usr/bin/env python3
"""
IDS testbed vehicle (OBU) — realistic traffic and attacks for the IDS.

vehicles/vehicle.py is the published Paper 1 demo vehicle and stays unchanged;
this module drives cars whose motion is physically consistent (a two-way ring
highway, lane keeping, VeReMi-like sensor noise) and can misbehave, which the
IDS needs. Its messages use the published Paper 1 formats:

  CAM   ECDSA-P256-SHA256 with the pseudonym key issued by the published PCA
        (scms/pca.py); the PCA certificate (without its private key) is attached
  DENM  real CRYSTALS-Dilithium2 (dilithium-py), as in the published vehicles

Units follow ids/core/schema.py: position lat/lon, speed m/s, heading compass
degrees (0 = north, clockwise), accel m/s².

`--attack` turns the vehicle into a misbehaving insider that mirrors the
VeReMi NextGen attack types. Ground truth (which messages were malicious) is
written to data/vehicles/groundtruth_<id>.jsonl and never put on the air.

    python vehicles/ids_vehicle.py --id 29 --attack constPosOffset --attack-start 20
"""

import argparse
import base64
import collections
import copy
import hashlib
import json
import logging
import math
import os
import random
import socket
import sys
import threading
import time
import zlib

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

try:   # real CRYSTALS-Dilithium2, as in the published vehicles
    from dilithium_py.dilithium import Dilithium2
    PQC_AVAILABLE = True
except ImportError:   # pragma: no cover
    Dilithium2 = None
    PQC_AVAILABLE = False

BROADCAST_ADDR = "255.255.255.255" if sys.platform == "win32" else "<broadcast>"
BROADCAST_PORT = 5020
M_PER_DEG_LAT = 111_320.0

ORIGIN_LAT = float(os.environ.get("ORIGIN_LAT", "48.37"))
ORIGIN_LON = float(os.environ.get("ORIGIN_LON", "10.89"))

CAM_PERIOD_S = 1.0
DENM_EVERY_N_CAMS = 10

# The road: a two-way ring highway around the origin (2.5 km, like the VeReMi
# NextGen highway section), three lanes each way. Counter-clockwise traffic uses
# the outer lanes, clockwise traffic the inner ones. All cars in a lane drive at
# that lane's speed, so independent vehicles (one per container) never collide.
ROAD_RADIUS_M = 400.0
LANE_WIDTH_M = 3.5
LANES_PER_DIRECTION = 3
LANE_SPEEDS_MPS = (14.0, 17.0, 20.0)
ON_RAMPS_DEG = (0.0, 90.0, 180.0, 270.0)   # polar angles where vehicles enter

# Sensor noise, matched to benign VeReMi NextGen (|claimed - movement-derived|
# speed ~0.1 m/s, heading ~2.6 deg median) and its claimed confidence values.
GPS_SIGMA_M = 0.1
SPEED_SIGMA_MPS = 0.05
HEADING_SIGMA_DEG = 2.5


def lane_radius(direction, lane):
    """Radius of a lane centre; direction +1 = counter-clockwise, -1 = clockwise."""
    return ROAD_RADIUS_M + direction * LANE_WIDTH_M * (lane + 0.5)


def default_placement(vehicle_id):
    """(direction, lane, ramp angle deg) for a numeric vehicle id: ids 1, 2, 9 (the
    Docker vehicles) get three different lanes."""
    slot = max(int(vehicle_id) - 1, 0)
    direction = 1 if slot % 2 == 0 else -1
    lane = (slot // 2) % LANES_PER_DIRECTION
    ramp = ON_RAMPS_DEG[(slot // (2 * LANES_PER_DIRECTION)) % len(ON_RAMPS_DEG)]
    return direction, lane, ramp

# The attacks the training data and the drift/poisoning experiments draw from. Do not
# extend this list: it would change which vehicle runs which attack in those experiments.
FIRST_ATTACKS = [
    "none", "constPosOffset", "randomPosOffset", "constSpeedOffset", "randomSpeedOffset",
    "zeroSpeed", "reversedHeading", "suddenStop", "feignedBraking", "accelMultiplication",
    "timeDelay", "replay", "dos", "sybil", "tamper",
]
# Added later; no model in ids/artifacts was trained on them.
ATTACKS = FIRST_ATTACKS + ["positionMirroring", "suddenConstantSpeed"]


class Vehicle:
    """Kinematics, message construction, and attack behaviour (no sockets)."""

    def __init__(self, vehicle_id, attack="none", attack_start=0.0, seed=None,
                 certificate_id=None, start_time=None, key=None,
                 direction=None, lane=None, start_deg=None, noise_scale=1.0, pqc="sim"):
        """`pqc`: "dilithium2" signs DENMs with real Dilithium2 (~80 ms each, used by
        the live node); "sim" uses the published SHA-512 fallback, for fast
        offline experiments that never look at DENM signatures."""
        self.vehicle_id = str(vehicle_id)
        self.attack = attack
        self.attack_start = attack_start
        self.rng = random.Random(seed if seed is not None else zlib.crc32(self.vehicle_id.encode()))
        self.noise_scale = noise_scale   # sensor quality: multiplies GPS/speed/heading noise
        self.key = key or ec.generate_private_key(ec.SECP256R1())   # replaced by the PCA's pseudonym key
        self.certificate_id = certificate_id or f"local_cert_{self.vehicle_id}"
        self.certificate = None   # published PCA certificate (no private key), attached to CAMs
        self.pqc = "dilithium2" if pqc == "dilithium2" and PQC_AVAILABLE else "sim"
        if self.pqc == "dilithium2":
            self.pqc_public_key, self.pqc_secret_key = Dilithium2.keygen()

        # Place on the ring road (see ROAD_RADIUS_M); unset arguments follow the id.
        n = int(self.vehicle_id) if self.vehicle_id.isdigit() else self.rng.randint(1, 50)
        d0, l0, r0 = default_placement(n)
        self.direction = d0 if direction is None else direction
        self.lane = l0 if lane is None else lane
        self.radius = lane_radius(self.direction, self.lane)
        self.theta = math.radians(r0 if start_deg is None else start_deg)   # polar angle
        self.target_speed = LANE_SPEEDS_MPS[self.lane]
        self.speed = self.target_speed
        self.accel = 0.0
        self._place()
        self.t0 = time.time() if start_time is None else start_time
        self.last_t = self.t0
        self.cam_count = 0
        self.history = collections.deque(maxlen=60)   # (send_time, signed message) for replay/delay
        self._const_offset = (self.rng.uniform(40, 80), self.rng.uniform(40, 80))
        self._speed_offset = self.rng.uniform(8, 15)

    def public_key_pem(self):
        return self.key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()

    def public_key_hex(self):
        """Compressed X9.62 point, hex — the published message format."""
        return self.key.public_key().public_bytes(
            serialization.Encoding.X962, serialization.PublicFormat.CompressedPoint).hex()

    def set_certificate(self, certificate):
        """Use a certificate from the published PCA (scms/pca.py): it issues the
        pseudonym key pair itself. The private key is kept and never broadcast."""
        cert = dict(certificate)
        private_hex = cert.pop("pseudonym_private_key", None)
        if private_hex:
            self.key = serialization.load_der_private_key(bytes.fromhex(private_hex), password=None)
        self.certificate = cert
        self.certificate_id = cert["certificate_id"]

    # ── kinematics ───────────────────────────────────────────────────────────

    def _place(self):
        """True position and compass heading from the polar angle on the lane."""
        self.x = self.radius * math.cos(self.theta)
        self.y = self.radius * math.sin(self.theta)
        # tangent direction: polar angle +/- 90 deg (maths convention) -> compass
        self.heading = (90.0 - math.degrees(self.theta) - self.direction * 90.0) % 360.0

    def advance(self, now):
        dt = now - self.last_t
        self.last_t = now
        self.accel = max(-2.0, min(2.0, 0.3 * (self.target_speed - self.speed) + self.rng.gauss(0, 0.3)))
        self.speed = max(0.0, self.speed + self.accel * dt)
        self.theta += self.direction * self.speed * dt / self.radius
        self._place()

    def observe(self):
        """What the on-board sensors report: true state plus GPS/heading noise."""
        g, k = self.rng.gauss, self.noise_scale
        return (self.x + g(0, GPS_SIGMA_M * k), self.y + g(0, GPS_SIGMA_M * k),
                max(0.0, self.speed + g(0, SPEED_SIGMA_MPS * k)),
                (self.heading + g(0, HEADING_SIGMA_DEG * k)) % 360.0, self.accel)

    @staticmethod
    def to_latlon(x, y):
        lat = ORIGIN_LAT + y / M_PER_DEG_LAT
        lon = ORIGIN_LON + x / (M_PER_DEG_LAT * math.cos(math.radians(ORIGIN_LAT)))
        return lat, lon

    def attacking(self, now):
        return self.attack != "none" and now - self.t0 >= self.attack_start

    # ── messages ─────────────────────────────────────────────────────────────

    def _cam_data(self, now, x, y, speed, heading, accel, vehicle_id=None):
        lat, lon = self.to_latlon(x, y)
        return {
            "message_type": "CAM",
            "vehicle_id": vehicle_id or self.vehicle_id,
            "certificate_id": self.certificate_id,
            "timestamp": now,
            "position": [round(lat, 7), round(lon, 7)],
            "speed": round(speed, 3),
            "heading": round(heading % 360.0, 3),
            "acceleration": round(accel, 3),
            # claimed confidences, distributed like benign VeReMi NextGen
            "pos_confidence": round(min(7.2, max(0.2, self.rng.gauss(3.9, 1.4))), 3),
            "speed_confidence": round(abs(self.rng.gauss(0, 0.003)), 5),
            "heading_confidence": round(abs(self.rng.gauss(0, 3.5)), 3),
            "accel_confidence": round(abs(self.rng.gauss(0, 0.0001)), 6),
            "crypto_type": "ECDSA-P256-SHA256",
        }

    def sign_cam(self, data):
        """Published CAM format: hex ECDSA signature over the sorted JSON data, plus
        the signer's public key; the PCA certificate is attached when there is one."""
        body = json.dumps(data, sort_keys=True).encode()
        msg = {"data": data, "signature": self.key.sign(body, ec.ECDSA(hashes.SHA256())).hex(),
               "public_key": self.public_key_hex(), "crypto": "classical"}
        if self.certificate is not None:
            msg["certificate"] = self.certificate
        return msg

    def make_denm(self, now, event_type="accident", severity=3):
        """Published DENM format: real Dilithium2 (or the published SHA-512 fallback)."""
        lat, lon = self.to_latlon(self.x, self.y)
        algorithm = "CRYSTALS-DILITHIUM2" if self.pqc == "dilithium2" else "SHA512-SIM"
        data = {
            "message_type": "DENM", "vehicle_id": self.vehicle_id,
            "certificate_id": self.certificate_id, "event_type": event_type,
            "severity": severity, "position": [round(lat, 7), round(lon, 7)],
            "timestamp": now, "validity": now + 300, "crypto_type": algorithm,
        }
        body = json.dumps(data, sort_keys=True).encode()
        if self.pqc == "dilithium2":
            sig = base64.b64encode(Dilithium2.sign(self.pqc_secret_key, body)).decode()
            pub = base64.b64encode(self.pqc_public_key).decode()
        else:
            sig, pub = hashlib.sha512(body).hexdigest(), ""
        return {"data": data, "signature": sig, "public_key": pub,
                "crypto": "post_quantum", "pqc_algorithm": algorithm}

    def step(self, now):
        """Advance to `now` and return [(message, is_malicious)] to send this tick."""
        if self.attack == "suddenConstantSpeed" and self.attacking(now) and not hasattr(self, "_frozen_speed"):
            # as in VeReMi NextGen, the claimed speed freezes while the real speed changes;
            # cars here hold their speed, so this one really slows down (by 4-14 m/s)
            self._frozen_speed = self.speed
            self.target_speed *= self.rng.uniform(0.3, 0.7)
        self.advance(now)
        self.cam_count += 1
        self.obs = self.observe()
        honest = self.sign_cam(self._cam_data(now, *self.obs))
        self.history.append((now, honest))
        out = self._attack_messages(now, honest) if self.attacking(now) else [(honest, False)]
        if self.cam_count % DENM_EVERY_N_CAMS == 0:
            out.append((self.make_denm(now), False))
        return out

    def _attack_messages(self, now, honest):
        a = self.attack
        x, y, spd, hed, acl = self.obs
        if a == "constPosOffset":
            x, y = x + self._const_offset[0], y + self._const_offset[1]
        elif a == "randomPosOffset":
            x, y = x + self.rng.uniform(-150, 150), y + self.rng.uniform(-150, 150)
        elif a == "constSpeedOffset":
            spd = spd + self._speed_offset
        elif a == "randomSpeedOffset":
            spd = max(0.0, spd + self.rng.uniform(-15, 15))
        elif a == "zeroSpeed":
            spd = 0.0
        elif a == "reversedHeading":
            hed = (hed + 180.0) % 360.0
        elif a == "suddenStop":
            if not hasattr(self, "_stop_pos"):
                self._stop_pos = (x, y)
            x, y = self._stop_pos
            spd, acl = 0.0, 0.0
        elif a == "positionMirroring":
            # as in VeReMi NextGen: reflected across the road's centre line, so the car
            # appears in the oncoming lanes; its speed and heading stay true
            k = 2.0 * ROAD_RADIUS_M / math.hypot(x, y) - 1.0
            x, y = x * k, y * k
        elif a == "suddenConstantSpeed":
            lie = abs(self._frozen_speed - spd) >= 1.0     # VeReMi labels changes from 1 m/s
            return [(self.sign_cam(self._cam_data(now, x, y, self._frozen_speed, hed, acl)), lie)]
        elif a == "feignedBraking":
            acl = -self.rng.uniform(6, 9)
        elif a == "accelMultiplication":
            acl = acl * self.rng.uniform(5, 20)
        elif a == "timeDelay":
            old = [m for t, m in self.history if now - t >= 5.0]
            if old:
                d = copy.deepcopy(old[-1]["data"])
                d["timestamp"] = now
                return [(self.sign_cam(d), True)]
            return [(honest, False)]
        elif a == "replay":
            old = [m for t, m in self.history if now - t >= 5.0]
            return [(honest, False)] + ([(old[0], True)] if old else [])
        elif a == "dos":
            return [(self.sign_cam(self._cam_data(now + i * 0.05, x, y, spd, hed, acl)), True)
                    for i in range(10)]
        elif a == "tamper":
            # an outsider alters a genuine message in transit: the signature no longer matches
            forged = copy.deepcopy(honest)
            forged["data"]["position"][0] += 0.0005
            return [(forged, True)]
        elif a == "sybil":
            ghosts = []
            for k in range(1, 4):
                ghosts.append((self.sign_cam(self._cam_data(
                    now, x + 1.0 * k, y + 0.5 * k, spd * 0.4, hed, acl,
                    vehicle_id=f"{self.vehicle_id}-ghost{k}")), True))
            return [(honest, False)] + ghosts
        return [(self.sign_cam(self._cam_data(now, x, y, spd, hed, acl)), True)]


# ── Network node ─────────────────────────────────────────────────────────────

def request_certificate(vehicle_id, public_key_pem, attempts=10):
    """Ask the published PCA for a pseudonym certificate (retries while it starts).
    The response is the certificate itself, including the pseudonym private key."""
    url = os.environ.get("PCA_URL", "http://pca:5005")
    import requests
    for attempt in range(attempts):
        try:
            resp = requests.post(f"{url}/issue_pseudonym_cert",
                                 json={"vehicle_id": vehicle_id, "public_key": public_key_pem}, timeout=3)
            resp.raise_for_status()
            return resp.json()
        except Exception as exc:
            logging.warning("Pseudonym certificate request failed (%s), attempt %d/%d", exc, attempt + 1, attempts)
            time.sleep(min(2 ** attempt, 10))
    logging.warning("No pseudonym certificate; sending unsigned-certificate CAMs")
    return None


class VehicleNode:
    def __init__(self, vehicle: Vehicle, groundtruth_dir):
        self.v = vehicle
        self.ids_addr = (os.environ.get("IDS_HOST", "ids-service"), int(os.environ.get("IDS_PORT", "5011")))
        self.dash_addr = (os.environ.get("DASHBOARD_HOST", "dashboard"),
                          int(os.environ.get("DASHBOARD_PORT", "5008")))
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        os.makedirs(groundtruth_dir, exist_ok=True)
        self.gt = open(os.path.join(groundtruth_dir, f"groundtruth_{vehicle.vehicle_id}.jsonl"),
                       "a", encoding="utf-8")
        self.listening = True

    def send(self, msg):
        payload = json.dumps(msg).encode()
        for addr in ((BROADCAST_ADDR, BROADCAST_PORT), self.ids_addr, self.dash_addr):
            try:
                self.sock.sendto(payload, addr)
            except OSError as exc:
                logging.debug("send to %s failed: %s", addr, exc)

    def run(self, duration=None):
        threading.Thread(target=self._listen, daemon=True).start()
        end = None if duration is None else time.time() + duration
        next_tick = time.time()
        while end is None or time.time() < end:
            now = time.time()
            for msg, malicious in self.v.step(now):
                self.send(msg)
                d = msg["data"]
                # "send_time" is what the message claims (a replayed message keeps its
                # original one); "sent_at" is when it really went on the air
                self.gt.write(json.dumps({"send_time": d["timestamp"], "sent_at": now, "vehicle_id": d["vehicle_id"],
                                          "type": d["message_type"], "malicious": malicious,
                                          "attack": self.v.attack if malicious else "none"}) + "\n")
            self.gt.flush()
            logging.info("Vehicle %s tick %d%s", self.v.vehicle_id, self.v.cam_count,
                         f" [attacking: {self.v.attack}]" if self.v.attacking(now) else "")
            next_tick += CAM_PERIOD_S
            if next_tick < time.time():
                # fell behind (host stall): skip the missed beacons, never send a catch-up burst
                next_tick = time.time() + CAM_PERIOD_S
            time.sleep(max(0.0, next_tick - time.time()))

    def _listen(self):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            s.bind(("0.0.0.0", BROADCAST_PORT))
        except OSError as exc:
            logging.debug("broadcast listen unavailable: %s", exc)
            return
        s.settimeout(1.0)
        while self.listening:
            try:
                s.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                break


def main():
    ap = argparse.ArgumentParser(description="IDS testbed vehicle node")
    ap.add_argument("--id", required=True, help="vehicle id, or several (1,2,3) to run in this process")
    ap.add_argument("--no-pqc", action="store_true", help="SHA-512 stand-in instead of real Dilithium2 for DENMs")
    ap.add_argument("--attack", default=os.environ.get("ATTACK", "none"), choices=ATTACKS)
    ap.add_argument("--attack-start", type=float, default=float(os.environ.get("ATTACK_START", "20")))
    ap.add_argument("--duration", type=float, default=None, help="seconds to run (default forever)")
    ap.add_argument("--groundtruth-dir", default=os.environ.get("GROUNDTRUTH_DIR", "data/vehicles"))
    ap.add_argument("--cert-attempts", type=int, default=10)
    args = ap.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s - VEHICLE - %(levelname)s - %(message)s")

    ids = args.id.split(",")
    threads = [threading.Thread(target=run_vehicle, args=(v, args, i / len(ids)), daemon=True) for i, v in enumerate(ids)]
    try:
        for t in threads:
            t.start()
        for t in threads:
            while t.is_alive():
                t.join(1.0)
    except KeyboardInterrupt:
        pass


def run_vehicle(vehicle_id, args, delay=0.0):
    vehicle = Vehicle(vehicle_id, attack=args.attack, attack_start=args.attack_start,
                      pqc="sim" if args.no_pqc else "dilithium2")
    cert = request_certificate(vehicle.vehicle_id, vehicle.public_key_pem(), args.cert_attempts)
    if cert:
        vehicle.set_certificate(cert)
    logging.info("Vehicle %s (cert %s, attack=%s from t+%.0fs)", vehicle.vehicle_id,
                 vehicle.certificate_id, args.attack, args.attack_start)
    time.sleep(delay)      # vehicles of one process do not all send at the same moment
    VehicleNode(vehicle, args.groundtruth_dir).run(args.duration)


if __name__ == "__main__":
    main()
