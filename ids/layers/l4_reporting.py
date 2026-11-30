"""
L4 — asynchronous evidence reports to the Misbehavior Authority.

Alerts are queued and POSTed to MA `/ids_alert` by a background thread, so the
detection path never waits on the network. The MA, not the IDS, decides on
revocation.
"""

from __future__ import annotations

import logging
import queue
import threading

import requests

from ids import config

logger = logging.getLogger(__name__)


class MAReporter:
    def __init__(self, ma_url: str = config.MA_URL,
                 queue_size: int = config.REPORT_QUEUE_SIZE,
                 timeout_s: float = config.REPORT_TIMEOUT_S):
        self._url = f"{ma_url}/ids_alert"
        self._timeout = timeout_s
        self._queue: queue.Queue = queue.Queue(maxsize=queue_size)
        self.sent = self.failed = self.dropped = 0
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        if self._thread is None:
            self._thread = threading.Thread(target=self._run, name="ma-reporter", daemon=True)
            self._thread.start()

    def submit(self, alert: dict) -> None:
        try:
            self._queue.put_nowait(dict(alert, reporter=config.IDS_INSTANCE_ID))
        except queue.Full:
            self.dropped += 1

    def _run(self) -> None:
        while True:
            alert = self._queue.get()
            try:
                requests.post(self._url, json=alert, timeout=self._timeout).raise_for_status()
                self.sent += 1
            except Exception as exc:
                self.failed += 1
                logger.warning("MA report failed for %s: %s", alert.get("vehicle_id"), exc)

    def status(self) -> dict:
        return {"sent": self.sent, "failed": self.failed, "dropped": self.dropped,
                "queued": self._queue.qsize()}
