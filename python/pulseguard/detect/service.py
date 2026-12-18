"""Live detector: every N seconds, score the last window of events in ClickHouse and emit alerts.

    python -m pulseguard.detect.service
"""
from __future__ import annotations

import json
import logging
import signal
import threading
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer

from pulseguard.config import settings
from pulseguard.detect.model import Alert, PulseGuardModel
from pulseguard.features import compute_features
from pulseguard.store import ALERT_COLUMNS, EVENT_COLUMNS_SQL, connect

log = logging.getLogger("pulseguard.detector")


class Health:
    last_ok = time.time()
    interval = 30


class _Handler(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        healthy = time.time() - Health.last_ok < 4 * Health.interval + 30
        self.send_response(200 if healthy and self.path in ("/healthz", "/readyz") else 503)
        self.end_headers()
        self.wfile.write(b"ok" if healthy else b"stale")

    def log_message(self, *_):
        pass


def _dt(ts: float) -> datetime:
    return datetime.fromtimestamp(ts, tz=timezone.utc)


class DetectorService:
    def __init__(self) -> None:
        self.cfg = settings()
        self.model = PulseGuardModel.load(self.cfg.model_path)
        self.ch = connect(self.cfg)
        self.recent: dict[tuple[str, str], float] = {}
        self.producer = None
        try:
            from confluent_kafka import Producer

            self.producer = Producer({"bootstrap.servers": self.cfg.kafka_bootstrap, "client.id": "pulseguard-detector"})
        except Exception as exc:  # noqa: BLE001 - alerts still land in ClickHouse
            log.warning("Kafka producer unavailable, alerts go to ClickHouse only: %s", exc)
        self._load_recent()

    def _load_recent(self) -> None:
        rows = self.ch.query(
            "SELECT entity, technique_id, toUnixTimestamp(max(created_at)) FROM alerts "
            "WHERE created_at > now() - toIntervalSecond(%(s)s) GROUP BY entity, technique_id",
            parameters={"s": self.cfg.dedupe_seconds}).result_rows
        self.recent = {(e, t): float(ts) for e, t, ts in rows}

    def run_once(self, now: float | None = None) -> list[Alert]:
        now = now or time.time()
        start = now - self.cfg.window_seconds
        t0 = time.perf_counter()
        # Never score a partially filled window (e.g. right after start-up): the model was trained on
        # full windows and short ones look anomalous simply because every count is small.
        earliest = self.ch.query(
            "SELECT toUnixTimestamp64Milli(min(ts)) / 1000 FROM events WHERE ts >= fromUnixTimestamp64Milli(%(a)s)",
            parameters={"a": int((start - 120) * 1000)}).result_rows[0][0]
        if not earliest or earliest > start + 15:
            log.info("warming up: window not yet full (have %.0fs of %ss)", now - (earliest or now),
                     self.cfg.window_seconds)
            return []
        # constant column list; all values are bound parameters
        df = self.ch.query_df(
            f"SELECT {EVENT_COLUMNS_SQL} FROM events WHERE ts >= fromUnixTimestamp64Milli(%(a)s) "  # nosec B608
            "AND ts < fromUnixTimestamp64Milli(%(b)s)",
            parameters={"a": int(start * 1000), "b": int(now * 1000)})
        if df.empty:
            log.info("no events in window")
            return []
        ti = dict(self.ch.query(
            "SELECT toString(src_ip), any(ti_indicator) FROM events WHERE ts >= fromUnixTimestamp64Milli(%(a)s) "
            "AND ti_match = 1 GROUP BY src_ip", parameters={"a": int(start * 1000)}).result_rows)
        fs = compute_features(df, self.model.known_dsts)
        alerts = self.model.detect(fs, start, now, mode="hybrid", ti_entities=ti)
        fresh = []
        for a in alerts:
            key = (a.entity, a.technique_id)
            if now - self.recent.get(key, 0) < self.cfg.dedupe_seconds:
                continue
            self.recent[key] = now
            fresh.append(a)
        if fresh:
            self._publish(fresh)
        log.info("window %d events, %d entities -> %d alerts (%d new) in %.0f ms", len(df), len(fs.X), len(alerts),
                 len(fresh), (time.perf_counter() - t0) * 1000)
        return fresh

    def _publish(self, alerts: list[Alert]) -> None:
        rows = []
        for a in alerts:
            r = a.to_record()
            r["window_start"], r["window_end"] = _dt(a.window_start), _dt(a.window_end)
            r["ti_match"] = int(a.ti_match)
            rows.append([r[c] for c in ALERT_COLUMNS])
            log.warning("ALERT [%s] %s %s: %s", a.severity, a.technique_id, a.entity, a.summary)
            if self.producer is not None:
                self.producer.produce(self.cfg.alerts_topic, key=a.entity.encode(),
                                      value=json.dumps(a.to_record()).encode())
        self.ch.insert("alerts", rows, column_names=ALERT_COLUMNS)
        if self.producer is not None:
            self.producer.flush(5)

    def run(self, stop: threading.Event) -> None:
        Health.interval = self.cfg.detect_interval_seconds
        while not stop.is_set():
            try:
                self.run_once()
                Health.last_ok = time.time()
            except Exception:  # noqa: BLE001 - keep the loop alive; health endpoint goes stale if this persists
                log.exception("detection cycle failed")
            stop.wait(self.cfg.detect_interval_seconds)


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    signal.signal(signal.SIGINT, lambda *_: stop.set())
    server = HTTPServer(("0.0.0.0", 8081), _Handler)  # nosec B104 - container health endpoint
    threading.Thread(target=server.serve_forever, daemon=True).start()
    DetectorService().run(stop)


if __name__ == "__main__":
    main()
