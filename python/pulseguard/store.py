"""ClickHouse access shared by the detector and the API."""
from __future__ import annotations

import logging
import time

from pulseguard.config import Settings

log = logging.getLogger("pulseguard.store")

# Detector-visible columns. Ground-truth `label` / `attack_id` are deliberately NOT selected.
EVENT_COLUMNS_SQL = """
    toUnixTimestamp64Milli(ts) / 1000 AS ts, event_type, toString(src_ip) AS src_ip, toString(dst_ip) AS dst_ip,
    dst_port, proto, bytes_out, bytes_in, duration_ms, query, qtype, rcode, user, auth_result, auth_method
"""

ALERT_COLUMNS = ["alert_id", "window_start", "window_end", "entity", "technique_id", "technique_name", "tactic",
                 "detector", "severity", "score", "anomaly_score", "summary", "evidence", "top_features", "ti_match"]


def connect(cfg: Settings, retries: int = 60):
    import clickhouse_connect

    for attempt in range(1, retries + 1):
        try:
            client = clickhouse_connect.get_client(host=cfg.ch_host, port=cfg.ch_port, username=cfg.ch_user,
                                                   password=cfg.ch_password, database=cfg.ch_database,
                                                   autogenerate_session_id=False)  # safe for concurrent use
            client.command("SELECT 1")
            return client
        except Exception as exc:  # noqa: BLE001 - startup ordering in compose/k8s
            log.warning("ClickHouse not ready (%s/%s): %s", attempt, retries, exc)
            time.sleep(2)
    raise RuntimeError("could not connect to ClickHouse")
