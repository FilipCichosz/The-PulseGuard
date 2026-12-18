"""PulseGuard API + dashboard.

    uvicorn pulseguard.api.app:app --host 0.0.0.0 --port 8000
"""
from __future__ import annotations

import json
import logging
import threading
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import FileResponse

from pulseguard.config import settings
from pulseguard.store import connect
from pulseguard.triage import triage

log = logging.getLogger("pulseguard.api")
STATIC = Path(__file__).parent / "static"
_state: dict = {}
_truth_cache: dict[str, list[str]] = {}
_lock = threading.Lock()

ALERT_SQL = """
SELECT alert_id, toUnixTimestamp64Milli(created_at)/1000 AS created_at,
       toUnixTimestamp64Milli(window_start)/1000 AS window_start, toUnixTimestamp64Milli(window_end)/1000 AS window_end,
       entity, technique_id, technique_name, tactic, detector, severity, score, anomaly_score, summary, evidence,
       top_features, ti_match
FROM alerts FINAL
"""


def ch():
    if "ch" not in _state:
        with _lock:
            if "ch" not in _state:
                _state["ch"] = connect(settings())
    return _state["ch"]


@asynccontextmanager
async def lifespan(_: FastAPI):
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    yield


app = FastAPI(title="PulseGuard", version="0.1.0", lifespan=lifespan)


def _rows(sql: str, **params) -> list[dict]:
    res = ch().query(sql, parameters=params or None)
    return [dict(zip(res.column_names, r)) for r in res.result_rows]


def _decode(a: dict) -> dict:
    for k in ("evidence", "top_features"):
        try:
            a[k] = json.loads(a[k]) if isinstance(a[k], str) else a[k]
        except json.JSONDecodeError:
            pass
    a["ti_match"] = bool(a["ti_match"])
    return a


def _truth(a: dict) -> list[str]:
    """Simulator ground truth for the alert's entity/window (evaluation display only)."""
    if a["alert_id"] in _truth_cache:
        return _truth_cache[a["alert_id"]]
    rows = ch().query(
        "SELECT groupUniqArray(label) FROM events WHERE src_ip = toIPv4(%(e)s) AND label != 'benign' "
        "AND ts >= fromUnixTimestamp64Milli(%(a)s) AND ts <= fromUnixTimestamp64Milli(%(b)s)",
        parameters={"e": a["entity"], "a": int(a["window_start"] * 1000), "b": int(a["window_end"] * 1000)},
    ).result_rows
    labels = sorted(rows[0][0]) if rows else []
    _truth_cache[a["alert_id"]] = labels
    return labels


@app.get("/healthz")
def healthz():
    ch().command("SELECT 1")
    return {"status": "ok"}


@app.get("/")
def index():
    return FileResponse(STATIC / "index.html")


@app.get("/api/alerts")
def alerts(limit: int = Query(50, ge=1, le=500), severity: str | None = None):
    where = "WHERE severity = %(sev)s" if severity else ""
    rows = _rows(f"{ALERT_SQL} {where} ORDER BY created_at DESC LIMIT %(lim)s", lim=limit,
                 **({"sev": severity} if severity else {}))
    out = []
    for a in rows:
        a = _decode(a)
        a["ground_truth"] = _truth(a)
        out.append(a)
    return out


@app.get("/api/alerts/{alert_id}")
def alert(alert_id: str):
    rows = _rows(f"{ALERT_SQL} WHERE alert_id = %(id)s LIMIT 1", id=alert_id)
    if not rows:
        raise HTTPException(404, "alert not found")
    a = _decode(rows[0])
    a["ground_truth"] = _truth(a)
    a["history"] = [_decode(h) for h in _rows(
        f"{ALERT_SQL} WHERE entity = %(e)s AND alert_id != %(id)s ORDER BY created_at DESC LIMIT 10",
        e=a["entity"], id=alert_id)]
    return a


@app.post("/api/alerts/{alert_id}/triage")
def triage_alert(alert_id: str):
    a = alert(alert_id)
    history = a.pop("history")
    a.pop("ground_truth", None)  # never show the simulator's answer key to the assistant
    return triage(a, history)


@app.get("/api/stats")
def stats():
    per_min = _rows("""
        SELECT toUnixTimestamp(minute) AS minute, event_type, sum(events) AS events
        FROM events_per_minute WHERE minute >= now() - INTERVAL 15 MINUTE
        GROUP BY minute, event_type ORDER BY minute""")
    live = _rows("""
        SELECT count() AS events_5m, uniqExact(src_ip) AS entities_5m, sum(ti_match) AS ti_hits_5m,
               quantile(0.5)(dateDiff('millisecond', ts, ingest_ts)) AS p50_enrich_lag_ms,
               quantile(0.95)(dateDiff('millisecond', ts, ingest_ts)) AS p95_enrich_lag_ms
        FROM events WHERE ts >= now() - INTERVAL 5 MINUTE""")[0]
    last_min = _rows("SELECT count() AS n FROM events WHERE ts >= now() - INTERVAL 70 SECOND "
                     "AND ts < now() - INTERVAL 10 SECOND")[0]["n"]
    by_tech = _rows("""
        SELECT technique_id, any(technique_name) AS name, count() AS n FROM alerts FINAL
        WHERE created_at >= now() - INTERVAL 1 HOUR GROUP BY technique_id ORDER BY n DESC""")
    return {"per_minute": per_min, "eps": round(last_min / 60, 1), **live, "alerts_by_technique": by_tech}


@app.get("/api/scoreboard")
def scoreboard(minutes: int = Query(30, ge=5, le=240)):
    """Injected attacks (simulator ground truth) vs. what the detector actually alerted on."""
    attacks = _rows("""
        SELECT attack_id, any(label) AS scenario, toString(any(src_ip)) AS entity,
               toUnixTimestamp64Milli(min(ts))/1000 AS start, toUnixTimestamp64Milli(max(ts))/1000 AS last_seen,
               count() AS events
        FROM events WHERE attack_id != '' AND ts >= now() - toIntervalMinute(%(m)s)
        GROUP BY attack_id ORDER BY start DESC""", m=minutes)
    alerts_ = _rows(f"""{ALERT_SQL} WHERE created_at >= now() - toIntervalMinute(%(m)s)""", m=minutes + 15)
    benign_fp = 0
    attack_entities = {a["entity"] for a in attacks}
    for a in attacks:
        hits = [x for x in alerts_ if x["entity"] == a["entity"] and x["window_end"] >= a["start"]
                and x["window_start"] <= a["last_seen"] + 60]
        a["detected"] = bool(hits)
        a["techniques"] = sorted({x["technique_id"] for x in hits})
        a["time_to_detect_s"] = round(min(x["created_at"] for x in hits) - a["start"], 1) if hits else None
    benign_fp = sum(1 for x in alerts_ if x["entity"] not in attack_entities)
    return {"attacks": attacks, "detected": sum(a["detected"] for a in attacks), "total": len(attacks),
            "alerts_on_benign_entities": benign_fp}
