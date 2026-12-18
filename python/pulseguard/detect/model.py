"""Detection layer: behavioural analytics + Isolation Forest, with per-alert explanations.

Three detectors are evaluated side by side (see ``pulseguard.eval``):

* ``static_rules``  – the classic SIEM-threshold baseline (big counts only)
* ``unsupervised``  – Isolation Forest + robust out-of-range score on log-scaled features
* ``hybrid``        – PulseGuard: behavioural analytics (each mapped to MITRE ATT&CK) OR a
                      high-confidence Isolation Forest outlier labelled "unclassified anomaly"
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass, field

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest

from pulseguard.features import FEATURES, FeatureSet

SEVERITY = ["low", "medium", "high", "critical"]

# Classic static thresholds (what a typical out-of-the-box SIEM rule pack fires on).
STATIC_RULES = {
    "T1046": ("distinct_dst_ports", 100),
    "T1110": ("auth_fail", 25),
    "T1567": ("bytes_out_total", 100e6),
    "T1071.004": ("n_dns", 500),
}

TECHNIQUES = {
    "T1046": ("Network Service Discovery", "Discovery", 1),
    "T1110": ("Brute Force", "Credential Access", 1),
    "T1078": ("Valid Accounts (post brute force)", "Initial Access", 3),
    "T1071.001": ("C2 Beaconing over Web Protocols", "Command and Control", 2),
    "T1071.004": ("DNS Tunnelling", "Command and Control", 2),
    "T1567": ("Exfiltration to New Destination", "Exfiltration", 2),
    "ANOMALY": ("Unclassified Behavioural Anomaly", "Unknown", 1),
}


@dataclass
class Alert:
    entity: str
    technique_id: str
    technique_name: str
    tactic: str
    detector: str
    severity: str
    score: float
    anomaly_score: float
    window_start: float
    window_end: float
    summary: str
    evidence: dict = field(default_factory=dict)
    top_features: list = field(default_factory=list)
    ti_match: bool = False

    @property
    def alert_id(self) -> str:
        raw = f"{self.entity}|{self.technique_id}|{self.window_start:.0f}"
        return hashlib.blake2b(raw.encode(), digest_size=8).hexdigest()

    def to_record(self) -> dict:
        d = asdict(self)
        d["alert_id"] = self.alert_id
        d["evidence"] = json.dumps(self.evidence, default=str)
        d["top_features"] = json.dumps(self.top_features, default=str)
        return d


def _transform(X: pd.DataFrame) -> np.ndarray:
    return np.log1p(X[FEATURES].clip(lower=0).to_numpy(dtype="float64"))


class PulseGuardModel:
    def __init__(self, n_estimators: int = 200, quantile: float = 0.998, seed: int = 42):
        self.iforest = IsolationForest(n_estimators=n_estimators, random_state=seed, n_jobs=1)
        self.quantile = quantile
        self.threshold = 0.0          # Isolation Forest score threshold
        self.range_hi = np.zeros(len(FEATURES))
        self.range_threshold = 1.0    # robust "beyond anything seen in training" threshold
        self.anomaly_gate = 1.1       # hybrid: unclassified anomalies must clear the bar by 10%
        self.median = np.zeros(len(FEATURES))
        self.scale = np.ones(len(FEATURES))
        self.p99 = np.zeros(len(FEATURES))
        self.known_dsts: frozenset[str] = frozenset()
        self.features = list(FEATURES)

    # ------------------------------------------------------------- training
    def fit(self, X: pd.DataFrame, known_dsts: set[str]) -> "PulseGuardModel":
        Z = _transform(X)
        self.iforest.fit(Z)
        scores = -self.iforest.score_samples(Z)
        self.threshold = float(np.quantile(scores, self.quantile))
        self.median = np.median(Z, axis=0)
        mad = np.median(np.abs(Z - self.median), axis=0) * 1.4826
        std = Z.std(axis=0)
        self.scale = np.where(mad > 1e-6, mad, np.where(std > 1e-6, std, 0.25))
        # Isolation Forest cannot score beyond the training range (a value 100x the training max follows
        # the same path as the max). A robust out-of-range score covers that blind spot.
        self.range_hi = np.quantile(Z, 0.999, axis=0)
        oor = self._out_of_range(Z)
        self.range_threshold = float(max(np.quantile(oor, self.quantile), 0.0) + 2.0)
        self.p99 = np.quantile(X[FEATURES].to_numpy(dtype="float64"), 0.99, axis=0)
        self.known_dsts = frozenset(known_dsts)
        return self

    def save(self, path: str) -> None:
        joblib.dump(self, path)

    @staticmethod
    def load(path: str) -> "PulseGuardModel":
        # joblib uses pickle: only load model files produced by this project's own training step.
        return joblib.load(path)

    # -------------------------------------------------------------- scoring
    def _out_of_range(self, Z: np.ndarray) -> np.ndarray:
        return ((Z - self.range_hi) / self.scale).max(axis=1)

    def anomaly_scores(self, X: pd.DataFrame) -> np.ndarray:
        """Unsupervised score normalised so that 1.0 = alert threshold (max of the two components)."""
        if X.empty:
            return np.zeros(0)
        Z = _transform(X)
        iforest = -self.iforest.score_samples(Z) / self.threshold
        out_of_range = self._out_of_range(Z) / self.range_threshold
        return np.maximum(iforest, out_of_range)

    def explain(self, row: pd.Series, k: int = 3) -> list[dict]:
        z = (np.log1p(row[FEATURES].clip(lower=0).to_numpy(dtype="float64")) - self.median) / self.scale
        order = np.argsort(-np.abs(z))[:k]
        return [{"feature": FEATURES[i], "value": round(float(row[FEATURES[i]]), 3),
                 "baseline_p99": round(float(self.p99[i]), 3), "z": round(float(z[i]), 1)} for i in order]

    def detect(self, fs: FeatureSet, window_start: float, window_end: float, mode: str = "hybrid",
               ti_entities: dict[str, str] | None = None) -> list[Alert]:
        X = fs.X
        if X.empty:
            return []
        scores = self.anomaly_scores(X)
        ti_entities = ti_entities or {}
        alerts: list[Alert] = []
        for i, (entity, row) in enumerate(X.iterrows()):
            s = float(scores[i])
            hits: list[tuple[str, str, dict, float]] = []
            if mode == "static_rules":
                for tid, (feat, thr) in STATIC_RULES.items():
                    if row[feat] >= thr:
                        hits.append((tid, "static_rule", {feat: float(row[feat]), "threshold": thr}, 0.6))
            elif mode == "unsupervised":
                if s >= 1.0:
                    hits.append(("ANOMALY", "unsupervised", {}, s))
            else:
                hits = _behavioural(entity, row, fs)
                if not hits and s >= self.anomaly_gate:
                    hits.append(("ANOMALY", "unsupervised", {"note": "no specific analytic matched"}, s))
            for tid, det, evidence, conf in hits:
                name, tactic, sev = TECHNIQUES[tid]
                ti = ti_entities.get(entity, "")
                if ti:
                    evidence["threat_intel"] = ti
                sev_i = min(3, sev + (1 if ti else 0) + (1 if s >= 1.5 else 0))
                alerts.append(Alert(
                    entity=entity, technique_id=tid, technique_name=name, tactic=tactic, detector=det,
                    severity=SEVERITY[sev_i], score=round(float(conf), 3), anomaly_score=round(s, 4),
                    window_start=window_start, window_end=window_end,
                    summary=_summary(tid, entity, evidence, det), evidence=evidence,
                    top_features=self.explain(row), ti_match=bool(ti)))
        return alerts


def _behavioural(entity: str, r: pd.Series, fs: FeatureSet) -> list[tuple[str, str, dict, float]]:
    out: list[tuple[str, str, dict, float]] = []
    if r["failed_conn_pairs"] >= 15:
        sc = fs.scan.loc[entity] if entity in fs.scan.index else None
        out.append(("T1046", "scan_analytic", {
            "unanswered_probes": int(r["failed_conn_pairs"]),
            "targets": int(sc["targets"]) if sc is not None else None,
            "ports": int(sc["ports"]) if sc is not None else None}, min(1.0, r["failed_conn_pairs"] / 60)))
    if r["auth_fail"] >= 6 and r["auth_fail_ratio"] >= 0.7 and r["auth_users"] >= 2:
        tid = "T1078" if r["auth_success_after_fail"] else "T1110"
        out.append((tid, "auth_analytic", {"failures": int(r["auth_fail"]), "fail_ratio": round(r["auth_fail_ratio"], 2),
                                           "distinct_users": int(r["auth_users"]),
                                           "success_after_failures": bool(r["auth_success_after_fail"])},
                    min(1.0, r["auth_fail"] / 20)))
    if r["beacon_count"] >= 8 and r["beacon_regularity"] >= 0.65:
        b = fs.beacon.loc[entity]
        out.append(("T1071.001", "beacon_analytic", {
            "destination": f"{b['dst_ip']}:{int(b['dst_port'])}", "connections": int(b["n"]),
            "mean_interval_s": round(float(b["mean_interval"]), 2), "interval_cv": round(float(b["cv"]), 3)},
            float(r["beacon_regularity"])))
    if r["dns_max_subdomains"] >= 20 and r["dns_top_label_len"] >= 20 and r["dns_top_entropy"] >= 3.3:
        d = fs.dns.loc[entity]
        out.append(("T1071.004", "dns_tunnel_analytic", {
            "parent_domain": d["base_domain"], "unique_subdomains": int(d["subdomains"]),
            "mean_label_length": round(float(d["label_len"]), 1), "mean_label_entropy": round(float(d["entropy"]), 2)},
            min(1.0, r["dns_max_subdomains"] / 100)))
    n = fs.new_dst.loc[entity] if entity in fs.new_dst.index else None
    if n is not None and n["bytes_out"] >= 20e6 and n["large_flows"] >= 3:  # sustained, not a one-off upload
        out.append(("T1567", "egress_analytic", {
            "destination": n["dst_ip"], "bytes_to_destination": int(n["bytes_out"]),
            "large_uploads": int(n["large_flows"]),
            "total_bytes_to_new_destinations": int(r["bytes_out_new_dst"])}, min(1.0, n["bytes_out"] / 100e6)))
    return out


def _summary(tid: str, entity: str, ev: dict, detector: str = "") -> str:
    if detector == "static_rule":
        return f"{entity}: static threshold rule {tid} fired ({ev})."
    if tid == "T1046":
        return f"{entity} sent {ev.get('unanswered_probes')} unanswered probes across {ev.get('targets')} host(s)/{ev.get('ports')} port(s)."
    if tid in ("T1110", "T1078"):
        s = f"{entity} produced {ev['failures']} failed logins against {ev['distinct_users']} accounts"
        return s + (" followed by a SUCCESSFUL login." if ev.get("success_after_failures") else ".")
    if tid == "T1071.001":
        return (f"{entity} contacted {ev['destination']} {ev['connections']}x every ~{ev['mean_interval_s']}s "
                f"(interval CV {ev['interval_cv']}); a destination almost no other host uses.")
    if tid == "T1071.004":
        return (f"{entity} queried {ev['unique_subdomains']} unique high-entropy subdomains of {ev['parent_domain']} "
                f"(avg label {ev['mean_label_length']} chars).")
    if tid == "T1567":
        return f"{entity} uploaded {ev['total_bytes_to_new_destinations'] / 1e6:.1f} MB to never-before-seen destinations (top: {ev['destination']})."
    if tid == "ANOMALY":
        return f"{entity} behaved far outside the learned baseline; no specific analytic matched."
    return f"{entity}: rule {tid} fired ({ev})."
