"""Windowed per-entity feature engineering (the same code runs offline and in the live detector).

Entity = source IP. Each window of events becomes one feature row per entity, plus a few small
"best evidence" tables (most beacon-like destination, most tunnel-like domain, ...) that make the
resulting alerts explainable.
"""
from __future__ import annotations

import json
import math
import os
from collections import Counter
from dataclasses import dataclass
from functools import lru_cache
from typing import Iterator

import numpy as np
import pandas as pd

FEATURES = [
    "n_flows", "n_dns", "n_auth",
    "distinct_dst_ips", "distinct_dst_ports", "internal_peer_count", "admin_port_flows", "failed_conn_pairs",
    "bytes_out_total", "bytes_out_new_dst", "new_dst_count",
    "beacon_regularity", "beacon_count",
    "dns_max_subdomains", "dns_top_label_len", "dns_top_entropy", "dns_txt_ratio", "dns_nx_ratio",
    "auth_fail", "auth_fail_ratio", "auth_users", "auth_success_after_fail",
]

ADMIN_PORTS = {22, 135, 445, 3389, 5985, 5986}
BEACON_MIN_EVENTS = 6
BEACON_MAX_PREVALENCE = 2  # destinations contacted by more hosts than this are not beacon candidates


@dataclass
class FeatureSet:
    X: pd.DataFrame                 # index = entity (src_ip), columns = FEATURES
    beacon: pd.DataFrame            # index = entity: dst_ip, dst_port, n, mean_interval, cv
    dns: pd.DataFrame               # index = entity: base_domain, subdomains, label_len, entropy
    new_dst: pd.DataFrame           # index = entity: dst_ip, bytes_out, large_flows (>=1 MB)
    scan: pd.DataFrame              # index = entity: targets, ports
    peers: pd.DataFrame             # index = entity: peers, admin_flows


_NOISE_PATHS = [os.environ.get("NOISE_FILTERS", ""), "data/noise_filters.json", "../data/noise_filters.json",
                "/app/data/noise_filters.json"]


@lru_cache(maxsize=1)
def _noise_rules() -> list[dict]:
    for p in _NOISE_PATHS:
        if p and os.path.isfile(p):
            with open(p, encoding="utf-8") as f:
                return json.load(f)["drop"]
    raise FileNotFoundError("noise_filters.json not found; set NOISE_FILTERS")


def apply_noise_filters(df: pd.DataFrame) -> pd.DataFrame:
    """Offline mirror of the enricher's noise filter (same JSON file), so the model is trained and
    evaluated on exactly what reaches it in production."""
    keep = pd.Series(True, index=df.index)
    for r in _noise_rules():
        m = pd.Series(True, index=df.index)
        if "event_type" in r:
            m &= df["event_type"] == r["event_type"]
        if "dst_ip" in r:
            m &= df["dst_ip"] == r["dst_ip"]
        if "dst_port" in r:
            m &= df["dst_port"] == r["dst_port"]
        if "query_suffix" in r:
            m &= df["query"].str.endswith(r["query_suffix"])
        keep &= ~m
    return df[keep]


@lru_cache(maxsize=200_000)
def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in Counter(s).values())


def _internal(ips: pd.Series) -> pd.Series:
    return ips.str.startswith("10.")


def windows(df: pd.DataFrame, size: int) -> Iterator[tuple[float, float, pd.DataFrame]]:
    """Tumbling windows over ``df.ts`` (epoch seconds)."""
    if df.empty:
        return
    bucket = (df["ts"] // size).astype("int64")
    for b, sub in df.groupby(bucket, sort=True):
        yield float(b * size), float((b + 1) * size), sub


def compute_features(df: pd.DataFrame, known_dsts: frozenset[str] | set[str] = frozenset()) -> FeatureSet:
    idx = pd.Index(df["src_ip"].unique(), name="entity")
    X = pd.DataFrame(index=idx, columns=FEATURES, dtype="float64").fillna(0.0)

    def put(col: str, s: pd.Series) -> None:
        X[col] = s.reindex(idx).fillna(0).astype("float64")

    counts = df.groupby(["src_ip", "event_type"]).size().unstack(fill_value=0)
    for col, et in (("n_flows", "flow"), ("n_dns", "dns"), ("n_auth", "auth")):
        if et in counts:
            put(col, counts[et])

    empty = pd.DataFrame()
    beacon_best = dns_best = new_best = scan_best = peer_best = empty

    # ------------------------------------------------------------------ flows
    flows = df[df["event_type"] == "flow"]
    if not flows.empty:
        g = flows.groupby("src_ip")
        put("distinct_dst_ips", g["dst_ip"].nunique())
        put("distinct_dst_ports", g["dst_port"].nunique())
        put("bytes_out_total", g["bytes_out"].sum())

        dst_int = _internal(flows["dst_ip"])
        peers = flows[flows["dst_ip"].str.startswith("10.0.")]
        if not peers.empty:
            pg = peers.groupby("src_ip")
            put("internal_peer_count", pg["dst_ip"].nunique())
            admin = peers[peers["dst_port"].isin(ADMIN_PORTS)]
            peer_best = pd.DataFrame({"peers": pg["dst_ip"].nunique(),
                                      "admin_flows": admin.groupby("src_ip").size()}).fillna(0)
        admin_int = flows[dst_int & flows["dst_port"].isin(ADMIN_PORTS)]
        if not admin_int.empty:  # admin ports to internal servers count too (but not the peer count)
            put("admin_port_flows", admin_int.groupby("src_ip").size())

        failed = flows[flows["bytes_in"] == 0]
        if not failed.empty:
            pairs = failed.assign(pair=failed["dst_ip"] + ":" + failed["dst_port"].astype(str))
            fg = pairs.groupby("src_ip")
            put("failed_conn_pairs", fg["pair"].nunique())
            scan_best = pd.DataFrame({"targets": fg["dst_ip"].nunique(), "ports": fg["dst_port"].nunique()})

        ext = flows[~dst_int]
        if not ext.empty:
            new = ext[~ext["dst_ip"].isin(known_dsts)]
            if not new.empty:
                ng = new.groupby("src_ip")
                put("bytes_out_new_dst", ng["bytes_out"].sum())
                put("new_dst_count", ng["dst_ip"].nunique())
                per = new.assign(large=new["bytes_out"] >= 1e6).groupby(["src_ip", "dst_ip"]).agg(
                    bytes_out=("bytes_out", "sum"), large_flows=("large", "sum")).reset_index()
                per = per.sort_values("bytes_out").groupby("src_ip").tail(1).set_index("src_ip")
                new_best = per

            beacon_best = _beacons(ext, known_dsts)
            if not beacon_best.empty:
                put("beacon_regularity", beacon_best["regularity"])
                put("beacon_count", beacon_best["n"])

    # -------------------------------------------------------------------- dns
    dns = df[df["event_type"] == "dns"]
    if not dns.empty:
        g = dns.groupby("src_ip")
        put("dns_txt_ratio", g["qtype"].apply(lambda s: (s == "TXT").mean()))
        put("dns_nx_ratio", g["rcode"].apply(lambda s: (s == "NXDOMAIN").mean()))
        q = dns["query"]
        parts = q.str.rsplit(".", n=2)
        d = pd.DataFrame({
            "src_ip": dns["src_ip"],
            "query": q,
            "base": parts.str[-2] + "." + parts.str[-1],
            "label": q.str.split(".", n=1).str[0],
        })
        d["label_len"] = d["label"].str.len()
        d["entropy"] = d["label"].map(shannon_entropy)
        per = d.groupby(["src_ip", "base"]).agg(subdomains=("query", "nunique"), label_len=("label_len", "mean"),
                                                entropy=("entropy", "mean")).reset_index()
        per = per.sort_values(["subdomains", "label_len"]).groupby("src_ip").tail(1).set_index("src_ip")
        put("dns_max_subdomains", per["subdomains"])
        put("dns_top_label_len", per["label_len"])
        put("dns_top_entropy", per["entropy"])
        dns_best = per.rename(columns={"base": "base_domain"})

    # ------------------------------------------------------------------- auth
    auth = df[df["event_type"] == "auth"]
    if not auth.empty:
        g = auth.groupby("src_ip")
        fails = auth[auth["auth_result"] == "failure"].groupby("src_ip").size()
        succ = auth[auth["auth_result"] == "success"].groupby("src_ip").size()
        put("auth_fail", fails)
        put("auth_fail_ratio", (fails / g.size()).fillna(0))
        put("auth_users", g["user"].nunique())
        put("auth_success_after_fail", ((fails.reindex(idx).fillna(0) >= 3) & (succ.reindex(idx).fillna(0) >= 1)))

    return FeatureSet(X=X, beacon=beacon_best, dns=dns_best, new_dst=new_best, scan=scan_best, peers=peer_best)


def _beacons(ext: pd.DataFrame, known_dsts) -> pd.DataFrame:
    """Most regular periodic connection per source to a rare (low-prevalence), never-seen destination.

    Requiring a new destination keeps scheduled jobs (backups, update agents) out; the trade-off is
    that an implant already beaconing during the baseline period would be learned as normal."""
    prevalence = ext.groupby("dst_ip")["src_ip"].nunique()
    rare = ext[(ext["dst_ip"].map(prevalence) <= BEACON_MAX_PREVALENCE) & ~ext["dst_ip"].isin(known_dsts)]
    if rare.empty:
        return pd.DataFrame()
    rare = rare.sort_values(["src_ip", "dst_ip", "dst_port", "ts"])
    key = ["src_ip", "dst_ip", "dst_port"]
    sizes = rare.groupby(key)["ts"].transform("size")
    rare = rare[sizes >= BEACON_MIN_EVENTS]
    if rare.empty:
        return pd.DataFrame()
    iv = rare.groupby(key)["ts"].diff()
    stats = iv.groupby([rare[k] for k in key]).agg(["mean", "std", "count"]).reset_index()
    stats = stats[stats["mean"] > 0.5]  # ignore sub-second bursts (normal page loads)
    if stats.empty:
        return pd.DataFrame()
    stats["cv"] = stats["std"] / stats["mean"]
    stats["n"] = stats["count"] + 1
    stats["regularity"] = (1 - stats["cv"].clip(upper=1.0)) * np.minimum(stats["n"] / 10.0, 1.0)
    best = stats.sort_values("regularity").groupby("src_ip").tail(1).set_index("src_ip")
    return best.rename(columns={"mean": "mean_interval"})[["dst_ip", "dst_port", "n", "mean_interval", "cv",
                                                            "regularity"]]
