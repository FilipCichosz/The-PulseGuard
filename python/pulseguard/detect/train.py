"""Train the Isolation Forest baseline on attack-free synthetic traffic.

    python -m pulseguard.detect.train --hours 2 --out models/pulseguard_model.joblib
"""
from __future__ import annotations

import argparse
import logging
import os
import time

import pandas as pd

from pulseguard.detect.model import PulseGuardModel
from pulseguard.features import apply_noise_filters, compute_features, windows
from pulseguard.gen.simulator import Simulator, World

log = logging.getLogger("pulseguard.train")

TRAIN_START = 1_760_000_000.0


def simulate(sim: Simulator, start: float, seconds: float, step: float = 10.0) -> pd.DataFrame:
    rows: list[dict] = []
    t = start
    while t < start + seconds:
        rows.extend(sim.step(t, t + step))
        t += step
    return apply_noise_filters(pd.DataFrame.from_records(rows)).reset_index(drop=True)


def feature_matrix(df: pd.DataFrame, window: int, known_dsts=frozenset()) -> pd.DataFrame:
    frames = []
    for ws, we, sub in windows(df, window):
        X = compute_features(sub, known_dsts).X
        X["window_start"] = ws
        frames.append(X)
    return pd.concat(frames)


def train(hours: float = 2.0, window: int = 300, world_seed: int = 1337, traffic_seed: int = 1) -> PulseGuardModel:
    t0 = time.perf_counter()
    sim = Simulator(World(seed=world_seed), traffic_seed=traffic_seed, start=TRAIN_START)
    df = simulate(sim, TRAIN_START, hours * 3600)
    log.info("simulated %d baseline events in %.1fs", len(df), time.perf_counter() - t0)
    def ext_dsts(d: pd.DataFrame) -> set[str]:
        f = d[d["event_type"] == "flow"]
        return set(f.loc[~f["dst_ip"].str.startswith("10."), "dst_ip"].unique())

    # "New destination" features must be non-trivial during training too, otherwise every unseen
    # long-tail site at detection time looks out-of-range. Learn the known set on the first 40% of
    # the baseline, compute features on the remaining 60%, then keep the full set for detection.
    cut = TRAIN_START + 0.4 * hours * 3600
    X = feature_matrix(df[df["ts"] >= cut], window, frozenset(ext_dsts(df[df["ts"] < cut])))
    known = ext_dsts(df)
    model = PulseGuardModel().fit(X.drop(columns=["window_start"]), known)
    log.info("trained on %d entity-windows, %d known destinations, threshold=%.4f (%.1fs total)",
             len(X), len(known), model.threshold, time.perf_counter() - t0)
    return model


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    p = argparse.ArgumentParser()
    p.add_argument("--hours", type=float, default=2.0)
    p.add_argument("--out", default="models/pulseguard_model.joblib")
    a = p.parse_args()
    os.makedirs(os.path.dirname(a.out) or ".", exist_ok=True)
    train(a.hours).save(a.out)
    log.info("saved %s", a.out)


if __name__ == "__main__":
    main()
