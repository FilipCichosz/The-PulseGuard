"""Traffic generator CLI.

    python -m pulseguard.gen live   # real-time baseline + rotating attack scenarios -> Kafka
    python -m pulseguard.gen bench  # push N events as fast as possible, report events/sec
"""
from __future__ import annotations

import argparse
import json
import logging
import os
import signal
import time

from pulseguard.config import settings
from pulseguard.gen.simulator import SCENARIOS, Simulator, World

log = logging.getLogger("pulseguard.gen")
_stop = False


def _producer(bootstrap: str):
    from confluent_kafka import Producer  # imported lazily so offline tools don't need librdkafka

    return Producer({
        "bootstrap.servers": bootstrap,
        "linger.ms": 20,
        "batch.num.messages": 10000,
        "compression.type": "lz4",
        "queue.buffering.max.messages": 500000,
        "client.id": "pulseguard-generator",
    })


def _send(producer, topic: str, events: list[dict]) -> None:
    for e in events:
        while True:
            try:
                producer.produce(topic, key=e["src_ip"].encode(), value=json.dumps(e, separators=(",", ":")).encode())
                break
            except BufferError:
                producer.poll(0.05)
    producer.poll(0)


def run_live(args) -> None:
    cfg = settings()
    prod = _producer(args.bootstrap or cfg.kafka_bootstrap)
    now = time.time()
    sim = Simulator(World(n_hosts=args.hosts), traffic_seed=args.seed, start=now,
                    run_id=os.urandom(2).hex())  # unique attack ids across restarts
    rng = sim.rng
    scenarios = [args.scenario] if args.scenario else list(SCENARIOS)
    next_attack = now + args.warmup
    k = 0
    t = now
    sent = 0
    last_report = now
    pending: list[dict] = []
    log.info("live mode: %d hosts, first attack in %ss, then every %ss", args.hosts, args.warmup, args.every)
    while not _stop:
        t_next = t + 1.0
        if args.every > 0 and t >= next_attack:
            sc = scenarios[k % len(scenarios)]
            intensity = "loud" if (k // len(scenarios)) % 2 == 0 else "stealthy"
            atk = sim.inject(sc, start=t, intensity=intensity,
                             duration=float(rng.uniform(150, 240)) if intensity == "loud" else 420.0)
            log.info("injected %s (%s) from %s until +%.0fs", atk.attack_id, intensity, atk.src, atk.duration)
            k += 1
            next_attack = t + args.every
        # Sessions can schedule follow-up flows a few seconds ahead; hold them until their time comes
        # so no event is ever published with a future timestamp.
        pending.extend(sim.step(t, t_next))
        pending.sort(key=lambda e: e["ts"])
        cut = next((i for i, e in enumerate(pending) if e["ts"] >= t_next), len(pending))
        events, pending = pending[:cut], pending[cut:]
        t = t_next
        sleep = t - time.time()
        if sleep > 0:  # publish a slice only once its whole time range is in the past
            time.sleep(sleep)
        _send(prod, args.topic, events)
        sent += len(events)
        if time.time() - last_report >= 30:
            log.info("produced %d events (%.0f eps)", sent, sent / (time.time() - last_report))
            sent, last_report = 0, time.time()
    prod.flush(10)


def run_bench(args) -> None:
    cfg = settings()
    prod = _producer(args.bootstrap or cfg.kafka_bootstrap)
    # Replay a slice of *yesterday*: timestamps stay valid for the enricher but sit outside the live
    # detector's 5-minute window, so a benchmark never pollutes the running demo.
    t = time.time() - 86400
    sim = Simulator(World(n_hosts=args.hosts), traffic_seed=args.seed, start=t)
    log.info("pre-generating ~%d events...", args.events)
    events: list[dict] = []
    while len(events) < args.events:
        events.extend(sim.step(t, t + 10))
        t += 10
    events = events[: args.events]
    t0 = time.perf_counter()
    _send(prod, args.topic, events)
    prod.flush(60)
    dt = time.perf_counter() - t0
    print(f"produced {len(events):,} events in {dt:.2f}s -> {len(events) / dt:,.0f} events/sec")


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    p = argparse.ArgumentParser(prog="pulseguard.gen")
    p.add_argument("mode", choices=["live", "bench"])
    p.add_argument("--bootstrap", default="")
    p.add_argument("--topic", default=settings().raw_topic)
    p.add_argument("--hosts", type=int, default=200)
    p.add_argument("--seed", type=int, default=None)
    p.add_argument("--warmup", type=float, default=20, help="seconds of clean baseline before first attack")
    p.add_argument("--every", type=float, default=90, help="seconds between injected attacks (0 = none)")
    p.add_argument("--scenario", choices=SCENARIOS, default=None, help="only inject this scenario")
    p.add_argument("--events", type=int, default=1_000_000, help="bench: number of events")
    args = p.parse_args()

    def _sig(*_):
        global _stop
        _stop = True

    signal.signal(signal.SIGINT, _sig)
    signal.signal(signal.SIGTERM, _sig)
    (run_live if args.mode == "live" else run_bench)(args)


if __name__ == "__main__":
    main()
