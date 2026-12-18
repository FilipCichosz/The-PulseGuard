"""Deterministic synthetic telemetry engine: a small enterprise's baseline traffic plus labelled attacks.

Three event types share one flat schema (see ``RAW_FIELDS``):

* ``flow`` – NetFlow/VPC-flow style connection summaries
* ``dns``  – resolver query logs
* ``auth`` – SSH / VPN authentication events

The *world* (hosts, users, popular destinations, domains) is derived from ``world_seed`` so the
model trained offline and the live demo see the same enterprise. The *traffic* is driven by a
separate seed. Every event carries a ground-truth ``label`` ("benign" or the attack scenario)
and ``attack_id`` which detectors never read; they exist only for evaluation.
"""
from __future__ import annotations

import base64
import ipaddress
from dataclasses import dataclass, field

import numpy as np

RAW_FIELDS = (
    "ts", "event_type", "src_ip", "dst_ip", "dst_port", "proto", "bytes_out", "bytes_in",
    "duration_ms", "query", "qtype", "rcode", "user", "auth_result", "auth_method",
    "label", "attack_id",
)

RESOLVER = "10.1.0.53"
METRICS_SINK = "10.1.0.10"
FILE_SERVER = "10.1.0.20"
AUTH_SERVER = "10.1.0.22"
INTRANET = "10.1.0.30"
BACKUP_SERVER = "10.1.0.50"
BACKUP_DEST = "198.18.32.10"
UPDATE_SERVER = "198.18.0.5"

_WORDS_A = ["news", "mail", "shop", "cloud", "video", "photo", "maps", "docs", "chat", "code",
            "learn", "travel", "bank", "health", "music", "sport", "weather", "market", "jobs", "games"]
_WORDS_B = ["portal", "hub", "suite", "zone", "point", "works", "base", "line", "space", "net"]
TUNNEL_DOMAINS = ["sync-telemetry.test", "cdn-metrics-update.test", "img-cache-delivery.test"]


def _ip_in(net: str, rng: np.random.Generator) -> str:
    n = ipaddress.ip_network(net)
    return str(n.network_address + int(rng.integers(1, n.num_addresses - 1)))


@dataclass
class World:
    """The static enterprise: who exists and what "normal" destinations look like."""

    seed: int = 1337
    n_hosts: int = 200
    hosts: list[str] = field(init=False)
    users: list[str] = field(init=False)
    vpn_users: list[tuple[str, str]] = field(init=False)
    popular_dsts: list[str] = field(init=False)
    popular_p: np.ndarray = field(init=False)
    domains: list[str] = field(init=False)
    domain_p: np.ndarray = field(init=False)
    cdn_domains: list[str] = field(init=False)

    def __post_init__(self) -> None:
        rng = np.random.default_rng(self.seed)
        self.hosts = [f"10.0.{i // 250}.{i % 250 + 1}" for i in range(self.n_hosts)]
        first = ["alex", "sam", "kim", "jo", "lee", "pat", "max", "ray", "ash", "dev", "rin", "kai"]
        self.users = [f"{first[i % len(first)]}.{i:03d}" for i in range(self.n_hosts)]
        self.vpn_users = [(self.users[i], _ip_in("100.64.0.0/10", rng)) for i in range(0, self.n_hosts, 7)]
        popular_nets = ["198.18.0.0/20", "198.18.16.0/20", "198.18.32.0/20", "198.18.48.0/20"]
        self.popular_dsts = sorted({_ip_in(popular_nets[i % 4], rng) for i in range(400)})
        ranks = np.arange(1, len(self.popular_dsts) + 1)
        self.popular_p = (1 / ranks**1.1) / (1 / ranks**1.1).sum()
        rng.shuffle(self.popular_dsts)
        self.domains = [f"{a}-{b}.example" for a in _WORDS_A for b in _WORDS_B]
        rng.shuffle(self.domains)
        ranks = np.arange(1, len(self.domains) + 1)
        self.domain_p = (1 / ranks) / (1 / ranks).sum()
        self.cdn_domains = ["edge-cache.example", "static-assets.example", "media-cdn.example"]


@dataclass
class Attack:
    """Base class for an injected attack. Subclasses implement ``_emit``."""

    scenario: str
    attack_id: str
    src: str
    start: float
    duration: float
    intensity: str  # "loud" | "stealthy"
    _next: float = field(default=0.0, init=False)

    @property
    def end(self) -> float:
        return self.start + self.duration

    def events(self, t0: float, t1: float, rng: np.random.Generator) -> list[dict]:
        if t1 <= self.start or t0 >= self.end:
            return []
        if self._next < self.start:
            self._next = self.start
        out: list[dict] = []
        while self._next < min(t1, self.end):
            if self._next >= t0:
                out.extend(self._emit(self._next, rng))
            self._next += self._interval(rng)
        return out

    def _ev(self, ts: float, **kw) -> dict:
        base = _blank(ts, kw.pop("event_type"), self.src, kw.pop("dst_ip"))
        base.update(kw, label=self.scenario, attack_id=self.attack_id)
        return base

    def _interval(self, rng: np.random.Generator) -> float:  # pragma: no cover - abstract
        raise NotImplementedError

    def _emit(self, ts: float, rng: np.random.Generator) -> list[dict]:  # pragma: no cover
        raise NotImplementedError


class PortScan(Attack):
    COMMON = [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 389, 443, 445, 636, 1433, 1521, 2049, 3306,
              3389, 5432, 5900, 5985, 6379, 8080, 8443, 9200, 11211, 27017]

    def __init__(self, *a, targets: list[str], **kw):
        super().__init__(*a, **kw)
        self.targets = targets

    def _interval(self, rng):
        return float(rng.exponential(0.08 if self.intensity == "loud" else 3.0))

    def _emit(self, ts, rng):
        if self.intensity == "loud":
            dst, port = self.targets[0], int(rng.integers(1, 65535))
        else:  # slow horizontal scan of common service ports across several hosts
            dst = self.targets[int(rng.integers(len(self.targets)))]
            port = self.COMMON[int(rng.integers(len(self.COMMON)))]
        open_ = port in (22, 80, 443, 445, 3389)
        return [self._ev(ts, event_type="flow", dst_ip=dst, dst_port=port, proto="tcp", bytes_out=60,
                         bytes_in=60 if open_ else 0, duration_ms=int(rng.integers(1, 30)))]


class Beacon(Attack):
    def __init__(self, *a, c2: str, **kw):
        super().__init__(*a, **kw)
        self.c2 = c2
        self.period = 5.0 if self.intensity == "loud" else 20.0
        self.jitter = 0.05 if self.intensity == "loud" else 0.25
        self.port = 443 if self.intensity == "loud" else 8443

    def _interval(self, rng):
        return self.period * (1 + float(rng.uniform(-self.jitter, self.jitter)))

    def _emit(self, ts, rng):
        tasking = rng.random() < 0.05
        return [self._ev(ts, event_type="flow", dst_ip=self.c2, dst_port=self.port, proto="tcp",
                         bytes_out=int(rng.normal(420, 15)),
                         bytes_in=int(rng.normal(30000, 5000)) if tasking else int(rng.normal(250, 10)),
                         duration_ms=int(rng.integers(40, 120)))]


class DnsTunnel(Attack):
    def __init__(self, *a, domain: str, **kw):
        super().__init__(*a, **kw)
        self.domain = domain

    def _interval(self, rng):
        return float(rng.exponential(0.25 if self.intensity == "loud" else 4.0))

    def _emit(self, ts, rng):
        n = int(rng.integers(32, 38)) if self.intensity == "loud" else int(rng.integers(18, 25))
        label = base64.b32encode(rng.bytes(n)).decode().rstrip("=").lower()[:60]
        return [self._ev(ts, event_type="dns", dst_ip=RESOLVER, dst_port=53, proto="udp",
                         query=f"{label}.{self.domain}", qtype="TXT" if self.intensity == "loud" else "A",
                         rcode="NOERROR", bytes_out=len(label) + 40, bytes_in=120)]


class BruteForce(Attack):
    WORDLIST = ["admin", "root", "test", "oracle", "postgres", "ubuntu", "user", "guest", "backup", "deploy"]

    def __init__(self, *a, users: list[str], **kw):
        super().__init__(*a, **kw)
        self.users = self.WORDLIST + users[:20]
        self.succeeds = False

    def _interval(self, rng):
        return float(rng.exponential(0.33)) if self.intensity == "loud" else float(rng.uniform(13, 17))

    def _emit(self, ts, rng):
        user = self.users[int(rng.integers(len(self.users)))]
        result = "failure"
        if self.succeeds and ts + self._interval(rng) >= self.end:
            result = "success"
        return [self._ev(ts, event_type="auth", dst_ip=AUTH_SERVER, dst_port=22, proto="tcp", user=user,
                         auth_result=result, auth_method="ssh")]


class Exfil(Attack):
    def __init__(self, *a, dest: str, **kw):
        super().__init__(*a, **kw)
        self.dest = dest

    def _interval(self, rng):
        return float(rng.uniform(4, 8)) if self.intensity == "loud" else float(rng.uniform(25, 40))

    def _emit(self, ts, rng):
        size = int(rng.uniform(15e6, 25e6)) if self.intensity == "loud" else int(rng.uniform(2.5e6, 4.5e6))
        return [self._ev(ts, event_type="flow", dst_ip=self.dest, dst_port=443, proto="tcp", bytes_out=size,
                         bytes_in=int(rng.normal(8000, 500)), duration_ms=int(size / 2000))]


class LateralMovement(Attack):
    """Admin-protocol connections fanning out to peer workstations. No dedicated analytic covers
    this on purpose: it is the "novel attack" only the unsupervised model can surface."""

    def __init__(self, *a, peers: list[str], **kw):
        super().__init__(*a, **kw)
        self.peers = peers

    def _interval(self, rng):
        return float(rng.exponential(2.0 if self.intensity == "loud" else 12.0))

    def _emit(self, ts, rng):
        dst = self.peers[int(rng.integers(len(self.peers)))]
        port = int(rng.choice([445, 5985, 3389, 135]))
        return [self._ev(ts, event_type="flow", dst_ip=dst, dst_port=port, proto="tcp",
                         bytes_out=int(rng.lognormal(8, 1)), bytes_in=int(rng.lognormal(8.5, 1)),
                         duration_ms=int(rng.lognormal(6, 1)))]


SCENARIOS = ("port_scan", "c2_beacon", "dns_tunnel", "ssh_bruteforce", "exfiltration", "lateral_movement")


def _blank(ts: float, event_type: str, src: str, dst: str) -> dict:
    return {"ts": round(ts, 3), "event_type": event_type, "src_ip": src, "dst_ip": dst, "dst_port": 0,
            "proto": "", "bytes_out": 0, "bytes_in": 0, "duration_ms": 0, "query": "", "qtype": "",
            "rcode": "", "user": "", "auth_result": "", "auth_method": "", "label": "benign", "attack_id": ""}


class Simulator:
    """Generates events for consecutive time slices ``[t0, t1)``; slices may be any length."""

    # per-host rates (events or sessions per second)
    WEB_SESSIONS = 0.066
    DNS_QUERIES = 0.25
    FILE_SHARE = 0.01
    INTRANET_RATE = 0.02
    AUTH_RATE = 0.003
    VPN_AUTH_RATE = 0.002

    def __init__(self, world: World | None = None, traffic_seed: int | None = None, start: float = 0.0,
                 run_id: str = ""):
        self.world = world or World()
        self.run_id = run_id
        self.rng = np.random.default_rng(traffic_seed)
        self.attacks: list[Attack] = []
        self._attack_seq = 0
        # periodic benign jobs: [next_ts, period, rel_jitter, src, kind]
        self.periodic: list[list] = []
        for h in self.world.hosts:
            self.periodic.append([start + self.rng.uniform(0, 30), 30.0, 0.02, h, "metrics"])
            self.periodic.append([start + self.rng.uniform(0, 120), 120.0, 0.10, h, "update"])
        self.periodic.append([start + 5.0, 20.0, 0.30, BACKUP_SERVER, "backup"])

    # ---------------------------------------------------------------- attacks
    def inject(self, scenario: str, start: float, intensity: str = "loud", src: str | None = None,
               duration: float | None = None) -> Attack:
        """Schedule an attack scenario; returns the Attack (its ``attack_id`` labels its events)."""
        r, w = self.rng, self.world
        self._attack_seq += 1
        aid = f"{scenario}-{self.run_id}{self._attack_seq:04d}"
        victim = src or w.hosts[int(r.integers(len(w.hosts)))]
        dur = duration or (150.0 if intensity == "loud" else 600.0)
        args = (scenario, aid, victim, start, dur, intensity)
        if scenario == "port_scan":
            targets = [str(x) for x in r.choice(w.hosts, 1 if intensity == "loud" else 6, replace=False)]
            atk: Attack = PortScan(*args, targets=targets)
        elif scenario == "c2_beacon":
            atk = Beacon(*args, c2=f"203.0.113.{int(r.integers(1, 61))}")
        elif scenario == "dns_tunnel":
            atk = DnsTunnel(*args, domain=TUNNEL_DOMAINS[int(r.integers(len(TUNNEL_DOMAINS)))])
        elif scenario == "ssh_bruteforce":
            attacker = src or f"192.0.2.{int(r.integers(1, 41))}"
            atk = BruteForce(scenario, aid, attacker, start, dur, intensity, users=w.users)
            atk.succeeds = bool(r.random() < 0.3)
        elif scenario == "exfiltration":
            atk = Exfil(*args, dest=f"198.51.100.{int(r.integers(1, 255))}")
        elif scenario == "lateral_movement":
            peers = [str(x) for x in r.choice(w.hosts, 25 if intensity == "loud" else 10, replace=False)]
            atk = LateralMovement(*args, peers=peers)
        else:
            raise ValueError(f"unknown scenario {scenario!r}; choose from {SCENARIOS}")
        self.attacks.append(atk)
        return atk

    # --------------------------------------------------------------- baseline
    def step(self, t0: float, t1: float) -> list[dict]:
        dt = t1 - t0
        r, w = self.rng, self.world
        ev: list[dict] = []
        n_hosts = len(w.hosts)

        # Web browsing sessions: bursts of flows to Zipf-popular or long-tail destinations.
        for hi in np.nonzero(r.poisson(self.WEB_SESSIONS * dt, n_hosts))[0]:
            host = w.hosts[hi]
            if r.random() < 0.8:
                dst = w.popular_dsts[int(r.choice(len(w.popular_dsts), p=w.popular_p))]
            else:
                dst = _ip_in("198.18.64.0/18" if r.random() < 0.5 else "198.19.0.0/16", r)
            port = 443 if r.random() < 0.9 else 80
            ts = t0 + r.uniform(0, dt)
            upload = r.random() < 0.003
            for _ in range(1 + int(r.geometric(0.25))):
                e = _blank(ts, "flow", host, dst)
                failed = r.random() < 0.005
                e.update(dst_port=port, proto="tcp",
                         bytes_out=int(r.uniform(1e6, 3e7)) if upload else int(r.lognormal(6.7, 1.0)),
                         bytes_in=0 if failed else int(r.lognormal(9.9, 1.5)),
                         duration_ms=int(r.lognormal(5.5, 1.2)))
                upload = False
                ev.append(e)
                ts += r.exponential(1.5)

        # DNS
        n_dns = r.poisson(self.DNS_QUERIES * dt, n_hosts)
        for hi in np.nonzero(n_dns)[0]:
            for _ in range(n_dns[hi]):
                e = _blank(t0 + r.uniform(0, dt), "dns", w.hosts[hi], RESOLVER)
                if r.random() < 0.05:
                    sub = r.bytes(5).hex()  # benign hashed CDN subdomain (short, high entropy)
                    q = f"{sub}.{w.cdn_domains[int(r.integers(3))]}"
                elif r.random() < 0.04:
                    q = f"svc{int(r.integers(10))}.corp.internal"
                else:
                    d = w.domains[int(r.choice(len(w.domains), p=w.domain_p))]
                    q = f"{['www', 'api', 'img', 'login', 'm'][int(r.integers(5))]}.{d}"
                qt = r.random()
                e.update(dst_port=53, proto="udp", query=q,
                         qtype="A" if qt < 0.7 else "AAAA" if qt < 0.97 else "HTTPS" if qt < 0.99 else "TXT",
                         rcode="NXDOMAIN" if r.random() < 0.03 else "NOERROR",
                         bytes_out=len(q) + 30, bytes_in=int(r.integers(60, 300)))
                ev.append(e)

        # Internal services (file share uses SMB/445, intranet 443)
        for rate, dst, port in ((self.FILE_SHARE, FILE_SERVER, 445), (self.INTRANET_RATE, INTRANET, 443)):
            for hi in np.nonzero(r.poisson(rate * dt, n_hosts))[0]:
                e = _blank(t0 + r.uniform(0, dt), "flow", w.hosts[hi], dst)
                e.update(dst_port=port, proto="tcp", bytes_out=int(r.lognormal(8, 1.5)),
                         bytes_in=int(r.lognormal(10, 1.5)), duration_ms=int(r.lognormal(6, 1)))
                ev.append(e)

        # Authentication: occasional typo failures followed by a success.
        def _auth(src: str, user: str, method: str, ts: float) -> None:
            fails = int(r.geometric(0.85)) - 1 if r.random() < 0.06 else 0
            for i in range(fails + 1):
                e = _blank(ts + 4 * i, "auth", src, AUTH_SERVER)
                e.update(dst_port=22 if method == "ssh" else 443, proto="tcp", user=user,
                         auth_result="failure" if i < fails else "success", auth_method=method)
                ev.append(e)

        for hi in np.nonzero(r.poisson(self.AUTH_RATE * dt, n_hosts))[0]:
            _auth(w.hosts[hi], w.users[hi], "ssh", t0 + r.uniform(0, dt))
        for user, ip in w.vpn_users:
            if r.random() < self.VPN_AUTH_RATE * dt:
                _auth(ip, user, "vpn", t0 + r.uniform(0, dt))

        # Periodic benign jobs (these defeat naive "regular interval = beacon" rules).
        for job in self.periodic:
            while job[0] < t1:
                ts, period, jit, src, kind = job
                if ts >= t0:
                    if kind == "metrics":
                        e = _blank(ts, "flow", src, METRICS_SINK)
                        e.update(dst_port=8086, proto="tcp", bytes_out=int(r.normal(1500, 50)), bytes_in=120)
                    elif kind == "update":
                        e = _blank(ts, "flow", src, UPDATE_SERVER)
                        e.update(dst_port=443, proto="tcp", bytes_out=int(r.normal(900, 40)),
                                 bytes_in=int(r.normal(2400, 200)))
                    else:
                        e = _blank(ts, "flow", src, BACKUP_DEST)
                        e.update(dst_port=443, proto="tcp", bytes_out=int(r.uniform(2e6, 6e6)), bytes_in=4000)
                    e["duration_ms"] = int(r.lognormal(4, 0.5))
                    ev.append(e)
                job[0] = ts + period * (1 + r.uniform(-jit, jit))

        for atk in self.attacks:
            ev.extend(atk.events(t0, t1, r))
        self.attacks = [a for a in self.attacks if a.end > t0]
        ev.sort(key=lambda e: e["ts"])
        return ev
