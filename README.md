# PulseGuard

**A distributed, AI-assisted network threat-hunting pipeline you can run on a laptop for $0.**

Author: **Filip Cichosz** · [github.com/FilipCichosz](https://github.com/FilipCichosz)

PulseGuard ingests high-volume network telemetry (NetFlow-style flows, DNS queries, SSH/VPN
authentication), enriches it in a C# stream processor, lands it in a columnar store, and hunts for
attacks with a hybrid of behavioural analytics and unsupervised ML. Every alert is mapped to MITRE
ATT&CK, explains *why* it fired, and can be summarised by a local LLM behind prompt-injection guardrails.

A built-in traffic simulator replays a 200-host enterprise plus six labelled attack scenarios, so you
can watch attacks get injected, detected and scored against ground truth within a few minutes of
`docker compose up`.

`C# / .NET 10` · `Python 3.12` · `Redpanda (Kafka API)` · `ClickHouse` · `scikit-learn` · `FastAPI` ·
`Ollama (optional)` · `Docker Compose` · `Kubernetes (kustomize)` · `GitHub Actions + Trivy + Bandit + gitleaks`

---

## Architecture

```mermaid
flowchart LR
    subgraph Sources
        G["Traffic + attack generator<br/>(Python, 200 hosts,<br/>6 labelled scenarios)"]
    end
    subgraph Streaming["Redpanda (Kafka API)"]
        RAW[(raw-events<br/>6 partitions)]
        ENR[(enriched-events)]
        DLQ[(raw-events-dlq)]
        AL[(alerts)]
    end
    E["Enricher (C# .NET 10)<br/>validate · normalise<br/>GeoIP/ASN · threat intel<br/>noise filter · /metrics"]
    subgraph CH["ClickHouse"]
        KQ["Kafka engine table"] --> EV[("events<br/>MergeTree, TTL 3d")]
        EV --> RM[("events_per_minute<br/>rollup MV")]
        ALT[("alerts")]
    end
    D["Detector (Python)<br/>5-min sliding windows<br/>features → analytics + IForest<br/>MITRE mapping · explanations"]
    A["API + dashboard<br/>(FastAPI)"]
    L["Ollama LLM<br/>(optional, local)"]

    G -->|JSON, keyed by src_ip| RAW --> E
    E --> ENR --> KQ
    E -->|malformed| DLQ
    EV -->|SQL window| D
    D --> ALT
    D --> AL
    ALT --> A
    EV --> A
    A <-->|guarded triage| L
```

| Layer | Component | Why this choice |
| --- | --- | --- |
| Ingest & enrichment | **C# (.NET 10)** worker, Confluent.Kafka, idempotent producer, at-least-once offsets, DLQ | Typed, fast, low-GC hot path; malformed input never crashes the pipeline |
| Streaming | **Redpanda** single container | Kafka-compatible API without ZooKeeper/JVM; ~1 GB RAM |
| Storage / analytics | **ClickHouse** with a Kafka-engine table + materialized views | Zero-code sink, columnar compression, sub-second window scans; rollups for dashboards |
| Detection | **Python** pandas features, **behavioural analytics** + **Isolation Forest** + robust out-of-range score | Interpretable, CPU-only, milliseconds per window |
| Triage | **Ollama** (optional) with schema-validated, allowlisted output; deterministic template fallback | No API keys, no per-token cost, data never leaves the machine |
| Platform | Docker Compose, kustomize manifests (HPA, PDB, NetworkPolicies, probes, non-root) | One-command demo locally; real Kubernetes objects for k3d/kind |

## Quick start (≈3 minutes)

Requirements: Docker Desktop (or Docker Engine + Compose v2), ~6 GB free RAM.

```bash
git clone https://github.com/FilipCichosz/The-PulseGuard.git && cd The-PulseGuard
cp .env.example .env          # then put any password in CLICKHOUSE_PASSWORD
docker compose up -d --build
```

Open **http://localhost:8000**. The detector waits for its first full 5-minute window, then the
generator's rotating attacks start showing up in the alert queue and in the *Injected attacks vs.
detections* scoreboard (ground truth from the simulator).

| URL | What |
| --- | --- |
| http://localhost:8000 | Dashboard (alert queue, explanations, AI triage, scoreboard) |
| http://localhost:8000/docs | OpenAPI for `/api/alerts`, `/api/stats`, `/api/scoreboard`, `/api/alerts/{id}/triage` |
| http://localhost:8090/metrics | Enricher Prometheus metrics |
| http://localhost:8088 | Redpanda Console (`docker compose --profile tools up -d`) |

Optional local LLM triage:

```bash
docker compose --profile llm up -d ollama
docker compose exec ollama ollama pull llama3.2:3b
# in .env: OLLAMA_URL=http://ollama:11434   then:  docker compose up -d api
```

Run just one scenario on repeat, e.g. DNS tunnelling:
`docker compose run --rm generator live --scenario dns_tunnel --every 60`

## What it detects

| Scenario (simulated) | Loud variant | Stealthy variant | Analytic → ATT&CK |
| --- | --- | --- | --- |
| Port scan | 800+ ports on one host in ~1 min | ~1 probe / 3 s across 6 hosts, common ports | Unanswered (dst,port) pairs → **T1046** |
| C2 beaconing | every 5 s ± 5 % | every 20 s ± 25 % jitter | Interval regularity to a rare, never-seen destination → **T1071.001** |
| DNS tunnelling | 4 TXT queries/s, 55-char labels | 1 A query / 4 s, 30-char labels | Unique high-entropy subdomains per parent domain → **T1071.004** |
| SSH brute force / spraying | ~3 attempts/s | 1 attempt / 15 s (under typical SIEM thresholds) | Failure ratio × distinct users; success after failures → **T1110 / T1078** |
| Exfiltration | 15–25 MB chunks | 2.5–4.5 MB every ~30 s | Sustained upload to never-seen destination → **T1567** |
| Lateral movement | admin protocols to 25 peers | to 10 peers, slowly | **No dedicated analytic on purpose** – stands in for a novel technique; surfaced by the unsupervised model as `ANOMALY` |

The baseline deliberately contains things that fool naive rules: every host's update agent checks in
every 2 minutes (periodic, but to a destination all hosts use), a backup server uploads gigabytes on a
schedule, users browse a long tail of never-seen sites, CDNs use random-looking subdomains, and users
mistype passwords.

## Evaluation

`python -m pulseguard.eval` trains on 2 h of attack-free traffic, then replays 3 h of new traffic with
24 injected attacks (6 scenarios × loud/stealthy × 2) and scores three detectors on the same
5-minute entity windows. Full report: [docs/evaluation.md](docs/evaluation.md).

| Detector | Precision | Recall | F1 | False positives / hour | Attacks caught | Median time-to-detect |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Static SIEM thresholds | 1.00 | 0.19 | 0.32 | 0.0 | 7/24 | 2.5 min |
| Unsupervised only (IForest + range) | 0.50 | 0.72 | 0.59 | 12.6 | 18/24 | 2.2 min |
| **PulseGuard hybrid** | 0.92 | 0.92 | 0.92 | 1.3 | 24/24 | 3.1 min |

Per-scenario breakdown: static thresholds catch only the loud variants of volumetric attacks and none of
the beaconing or lateral movement; the unsupervised model misses beaconing and stealthy exfiltration
(neither changes any *volume* much); the hybrid catches all 24.

**Why hybrid, not "just ML":** the Isolation Forest alone cannot say *what* happened and pays for its
coverage in false positives (big-but-normal backup uploads, rare-but-benign sites). It also has a
textbook blind spot: it **cannot score values outside the training range** (a host touching 800 ports
follows the same tree path as the busiest training host), which is why a robust out-of-range score is
ensembled with it. Behavioural analytics give precise, explainable, ATT&CK-mapped alerts; the
unsupervised model is the safety net for behaviour nobody wrote an analytic for (lateral movement here).

**Honest caveat:** the generator and the analytics were written by the same person, so absolute numbers
are optimistic. The value is the *relative* comparison and the failure modes it exposes. Two real bugs
this evaluation caught during development are described in [Lessons learned](#lessons-learned).

## Benchmarks (local)

Measured on a Windows 10 laptop, Docker Desktop (WSL2, 16 vCPU / 16 GB for the VM), single replica of
every service. Reproduce with `docker compose run --rm generator bench --events 1000000`.

| Stage | Result |
| --- | ---: |
| Generator → Redpanda (Python producer, lz4, batched) | **~84,000 events/s** |
| C# enricher, one replica, end-to-end (consume → validate → GeoIP/ASN/TI → produce) | **~26,000 events/s** |
| Enricher CPU time per event (parse + enrich) | **~12 µs** |
| First raw event → queryable in ClickHouse, 1M-event burst | **48 s** for the whole burst |
| ClickHouse storage, 1.87M events | **27 MiB on disk** vs 134 MiB uncompressed (~5×) |
| Hunting query: per-(src,dst) external flow aggregation over 1.87M rows | **0.3 s** (incl. HTTP) |
| Detector: features + 3 detectors for one live 5-min window (~38k events, 215 entities) | **0.4–0.9 s** |
| Offline: features + scoring, per 5-min window (~37k events) | ~0.2 s |
| Live demo steady state | ~125 events/s, p95 event → enriched lag < 1 s |
| Live demo, 30 min: injected attacks detected / alerts on benign hosts | **13/13 completed attacks**, 1 benign alert |

The enricher scales horizontally up to the 6 partitions of `raw-events` (the Kubernetes HPA is capped
there); the noise filter dropped ~7.6 % of raw volume before storage.

## Security of the project itself

* **Input hardening** – the enricher validates every field (IPv4 only, port range, timestamp sanity,
  length caps, control-character stripping) and routes bad records to a DLQ with the reason in a header.
* **LLM guardrails** – telemetry is attacker-controlled, so triage treats it as data only: sanitised and
  delimited input, JSON-schema output, actions restricted to an allowlist from
  [`data/mitre_kb.json`](data/mitre_kb.json), hallucinated-IP check, and the model can never downgrade a
  high-severity alert. Any violation falls back to a deterministic summary. See
  [`python/pulseguard/triage.py`](python/pulseguard/triage.py) and its tests.
* **Least privilege at runtime** – non-root users, chiseled (shell-less) .NET image, read-only root
  filesystems, dropped capabilities, `no-new-privileges`, seccomp, default-deny NetworkPolicies,
  host ports bound to localhost.
* **Supply chain** – pinned dependencies, Dependabot, Trivy image + IaC scans, Bandit, pip-audit,
  `dotnet list package --vulnerable`, gitleaks – all in [CI](.github/workflows/ci.yml).
* **No secrets in the repo** – Compose refuses to start without a password in the git-ignored `.env`;
  Kubernetes reads it from a Secret.

Threat model and privacy notes: [docs/threat-model.md](docs/threat-model.md).

## Kubernetes (k3d / kind / Docker Desktop)

```bash
docker compose build                                  # builds pulseguard/*:local images
k3d cluster create pulseguard --agents 1
k3d image import -c pulseguard pulseguard/enricher:local pulseguard/detector:local pulseguard/api:local pulseguard/generator:local
kubectl create namespace pulseguard
kubectl -n pulseguard create secret generic clickhouse-auth --from-literal=username=pulseguard --from-literal=password="$(openssl rand -base64 18)"
kubectl apply -k deploy/k8s
kubectl -n pulseguard port-forward svc/api 8000:8000
```

The manifests include StatefulSets with PVCs for Redpanda and ClickHouse, a topic-creation Job, an
HPA for the enricher (bounded by the 6 partitions of `raw-events`), a PodDisruptionBudget, liveness and
readiness probes on every service, resource requests/limits, and default-deny NetworkPolicies.

## Repository layout

```
enricher/            C# .NET 10 stream enricher + xUnit tests + chiseled Dockerfile
python/pulseguard/
  gen/               enterprise traffic simulator + attack scenarios + Kafka producer / bench
  features.py        windowed per-entity feature engineering (shared offline/online)
  detect/            model (analytics + IForest + explanations), training, live service
  triage.py          guarded LLM triage assistant
  api/               FastAPI + single-file dashboard
  eval.py            offline benchmark: static rules vs unsupervised vs hybrid
python/tests/        detection + guardrail tests
clickhouse/init/     schema: Kafka engine → MergeTree, rollup MV, alerts
deploy/k8s/          kustomize manifests
data/                synthetic GeoIP/ASN, threat intel, noise filters, ATT&CK notes
docs/                evaluation report, threat model
```

## Development

```bash
# Python
cd python && python -m venv .venv && .venv/Scripts/activate   # (bin/activate on Linux/macOS)
pip install -r requirements.txt pytest && pytest -q
python -m pulseguard.eval --out ../docs/evaluation.md

# C#
cd enricher && dotnet test
```

## Lessons learned

Things the evaluation harness caught that a notebook demo would have hidden:

1. **Train/serve skew in "new destination" features.** The first model built its known-destination set
   from the same data it trained on, so `bytes_out_new_dst` was always 0 in training and *every*
   long-tail site in test looked out of range (2,000+ false positives/hour). Fix: learn the known set on
   the first 40 % of the baseline and compute features on the rest.
2. **Isolation Forest can't extrapolate.** It missed even a loud 800-port scan because split points are
   drawn inside the training range. Fix: ensemble with a robust out-of-range score.
3. **The pipeline transforms data too.** The live stack produced a burst of false anomalies because the
   enricher drops heartbeat noise that the offline training data still contained, and because the
   detector scored a half-empty first window. Fix: one shared `noise_filters.json` used by both the C#
   enricher and the Python training code, and no scoring until a full window exists.
4. **Scheduled jobs look like C2.** The backup server's 20-second upload cadence tripped the beacon
   analytic. Fix: beacons must go to rare *and* never-seen destinations (documented trade-off in the
   threat model).

## Roadmap

* Kubernetes audit-log source (privilege escalation, `exec` into pods, secret access) through the same pipeline
* Per-entity baselines (peer-group features) and online model refresh with drift checks
* Sharded detector (entity hash → replica) and Kafka Streams/Flink-style incremental windows
* Sigma rule import for the static-rule layer

## License

MIT © Filip Cichosz – see [LICENSE](LICENSE).
