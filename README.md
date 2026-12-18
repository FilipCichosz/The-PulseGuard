# PulseGuard

Network threat hunting pipeline with ML-based detection that runs on a laptop.

Author: Filip Cichosz ([github.com/FilipCichosz](https://github.com/FilipCichosz))

PulseGuard takes network telemetry (flow records, DNS queries, SSH/VPN logins), enriches it in a C#
service, stores it in ClickHouse and looks for attacks using a mix of behaviour rules and
unsupervised ML. Alerts are mapped to MITRE ATT&CK, show which features made them fire, and can be
summarized by a local LLM.

There is no real company network behind it, so the project includes a traffic simulator: about 200
hosts with normal activity plus six attack scenarios that get injected while it runs. Every attack
event is labelled, which makes it possible to measure what the detector catches and what it misses.

Stack: C# / .NET 10, Python 3.12, Redpanda (Kafka API), ClickHouse, scikit-learn, FastAPI, Ollama
(optional), Docker Compose, Kubernetes (kustomize), GitHub Actions with Trivy, Bandit and gitleaks.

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
    E["Enricher (C# .NET 10)<br/>validation, GeoIP/ASN,<br/>threat intel, noise filter"]
    subgraph CH["ClickHouse"]
        KQ["Kafka engine table"] --> EV[("events<br/>MergeTree, TTL 3d")]
        EV --> RM[("events_per_minute")]
        ALT[("alerts")]
    end
    D["Detector (Python)<br/>5 min sliding windows<br/>rules + IsolationForest"]
    A["API + dashboard<br/>(FastAPI)"]
    L["Ollama<br/>(optional)"]

    G -->|JSON, key = src_ip| RAW --> E
    E --> ENR --> KQ
    E -->|invalid| DLQ
    EV -->|SQL| D
    D --> ALT
    D --> AL
    ALT --> A
    EV --> A
    A <-->|triage| L
```

| Part | What it does | Why |
| --- | --- | --- |
| Enricher (C#) | Validates and normalizes events, adds GeoIP/ASN and threat intel, drops known noise, sends bad records to a DLQ | Fast typed hot path, bad input can't crash it |
| Redpanda | Kafka-compatible broker | Same API as Kafka but one container and ~1 GB RAM |
| ClickHouse | Reads the enriched topic through a Kafka engine table, stores events, keeps per-minute rollups | No separate sink service, fast window queries, good compression |
| Detector (Python) | Builds per-host features every 20 s over the last 5 minutes and scores them | Runs on CPU in well under a second per window |
| Triage | Optional LLM summary through Ollama, falls back to a template | No API keys or costs, data stays local |
| Deployment | Docker Compose for the demo, kustomize manifests for Kubernetes | |

## Quick start

You need Docker Desktop (or Docker Engine with Compose v2) and about 6 GB of free RAM.

```bash
git clone https://github.com/FilipCichosz/The-PulseGuard.git && cd The-PulseGuard
cp .env.example .env          # set CLICKHOUSE_PASSWORD
docker compose up -d --build
```

Then open http://localhost:8000. The detector waits until it has a full 5 minute window, after that
the generator's attacks start showing up in the alert queue and in the scoreboard at the bottom.

| URL | |
| --- | --- |
| http://localhost:8000 | Dashboard |
| http://localhost:8000/docs | API docs |
| http://localhost:8090/metrics | Enricher metrics (Prometheus format) |
| http://localhost:8088 | Redpanda Console, start with `docker compose --profile tools up -d` |

LLM triage (optional):

```bash
docker compose --profile llm up -d ollama
docker compose exec ollama ollama pull llama3.2:3b
# set OLLAMA_URL=http://ollama:11434 in .env, then
docker compose up -d api
```

To repeat a single scenario, e.g. DNS tunnelling:
`docker compose run --rm generator live --scenario dns_tunnel --every 60`

## Attack scenarios

Each scenario has a loud and a stealthy version.

| Scenario | Loud | Stealthy | Detection | ATT&CK |
| --- | --- | --- | --- | --- |
| Port scan | 800+ ports on one host in about a minute | 1 probe every ~3 s over 6 hosts | Count of unanswered (dst, port) pairs | T1046 |
| C2 beacon | every 5 s, 5% jitter | every 20 s, 25% jitter | Regular intervals to a rare destination never seen before | T1071.001 |
| DNS tunnel | 4 TXT queries/s, 55 char labels | 1 A query every 4 s, 30 char labels | Many long, high-entropy subdomains of one domain | T1071.004 |
| SSH brute force | ~3 attempts/s | 1 attempt every 15 s | Failure ratio and number of usernames, success after failures | T1110 / T1078 |
| Exfiltration | 15-25 MB uploads | 2.5-4.5 MB every ~30 s | Repeated large uploads to a new destination | T1567 |
| Lateral movement | admin protocols to 25 hosts | to 10 hosts, slowly | No rule, only the unsupervised model can catch it | - |

Lateral movement has no rule because I wanted one scenario that plays the role of an attack nobody
has written detection for yet.

The normal traffic also contains things that trip up simple rules: an update agent on every host
that checks in every 2 minutes, a backup server uploading a lot of data on a schedule, browsing to
lots of sites that were never seen before, CDN subdomains that look random, and users mistyping
passwords.

## Evaluation

`python -m pulseguard.eval` trains on 2 hours of clean traffic, then runs 3 hours of new traffic
with 24 attacks (6 scenarios, loud and stealthy, 2 of each) and compares three detectors on the same
5 minute windows. Full report: [docs/evaluation.md](docs/evaluation.md).

| Detector | Precision | Recall | F1 | False positives / hour | Attacks caught | Median time to detect |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Static SIEM thresholds | 1.00 | 0.19 | 0.32 | 0.0 | 7/24 | 2.5 min |
| Unsupervised only (IForest + range) | 0.50 | 0.72 | 0.59 | 12.6 | 18/24 | 2.2 min |
| Hybrid | 0.92 | 0.92 | 0.92 | 1.3 | 24/24 | 3.1 min |

Static thresholds only catch the loud versions of the volume-based attacks and nothing of the
beaconing or lateral movement. The unsupervised model misses beaconing and the slow exfiltration,
since neither changes traffic volume much. The hybrid catches all 24.

I didn't go with ML only because IsolationForest can't tell you what happened, and it produced more
false positives (the backup server, rare but normal sites). It also can't score values outside its
training range: a host touching 800 ports ends up in the same leaf as the busiest host it saw in
training. That's why it's combined with a simple out-of-range score. The rules give precise alerts
mapped to ATT&CK, the unsupervised part is there for behaviour without a rule.

Keep in mind I wrote both the generator and the rules, so the absolute numbers are optimistic. The
comparison between the approaches and the problems it uncovered (see [Lessons learned](#lessons-learned))
are the more useful part.

## Benchmarks

Windows 10 laptop, Docker Desktop (WSL2, 16 vCPU / 16 GB for the VM), one replica of each service.
Run it yourself with `docker compose run --rm generator bench --events 1000000`.

| | Result |
| --- | ---: |
| Generator to Redpanda (Python producer, lz4) | ~84,000 events/s |
| Enricher, one replica, consume to produce | ~26,000 events/s |
| Enricher processing time per event | ~12 µs |
| 1M event burst fully queryable in ClickHouse | 48 s |
| ClickHouse storage for 1.87M events | 27 MiB on disk, 134 MiB uncompressed |
| Aggregation query over 1.87M rows (per src/dst external flows) | 0.3 s |
| Detector, one live 5 min window (~38k events, 215 hosts) | 0.4-0.9 s |
| Live demo traffic | ~125 events/s, p95 enrichment lag under 1 s |
| Live demo, 30 min run | 13/13 finished attacks detected, 1 alert on a normal host |

The enricher can scale out to 6 replicas (the number of partitions of `raw-events`), and the HPA in
the Kubernetes manifests is capped there. The noise filter drops about 7.6% of raw events.

## Security

- Input validation: the enricher accepts only valid IPv4 addresses, port ranges and sane timestamps,
  limits field lengths and removes control characters. Invalid records go to a DLQ with the error in a
  header.
- LLM triage: log fields are attacker-controlled, so they are sanitized and passed as JSON data only.
  The answer must be valid JSON, recommended actions must come from a fixed list in
  [data/mitre_kb.json](data/mitre_kb.json), IPs in the summary must exist in the alert, and the model
  can't downgrade a high severity alert. If any check fails, a template summary is used. See
  [triage.py](python/pulseguard/triage.py) and its tests.
- Containers: non-root users, chiseled .NET image without a shell, read-only filesystems, all
  capabilities dropped, no-new-privileges, seccomp, default-deny NetworkPolicies, host ports bound to
  localhost.
- Dependencies: pinned versions, Dependabot, Trivy (images and config), Bandit, pip-audit,
  `dotnet list package --vulnerable` and gitleaks in [CI](.github/workflows/ci.yml).
- Secrets: Compose won't start without a password in `.env` (which is git-ignored). Kubernetes reads it
  from a Secret.

More in [docs/threat-model.md](docs/threat-model.md).

## Kubernetes

The manifests are written for k3d, kind or Docker Desktop should work as well.

```bash
docker compose build
k3d cluster create pulseguard --agents 1
k3d image import -c pulseguard pulseguard/enricher:local pulseguard/detector:local pulseguard/api:local pulseguard/generator:local
kubectl create namespace pulseguard
kubectl -n pulseguard create secret generic clickhouse-auth --from-literal=username=pulseguard --from-literal=password="$(openssl rand -base64 18)"
kubectl apply -k deploy/k8s
kubectl -n pulseguard port-forward svc/api 8000:8000
```

Redpanda and ClickHouse run as StatefulSets with volumes, topics are created by a Job, the enricher
has an HPA and a PodDisruptionBudget, and every service has probes, resource limits and network
policies.

## Repository layout

```
enricher/            C# enricher, xUnit tests, Dockerfile
python/pulseguard/
  gen/               traffic simulator, attack scenarios, Kafka producer, benchmark
  features.py        per-host window features (used offline and live)
  detect/            model, training, live detector service
  triage.py          LLM triage
  api/               FastAPI app and dashboard
  eval.py            offline comparison of the three detectors
python/tests/        tests for detection and triage
clickhouse/init/     schema
deploy/k8s/          kustomize manifests
data/                GeoIP/ASN table, threat intel, noise filters, ATT&CK notes (all synthetic)
docs/                evaluation report, threat model
```

## Development

```bash
# Python
cd python && python -m venv .venv && .venv/Scripts/activate   # bin/activate on Linux/macOS
pip install -r requirements.txt pytest && pytest -q
python -m pulseguard.eval --out ../docs/evaluation.md

# C#
cd enricher && dotnet test
```

## Lessons learned

Problems the evaluation and the live run uncovered:

1. Train/serve skew in the "new destination" features. At first the known-destination list was built
   from the same data the model trained on, so `bytes_out_new_dst` was always 0 in training and every
   unknown site in the test data looked anomalous (over 2,000 false positives per hour). Now the list
   is built from the first 40% of the training data and features are computed on the rest.
2. IsolationForest can't extrapolate. It missed even a loud 800-port scan because its split points
   only cover the training range. Adding an out-of-range score fixed it.
3. The pipeline changes the data too. Right after starting the live stack there was a burst of false
   anomalies, because the enricher drops heartbeat traffic that was still in the training data, and
   because the detector scored a half-empty first window. Both the C# enricher and the Python training
   now read the same `noise_filters.json`, and the detector waits for a full window.
4. Scheduled jobs look like C2. The backup server uploading every 20 seconds triggered the beacon
   rule. Beacons now have to go to a rare destination that was never seen before (the downside is
   described in the threat model).

## Roadmap

- Kubernetes audit logs as a second source (privilege escalation, exec into pods, secret access)
- Per-host baselines and periodic retraining with drift checks
- Sharding the detector by host so it can run more than one replica
- Importing Sigma rules for the static rule layer

## License

MIT, see [LICENSE](LICENSE).
