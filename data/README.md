# Reference data (synthetic)

Everything here is **made up** and uses only IETF-reserved address space so the demo never
points at real organisations:

| Range | Reserved for | Used in PulseGuard as |
| --- | --- | --- |
| `10.0.0.0/8` | RFC 1918 private | Internal workstations (`10.0.x.x`) and servers (`10.1.0.x`) |
| `100.64.0.0/10` | RFC 6598 shared/CGNAT | Remote VPN users |
| `198.18.0.0/15` | RFC 2544 benchmarking | "The internet" (CDNs, SaaS, long tail) |
| `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24` | RFC 5737 documentation | Attacker infrastructure |

ASNs are from the private/documentation ranges (RFC 5398 / RFC 6996), country codes are ISO
user-assigned codes (`XA`–`XF`, `ZZ`), and domains end in `.example` / `.test` (RFC 2606).

* `geoip.csv` – CIDR → country/ASN table loaded by the C# enricher (stand-in for MaxMind GeoLite).
* `threat_intel.csv` – indicator feed. It deliberately covers only **part** of the attacker
  infrastructure, so you can see that threat intel alone misses things the behavioural models catch.
* `noise_filters.json` – events the enricher drops before they reach storage/ML.
* `mitre_kb.json` – small local ATT&CK excerpt (written for this project) used by the triage assistant.
