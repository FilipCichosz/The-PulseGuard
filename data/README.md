# Reference data

All of this is made up and only uses reserved address ranges, so nothing points at real
organisations:

| Range | Reserved for | Used in PulseGuard as |
| --- | --- | --- |
| `10.0.0.0/8` | RFC 1918 private | Internal workstations (`10.0.x.x`) and servers (`10.1.0.x`) |
| `100.64.0.0/10` | RFC 6598 shared/CGNAT | Remote VPN users |
| `198.18.0.0/15` | RFC 2544 benchmarking | "The internet" (CDNs, SaaS, long tail) |
| `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24` | RFC 5737 documentation | Attacker infrastructure |

ASNs are from the private/documentation ranges (RFC 5398 / RFC 6996), country codes are ISO
user-assigned codes (`XA` to `XF`, `ZZ`), and domains end in `.example` / `.test` (RFC 2606).

* `geoip.csv`: CIDR to country/ASN table for the enricher (instead of MaxMind GeoLite).
* `threat_intel.csv`: indicator list. It only covers part of the attacker infrastructure, to show
  that threat intel alone misses things the detector catches.
* `noise_filters.json`: events the enricher drops (training uses the same file).
* `mitre_kb.json`: short ATT&CK notes and the allowed response actions for LLM triage.
