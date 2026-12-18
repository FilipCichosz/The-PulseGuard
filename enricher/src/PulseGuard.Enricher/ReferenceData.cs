using System.Net;
using System.Text.Json;

namespace PulseGuard.Enricher;

public sealed record GeoInfo(string Country, uint Asn, string AsOrg);

/// <summary>CIDR → country/ASN lookup (stand-in for a MaxMind GeoLite2/ASN database).</summary>
public sealed class IpRangeTable
{
    private readonly (uint Start, uint End, int Prefix, GeoInfo Info)[] _ranges;

    public IpRangeTable(IEnumerable<(string Cidr, GeoInfo Info)> entries)
    {
        _ranges = entries
            .Select(e => { var (s, en, p) = ParseCidr(e.Cidr); return (s, en, p, e.Info); })
            .OrderByDescending(r => r.p) // most specific prefix wins
            .ToArray();
    }

    public static IpRangeTable LoadCsv(string path) =>
        new(File.ReadLines(path).Skip(1).Where(l => !string.IsNullOrWhiteSpace(l)).Select(l =>
        {
            var c = l.Split(',', 4);
            return (c[0], new GeoInfo(c[1], uint.Parse(c[2]), c[3].Trim()));
        }));

    public GeoInfo? Lookup(uint ip)
    {
        foreach (var r in _ranges)
            if (ip >= r.Start && ip <= r.End) return r.Info;
        return null;
    }

    public static (uint Start, uint End, int Prefix) ParseCidr(string cidr)
    {
        var parts = cidr.Split('/');
        var prefix = int.Parse(parts[1]);
        var ip = ToUInt(IPAddress.Parse(parts[0]));
        var mask = prefix == 0 ? 0u : uint.MaxValue << (32 - prefix);
        return (ip & mask, (ip & mask) | ~mask, prefix);
    }

    public static uint ToUInt(IPAddress ip)
    {
        var b = ip.GetAddressBytes();
        return ((uint)b[0] << 24) | ((uint)b[1] << 16) | ((uint)b[2] << 8) | b[3];
    }
}

public sealed record TiHit(string Indicator, string Source);

/// <summary>Threat-intel indicator set: exact IPv4 matches and domain suffix matches.</summary>
public sealed class ThreatIntel
{
    private readonly Dictionary<string, string> _ips = new();
    private readonly Dictionary<string, string> _domains = new(StringComparer.OrdinalIgnoreCase);

    public int Count => _ips.Count + _domains.Count;

    public static ThreatIntel LoadCsv(string path)
    {
        var ti = new ThreatIntel();
        foreach (var line in File.ReadLines(path).Skip(1))
        {
            var c = line.Split(',');
            if (c.Length < 3) continue;
            if (c[1] == "ipv4") ti._ips[c[0]] = c[2];
            else if (c[1] == "domain") ti._domains[c[0].TrimEnd('.')] = c[2];
        }
        return ti;
    }

    public TiHit? MatchIp(string ip) => _ips.TryGetValue(ip, out var s) ? new TiHit(ip, s) : null;

    /// <summary>Matches the query and every parent domain (a.b.evil.test → b.evil.test → evil.test).</summary>
    public TiHit? MatchDomain(string query)
    {
        var q = query.TrimEnd('.');
        while (q.Length > 0)
        {
            if (_domains.TryGetValue(q, out var s)) return new TiHit(q, s);
            var dot = q.IndexOf('.');
            if (dot < 0) break;
            q = q[(dot + 1)..];
        }
        return null;
    }
}

public sealed record NoiseRule(string? EventType, string? DstIp, int? DstPort, string? QuerySuffix, string Reason);

/// <summary>Drops known-benign high-volume events before they cost storage and ML time.</summary>
public sealed class NoiseFilter
{
    private readonly NoiseRule[] _rules;
    public NoiseFilter(IEnumerable<NoiseRule> rules) => _rules = rules.ToArray();

    public static NoiseFilter LoadJson(string path)
    {
        using var doc = JsonDocument.Parse(File.ReadAllText(path));
        var rules = doc.RootElement.GetProperty("drop").EnumerateArray().Select(r => new NoiseRule(
            r.TryGetProperty("event_type", out var et) ? et.GetString() : null,
            r.TryGetProperty("dst_ip", out var ip) ? ip.GetString() : null,
            r.TryGetProperty("dst_port", out var p) ? p.GetInt32() : null,
            r.TryGetProperty("query_suffix", out var qs) ? qs.GetString() : null,
            r.TryGetProperty("reason", out var why) ? why.GetString() ?? "" : ""));
        return new NoiseFilter(rules);
    }

    public string? Match(RawEvent e)
    {
        foreach (var r in _rules)
        {
            if (r.EventType is not null && r.EventType != e.EventType) continue;
            if (r.DstIp is not null && r.DstIp != e.DstIp) continue;
            if (r.DstPort is not null && r.DstPort != e.DstPort) continue;
            if (r.QuerySuffix is not null && !e.Query.EndsWith(r.QuerySuffix, StringComparison.OrdinalIgnoreCase)) continue;
            return r.Reason;
        }
        return null;
    }
}
