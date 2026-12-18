using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace PulseGuard.Enricher;

/// <summary>Validated, normalised raw event. All string fields are length-capped and control-char free.</summary>
public sealed record RawEvent(
    double Ts, string EventType, string SrcIp, string DstIp, int DstPort, string Proto,
    long BytesOut, long BytesIn, long DurationMs, string Query, string Qtype, string Rcode,
    string User, string AuthResult, string AuthMethod, string Label, string AttackId);

/// <summary>Row written to the enriched-events topic (and from there into ClickHouse).</summary>
public sealed record EnrichedEvent
{
    public required string Ts { get; init; }
    public required string IngestTs { get; init; }
    public required string EventType { get; init; }
    public required string SrcIp { get; init; }
    public required string DstIp { get; init; }
    public int DstPort { get; init; }
    public string Proto { get; init; } = "";
    public long BytesOut { get; init; }
    public long BytesIn { get; init; }
    public long DurationMs { get; init; }
    public string Query { get; init; } = "";
    public string Qtype { get; init; } = "";
    public string Rcode { get; init; } = "";
    public string User { get; init; } = "";
    public string AuthResult { get; init; } = "";
    public string AuthMethod { get; init; } = "";
    public int SrcInternal { get; init; }
    public int DstInternal { get; init; }
    public string SrcCountry { get; init; } = "";
    public string DstCountry { get; init; } = "";
    public uint DstAsn { get; init; }
    public string DstAsOrg { get; init; } = "";
    public int TiMatch { get; init; }
    public string TiIndicator { get; init; } = "";
    public string TiSource { get; init; } = "";
    public string Label { get; init; } = "";
    public string AttackId { get; init; } = "";
}

public enum Outcome { Enriched, Dropped, Rejected }

public readonly record struct EnrichResult(Outcome Outcome, EnrichedEvent? Event, string? Reason);

public sealed class EventEnricher(IpRangeTable geo, ThreatIntel ti, NoiseFilter noise, TimeProvider? clock = null)
{
    private static readonly HashSet<string> EventTypes = ["flow", "dns", "auth"];
    private const int MaxQueryLength = 253; // RFC 1035 max domain name length
    private const int MaxFieldLength = 64;
    private readonly TimeProvider _clock = clock ?? TimeProvider.System;

    public static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower,
        DefaultIgnoreCondition = JsonIgnoreCondition.Never,
    };

    public EnrichResult Process(ReadOnlySpan<byte> payload)
    {
        RawEvent raw;
        try
        {
            raw = Parse(payload);
        }
        catch (Exception ex) when (ex is JsonException or FormatException or InvalidOperationException or ArgumentException)
        {
            return new EnrichResult(Outcome.Rejected, null, ex.Message);
        }

        var reason = noise.Match(raw);
        if (reason is not null) return new EnrichResult(Outcome.Dropped, null, reason);

        var src = IPAddress.Parse(raw.SrcIp);
        var dst = IPAddress.Parse(raw.DstIp);
        var srcGeo = geo.Lookup(IpRangeTable.ToUInt(src));
        var dstGeo = geo.Lookup(IpRangeTable.ToUInt(dst));

        // Threat intel: destination for outbound, source for inbound (e.g. brute force), DNS query names.
        var hit = ti.MatchIp(raw.DstIp) ?? ti.MatchIp(raw.SrcIp)
                  ?? (raw.EventType == "dns" && raw.Query.Length > 0 ? ti.MatchDomain(raw.Query) : null);

        var now = _clock.GetUtcNow();
        return new EnrichResult(Outcome.Enriched, new EnrichedEvent
        {
            Ts = FormatTs(DateTimeOffset.FromUnixTimeMilliseconds((long)(raw.Ts * 1000))),
            IngestTs = FormatTs(now),
            EventType = raw.EventType,
            SrcIp = raw.SrcIp,
            DstIp = raw.DstIp,
            DstPort = raw.DstPort,
            Proto = raw.Proto,
            BytesOut = raw.BytesOut,
            BytesIn = raw.BytesIn,
            DurationMs = raw.DurationMs,
            Query = raw.Query,
            Qtype = raw.Qtype,
            Rcode = raw.Rcode,
            User = raw.User,
            AuthResult = raw.AuthResult,
            AuthMethod = raw.AuthMethod,
            SrcInternal = IsInternal(src) ? 1 : 0,
            DstInternal = IsInternal(dst) ? 1 : 0,
            SrcCountry = srcGeo?.Country ?? "",
            DstCountry = dstGeo?.Country ?? "",
            DstAsn = dstGeo?.Asn ?? 0,
            DstAsOrg = dstGeo?.AsOrg ?? "",
            TiMatch = hit is null ? 0 : 1,
            TiIndicator = hit?.Indicator ?? "",
            TiSource = hit?.Source ?? "",
            Label = raw.Label,
            AttackId = raw.AttackId,
        }, null);
    }

    internal RawEvent Parse(ReadOnlySpan<byte> payload)
    {
        var reader = new Utf8JsonReader(payload);
        using var doc = JsonDocument.ParseValue(ref reader);
        var r = doc.RootElement;
        if (r.ValueKind != JsonValueKind.Object) throw new FormatException("event is not a JSON object");

        var type = Str(r, "event_type", 8).ToLowerInvariant();
        if (!EventTypes.Contains(type)) throw new FormatException($"unknown event_type '{type}'");

        var ts = r.GetProperty("ts").GetDouble();
        var nowSec = _clock.GetUtcNow().ToUnixTimeMilliseconds() / 1000.0;
        if (ts < 946_684_800 || ts > nowSec + 300) throw new FormatException("timestamp out of range");

        var src = Ip(r, "src_ip");
        var dst = Ip(r, "dst_ip");
        var port = (int)Num(r, "dst_port");
        if (port is < 0 or > 65535) throw new FormatException("dst_port out of range");

        return new RawEvent(
            ts, type, src, dst, port, Str(r, "proto", 8).ToLowerInvariant(),
            NonNeg(r, "bytes_out"), NonNeg(r, "bytes_in"), NonNeg(r, "duration_ms"),
            Str(r, "query", MaxQueryLength).ToLowerInvariant(), Str(r, "qtype", 10).ToUpperInvariant(),
            Str(r, "rcode", 16).ToUpperInvariant(), Str(r, "user", MaxFieldLength),
            Str(r, "auth_result", 16).ToLowerInvariant(), Str(r, "auth_method", 16).ToLowerInvariant(),
            Str(r, "label", 32), Str(r, "attack_id", 48));
    }

    private static string Ip(JsonElement r, string name)
    {
        var s = Str(r, name, 15);
        if (!IPAddress.TryParse(s, out var ip) || ip.AddressFamily != AddressFamily.InterNetwork || s.Count(c => c == '.') != 3)
            throw new FormatException($"{name} is not a valid IPv4 address");
        return ip.ToString();
    }

    private static double Num(JsonElement r, string name) =>
        r.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.Number ? v.GetDouble() : 0;

    private static long NonNeg(JsonElement r, string name) => Math.Max(0, (long)Num(r, name));

    /// <summary>Reads a string field, strips control characters (log/terminal/prompt injection hygiene) and caps length.</summary>
    internal static string Str(JsonElement r, string name, int max)
    {
        if (!r.TryGetProperty(name, out var v) || v.ValueKind != JsonValueKind.String) return "";
        var s = v.GetString() ?? "";
        var sb = new StringBuilder(Math.Min(s.Length, max));
        foreach (var c in s)
        {
            if (sb.Length >= max) break;
            if (!char.IsControl(c)) sb.Append(c);
        }
        return sb.ToString();
    }

    private static bool IsInternal(IPAddress ip)
    {
        var b = ip.GetAddressBytes();
        return b[0] == 10 || (b[0] == 172 && b[1] is >= 16 and <= 31) || (b[0] == 192 && b[1] == 168);
    }

    private static string FormatTs(DateTimeOffset t) =>
        t.UtcDateTime.ToString("yyyy-MM-dd HH:mm:ss.fff", CultureInfo.InvariantCulture);
}
