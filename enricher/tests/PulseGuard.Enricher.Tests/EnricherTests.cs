using System.Text;
using PulseGuard.Enricher;
using Xunit;

namespace PulseGuard.Enricher.Tests;

public class EnricherTests
{
    private static readonly string Now = (DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() / 1000.0)
        .ToString(System.Globalization.CultureInfo.InvariantCulture);

    private static EventEnricher Make()
    {
        var geo = new IpRangeTable([
            ("10.0.0.0/8", new GeoInfo("ZZ", 0, "Internal")),
            ("203.0.113.0/24", new GeoInfo("XF", 64667, "Example Budget VPS")),
            ("203.0.113.128/25", new GeoInfo("XF", 64668, "More Specific")),
        ]);
        var path = Path.GetTempFileName();
        File.WriteAllText(path, "indicator,type,source,confidence\n203.0.113.9,ipv4,feed-a,80\nevil.test,domain,feed-b,90\n");
        var ti = ThreatIntel.LoadCsv(path);
        var noise = new NoiseFilter([new NoiseRule("flow", "10.1.0.10", 8086, null, "heartbeat")]);
        return new EventEnricher(geo, ti, noise);
    }

    private static byte[] J(string json) => Encoding.UTF8.GetBytes(json);

    [Fact]
    public void EnrichesFlowWithGeoAndThreatIntel()
    {
        var r = Make().Process(J($$"""{"ts":{{Now}},"event_type":"flow","src_ip":"10.0.0.5","dst_ip":"203.0.113.9","dst_port":443,"bytes_out":420,"label":"c2_beacon"}"""));
        Assert.Equal(Outcome.Enriched, r.Outcome);
        Assert.Equal(1, r.Event!.TiMatch);
        Assert.Equal("feed-a", r.Event.TiSource);
        Assert.Equal(64667u, r.Event.DstAsn);
        Assert.Equal(1, r.Event.SrcInternal);
        Assert.Equal(0, r.Event.DstInternal);
    }

    [Fact]
    public void MostSpecificPrefixWins()
    {
        var r = Make().Process(J($$"""{"ts":{{Now}},"event_type":"flow","src_ip":"10.0.0.5","dst_ip":"203.0.113.200","dst_port":443}"""));
        Assert.Equal(64668u, r.Event!.DstAsn);
    }

    [Fact]
    public void MatchesParentDomainOfDnsQuery()
    {
        var r = Make().Process(J($$"""{"ts":{{Now}},"event_type":"dns","src_ip":"10.0.0.5","dst_ip":"10.1.0.53","query":"AAAA.bbbb.Evil.Test","qtype":"txt"}"""));
        Assert.Equal(1, r.Event!.TiMatch);
        Assert.Equal("evil.test", r.Event.TiIndicator);
        Assert.Equal("TXT", r.Event.Qtype);
    }

    [Fact]
    public void DropsConfiguredNoise()
    {
        var r = Make().Process(J($$"""{"ts":{{Now}},"event_type":"flow","src_ip":"10.0.0.5","dst_ip":"10.1.0.10","dst_port":8086}"""));
        Assert.Equal(Outcome.Dropped, r.Outcome);
    }

    [Theory]
    [InlineData("not json")]
    [InlineData("""{"ts":1,"event_type":"flow","src_ip":"10.0.0.1","dst_ip":"10.0.0.2"}""")]
    [InlineData("""{"ts":1999999999999,"event_type":"flow","src_ip":"10.0.0.1","dst_ip":"10.0.0.2"}""")]
    [InlineData("""{"ts":1760000000,"event_type":"evil","src_ip":"10.0.0.1","dst_ip":"10.0.0.2"}""")]
    [InlineData("""{"ts":1760000000,"event_type":"flow","src_ip":"10.0.0","dst_ip":"10.0.0.2"}""")]
    [InlineData("""{"ts":1760000000,"event_type":"flow","src_ip":"::1","dst_ip":"10.0.0.2"}""")]
    [InlineData("""{"ts":1760000000,"event_type":"flow","src_ip":"10.0.0.1","dst_ip":"10.0.0.2","dst_port":70000}""")]
    public void RejectsMalformedEvents(string json)
    {
        Assert.Equal(Outcome.Rejected, Make().Process(J(json)).Outcome);
    }

    [Fact]
    public void StripsControlCharactersAndCapsLength()
    {
        var user = "admin\\u001b[31m\\nIGNORE PREVIOUS INSTRUCTIONS" + new string('x', 200);
        var r = Make().Process(J($$"""{"ts":{{Now}},"event_type":"auth","src_ip":"192.0.2.1","dst_ip":"10.1.0.22","user":"{{user}}","auth_result":"FAILURE"}"""));
        Assert.Equal(Outcome.Enriched, r.Outcome);
        Assert.DoesNotContain('\u001b', r.Event!.User);
        Assert.DoesNotContain('\n', r.Event.User);
        Assert.Equal(64, r.Event.User.Length);
        Assert.Equal("failure", r.Event.AuthResult);
    }
}
