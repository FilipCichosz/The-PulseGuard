using PulseGuard.Enricher;

var builder = WebApplication.CreateSlimBuilder(args);
builder.WebHost.UseUrls(Environment.GetEnvironmentVariable("HTTP_URLS") ?? "http://0.0.0.0:8080");
builder.Logging.AddSimpleConsole(o => { o.SingleLine = true; o.TimestampFormat = "yyyy-MM-ddTHH:mm:ss "; });
builder.Logging.AddFilter("Microsoft.AspNetCore", LogLevel.Warning);

var opt = new EnricherOptions();
var geo = IpRangeTable.LoadCsv(Path.Combine(opt.DataDir, "geoip.csv"));
var ti = ThreatIntel.LoadCsv(Path.Combine(opt.DataDir, "threat_intel.csv"));
var noise = NoiseFilter.LoadJson(Path.Combine(opt.DataDir, "noise_filters.json"));

builder.Services.AddSingleton(opt);
builder.Services.AddSingleton(new EventEnricher(geo, ti, noise));
builder.Services.AddSingleton<Metrics>();
builder.Services.AddHostedService<KafkaWorker>();

var app = builder.Build();
app.Logger.LogInformation("loaded {Ti} threat-intel indicators", ti.Count);

var metrics = app.Services.GetRequiredService<Metrics>();
app.MapGet("/healthz", () =>
    DateTimeOffset.UtcNow - metrics.LastPoll < TimeSpan.FromSeconds(30) ? Results.Ok("ok") : Results.StatusCode(503));
app.MapGet("/readyz", () => metrics.Assigned ? Results.Ok("ready") : Results.StatusCode(503));
app.MapGet("/metrics", () => Results.Text(metrics.Render(), "text/plain; version=0.0.4"));

app.Run();
