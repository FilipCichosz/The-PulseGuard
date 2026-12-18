using System.Diagnostics;
using System.Text;
using System.Text.Json;
using Confluent.Kafka;

namespace PulseGuard.Enricher;

public sealed class EnricherOptions
{
    public string Bootstrap { get; init; } = Env("KAFKA_BOOTSTRAP", "localhost:19092");
    public string InputTopic { get; init; } = Env("RAW_TOPIC", "raw-events");
    public string OutputTopic { get; init; } = Env("ENRICHED_TOPIC", "enriched-events");
    public string DeadLetterTopic { get; init; } = Env("DLQ_TOPIC", "raw-events-dlq");
    public string GroupId { get; init; } = Env("CONSUMER_GROUP", "pulseguard-enricher");
    public string DataDir { get; init; } = Env("DATA_DIR", "data");

    private static string Env(string k, string d) => Environment.GetEnvironmentVariable(k) is { Length: > 0 } v ? v : d;
}

/// <summary>Thread-safe counters exposed in Prometheus text format on /metrics.</summary>
public sealed class Metrics
{
    public long Consumed, Enriched, Dropped, Rejected, TiHits, ProduceErrors;
    public long ProcessingTicks;
    public DateTimeOffset LastPoll = DateTimeOffset.UtcNow;
    public volatile bool Assigned;

    public string Render()
    {
        var sb = new StringBuilder();
        void C(string name, long v, string help)
        {
            sb.Append("# HELP ").Append(name).Append(' ').AppendLine(help);
            sb.Append("# TYPE ").Append(name).AppendLine(" counter");
            sb.Append(name).Append(' ').Append(v).AppendLine();
        }
        C("pulseguard_enricher_consumed_total", Interlocked.Read(ref Consumed), "Raw events consumed");
        C("pulseguard_enricher_enriched_total", Interlocked.Read(ref Enriched), "Events enriched and forwarded");
        C("pulseguard_enricher_dropped_noise_total", Interlocked.Read(ref Dropped), "Events dropped by noise filters");
        C("pulseguard_enricher_rejected_total", Interlocked.Read(ref Rejected), "Malformed events sent to the DLQ");
        C("pulseguard_enricher_ti_hits_total", Interlocked.Read(ref TiHits), "Events matching threat intel");
        C("pulseguard_enricher_produce_errors_total", Interlocked.Read(ref ProduceErrors), "Failed deliveries");
        var secs = Interlocked.Read(ref ProcessingTicks) / (double)Stopwatch.Frequency;
        sb.AppendLine("# HELP pulseguard_enricher_processing_seconds_total Time spent parsing/enriching");
        sb.AppendLine("# TYPE pulseguard_enricher_processing_seconds_total counter");
        sb.Append("pulseguard_enricher_processing_seconds_total ")
          .AppendLine(secs.ToString("F6", System.Globalization.CultureInfo.InvariantCulture));
        return sb.ToString();
    }
}

public sealed class KafkaWorker(EventEnricher enricher, EnricherOptions opt, Metrics metrics, ILogger<KafkaWorker> log)
    : BackgroundService
{
    protected override Task ExecuteAsync(CancellationToken stop) =>
        Task.Factory.StartNew(() => Run(stop), stop, TaskCreationOptions.LongRunning, TaskScheduler.Default);

    private void Run(CancellationToken stop)
    {
        var consumerCfg = new ConsumerConfig
        {
            BootstrapServers = opt.Bootstrap,
            GroupId = opt.GroupId,
            AutoOffsetReset = AutoOffsetReset.Earliest,
            EnableAutoCommit = true,
            EnableAutoOffsetStore = false, // offsets are stored only after the output is handed to the producer
            PartitionAssignmentStrategy = PartitionAssignmentStrategy.CooperativeSticky,
            ClientId = $"enricher-{Environment.MachineName}",
        };
        var producerCfg = new ProducerConfig
        {
            BootstrapServers = opt.Bootstrap,
            Acks = Acks.All,
            EnableIdempotence = true,
            LingerMs = 10,
            BatchNumMessages = 10000,
            CompressionType = CompressionType.Lz4,
            ClientId = $"enricher-{Environment.MachineName}",
        };

        using var producer = new ProducerBuilder<byte[]?, byte[]>(producerCfg).Build();
        using var consumer = new ConsumerBuilder<byte[]?, byte[]>(consumerCfg)
            .SetPartitionsAssignedHandler((_, parts) => { metrics.Assigned = true; log.LogInformation("assigned {Parts}", string.Join(",", parts)); })
            .SetPartitionsLostHandler((_, _) => metrics.Assigned = false)
            .SetErrorHandler((_, e) => log.LogWarning("kafka: {Reason}", e.Reason))
            .Build();
        consumer.Subscribe(opt.InputTopic);
        log.LogInformation("consuming {In} -> {Out} (dlq {Dlq}) from {Bootstrap}", opt.InputTopic, opt.OutputTopic, opt.DeadLetterTopic, opt.Bootstrap);

        void OnDelivery(DeliveryReport<byte[]?, byte[]> r)
        {
            if (r.Error.IsError) { Interlocked.Increment(ref metrics.ProduceErrors); log.LogError("delivery failed: {Err}", r.Error.Reason); }
        }

        var lastLog = Stopwatch.StartNew();
        long lastCount = 0;
        try
        {
            while (!stop.IsCancellationRequested)
            {
                ConsumeResult<byte[]?, byte[]>? cr;
                try { cr = consumer.Consume(TimeSpan.FromMilliseconds(200)); }
                catch (ConsumeException e) { log.LogWarning("consume: {Reason}", e.Error.Reason); continue; }
                metrics.LastPoll = DateTimeOffset.UtcNow;
                if (cr?.Message is null) continue;

                Interlocked.Increment(ref metrics.Consumed);
                var t0 = Stopwatch.GetTimestamp();
                var res = enricher.Process(cr.Message.Value);
                switch (res.Outcome)
                {
                    case Outcome.Enriched:
                        Interlocked.Increment(ref metrics.Enriched);
                        if (res.Event!.TiMatch == 1) Interlocked.Increment(ref metrics.TiHits);
                        Produce(producer, opt.OutputTopic, new Message<byte[]?, byte[]>
                        {
                            Key = cr.Message.Key,
                            Value = JsonSerializer.SerializeToUtf8Bytes(res.Event, EventEnricher.JsonOptions),
                        }, OnDelivery);
                        break;
                    case Outcome.Dropped:
                        Interlocked.Increment(ref metrics.Dropped);
                        break;
                    case Outcome.Rejected:
                        Interlocked.Increment(ref metrics.Rejected);
                        Produce(producer, opt.DeadLetterTopic, new Message<byte[]?, byte[]>
                        {
                            Key = cr.Message.Key,
                            Value = cr.Message.Value,
                            Headers = new Headers { { "error", Encoding.UTF8.GetBytes(res.Reason ?? "invalid") } },
                        }, OnDelivery);
                        break;
                }
                Interlocked.Add(ref metrics.ProcessingTicks, Stopwatch.GetTimestamp() - t0);
                consumer.StoreOffset(cr);

                if (lastLog.Elapsed > TimeSpan.FromSeconds(30))
                {
                    var n = Interlocked.Read(ref metrics.Consumed);
                    log.LogInformation("throughput {Eps:N0} events/s (consumed {Total:N0}, dropped {Dropped:N0}, dlq {Dlq:N0}, ti {Ti:N0})",
                        (n - lastCount) / lastLog.Elapsed.TotalSeconds, n, metrics.Dropped, metrics.Rejected, metrics.TiHits);
                    lastCount = n;
                    lastLog.Restart();
                }
            }
        }
        finally
        {
            producer.Flush(TimeSpan.FromSeconds(10));
            consumer.Close();
        }
    }

    private static void Produce(IProducer<byte[]?, byte[]> p, string topic, Message<byte[]?, byte[]> m,
        Action<DeliveryReport<byte[]?, byte[]>> onDelivery)
    {
        while (true)
        {
            try { p.Produce(topic, m, onDelivery); return; }
            catch (ProduceException<byte[]?, byte[]> e) when (e.Error.Code == ErrorCode.Local_QueueFull) { p.Poll(TimeSpan.FromMilliseconds(50)); }
        }
    }
}
