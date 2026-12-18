-- PulseGuard analytical store. Executed once by the ClickHouse container on first start.
CREATE DATABASE IF NOT EXISTS pulseguard;

-- 1) Kafka engine table: ClickHouse itself consumes the enriched topic (no sink service to run).
CREATE TABLE IF NOT EXISTS pulseguard.events_queue
(
    ts            DateTime64(3, 'UTC'),
    ingest_ts     DateTime64(3, 'UTC'),
    event_type    String,
    src_ip        IPv4,
    dst_ip        IPv4,
    dst_port      UInt16,
    proto         String,
    bytes_out     UInt64,
    bytes_in      UInt64,
    duration_ms   UInt32,
    query         String,
    qtype         String,
    rcode         String,
    user          String,
    auth_result   String,
    auth_method   String,
    src_internal  UInt8,
    dst_internal  UInt8,
    src_country   String,
    dst_country   String,
    dst_asn       UInt32,
    dst_as_org    String,
    ti_match      UInt8,
    ti_indicator  String,
    ti_source     String,
    label         String,
    attack_id     String
)
ENGINE = Kafka
SETTINGS kafka_broker_list = 'redpanda:9092',
         kafka_topic_list = 'enriched-events',
         kafka_group_name = 'clickhouse-sink',
         kafka_format = 'JSONEachRow',
         kafka_num_consumers = 1,
         kafka_max_block_size = 65536,
         kafka_skip_broken_messages = 1000;

-- 2) Columnar storage, partitioned by day, ordered for time-range scans, auto-expiring.
CREATE TABLE IF NOT EXISTS pulseguard.events
(
    ts            DateTime64(3, 'UTC') CODEC(Delta, ZSTD(1)),
    ingest_ts     DateTime64(3, 'UTC') CODEC(Delta, ZSTD(1)),
    event_type    LowCardinality(String),
    src_ip        IPv4,
    dst_ip        IPv4,
    dst_port      UInt16,
    proto         LowCardinality(String),
    bytes_out     UInt64 CODEC(T64, ZSTD(1)),
    bytes_in      UInt64 CODEC(T64, ZSTD(1)),
    duration_ms   UInt32,
    query         String CODEC(ZSTD(3)),
    qtype         LowCardinality(String),
    rcode         LowCardinality(String),
    user          LowCardinality(String),
    auth_result   LowCardinality(String),
    auth_method   LowCardinality(String),
    src_internal  UInt8,
    dst_internal  UInt8,
    src_country   LowCardinality(String),
    dst_country   LowCardinality(String),
    dst_asn       UInt32,
    dst_as_org    LowCardinality(String),
    ti_match      UInt8,
    ti_indicator  String,
    ti_source     LowCardinality(String),
    label         LowCardinality(String) COMMENT 'simulator ground truth - evaluation only, never read by detectors',
    attack_id     String COMMENT 'simulator ground truth - evaluation only, never read by detectors'
)
ENGINE = MergeTree
PARTITION BY toYYYYMMDD(ts)
ORDER BY (event_type, ts, src_ip)
TTL toDateTime(ts) + INTERVAL 3 DAY;

CREATE MATERIALIZED VIEW IF NOT EXISTS pulseguard.events_mv TO pulseguard.events AS
SELECT * FROM pulseguard.events_queue;

-- 3) Pre-aggregated per-minute rollup for dashboards (no scans of raw events).
CREATE TABLE IF NOT EXISTS pulseguard.events_per_minute
(
    minute      DateTime('UTC'),
    event_type  LowCardinality(String),
    events      UInt64,
    bytes_out   UInt64,
    ti_hits     UInt64
)
ENGINE = SummingMergeTree
ORDER BY (minute, event_type)
TTL minute + INTERVAL 7 DAY;

CREATE MATERIALIZED VIEW IF NOT EXISTS pulseguard.events_per_minute_mv TO pulseguard.events_per_minute AS
SELECT toStartOfMinute(ts) AS minute, event_type, count() AS events, sum(bytes_out) AS bytes_out,
       sum(ti_match) AS ti_hits
FROM pulseguard.events
GROUP BY minute, event_type;

-- 4) Alerts written by the detector.
CREATE TABLE IF NOT EXISTS pulseguard.alerts
(
    alert_id        String,
    created_at      DateTime64(3, 'UTC') DEFAULT now64(3),
    window_start    DateTime64(3, 'UTC'),
    window_end      DateTime64(3, 'UTC'),
    entity          String,
    technique_id    LowCardinality(String),
    technique_name  LowCardinality(String),
    tactic          LowCardinality(String),
    detector        LowCardinality(String),
    severity        LowCardinality(String),
    score           Float32,
    anomaly_score   Float32,
    summary         String,
    evidence        String,
    top_features    String,
    ti_match        UInt8
)
ENGINE = ReplacingMergeTree(created_at)
ORDER BY (alert_id)
TTL toDateTime(created_at) + INTERVAL 30 DAY;
