-- ==============================================================================
-- SentinalX — ClickHouse Columnar Telemetry & XDR Analytics Schema
-- Designed for millions of endpoint eBPF / Minifilter / ESF / MCP events/min
-- ==============================================================================

CREATE DATABASE IF NOT EXISTS sentinalx_telemetry;

CREATE TABLE IF NOT EXISTS sentinalx_telemetry.endpoint_events (
  event_time      DateTime64(3, 'UTC') DEFAULT now64(3),
  org_id          LowCardinality(String),
  device_id       String,
  hostname        String,
  os_type         LowCardinality(String),
  sensor_layer    LowCardinality(String),  -- LINUX_EBPF_LSM | MACOS_ESF | WIN_MINIFILTER | WFP | YARA_X | RUST_RANSOMWARE_GUARD
  event_type      LowCardinality(String),
  severity        LowCardinality(String),
  action_taken    LowCardinality(String),
  process_name    String,
  pid             Int32 DEFAULT 0,
  target_path     String,
  sha256          String DEFAULT '',
  entropy_score   Float32 DEFAULT 0.0,
  rule_name       String DEFAULT '',
  mtls_verified   UInt8 DEFAULT 0,
  latency_ms      Float32 DEFAULT 0.0
)
ENGINE = MergeTree()
PARTITION BY toYYYYMM(event_time)
ORDER BY (org_id, sensor_layer, severity, event_time)
TTL toDateTime(event_time) + INTERVAL 365 DAY
SETTINGS index_granularity = 8192;

CREATE TABLE IF NOT EXISTS sentinalx_telemetry.action_firewall_events (
  event_time       DateTime64(3, 'UTC') DEFAULT now64(3),
  org_id           LowCardinality(String),
  actor_type       LowCardinality(String), -- AI_AGENT | HUMAN | SCRIPT | APP
  actor_id         String,
  channel          LowCardinality(String), -- MCP_PROXY | API_GATEWAY | BROWSER_EXTENSION | ASSISTANT_X
  action_type      LowCardinality(String),
  destination      String,
  data_sensitivity LowCardinality(String),
  decision         LowCardinality(String), -- ALLOW | DENY | RESTRICT | REQUIRE_APPROVAL
  policy_id        String,
  latency_ms       Float32
)
ENGINE = MergeTree()
PARTITION BY toYYYYMM(event_time)
ORDER BY (org_id, decision, actor_type, event_time)
TTL toDateTime(event_time) + INTERVAL 365 DAY;

-- Real-time Materialized View for Sub-Second SOC Dashboards & Canary Crash-Rate Gates
CREATE MATERIALIZED VIEW IF NOT EXISTS sentinalx_telemetry.hourly_org_posture_mv
ENGINE = SummingMergeTree()
PARTITION BY toYYYYMM(hour)
ORDER BY (org_id, sensor_layer, severity, hour)
AS SELECT
  toStartOfHour(event_time) AS hour,
  org_id,
  sensor_layer,
  severity,
  count() AS event_count,
  countIf(action_taken IN ('BLOCKED', 'KILLED_PID', 'QUARANTINED')) AS prevented_count
FROM sentinalx_telemetry.endpoint_events
GROUP BY hour, org_id, sensor_layer, severity;
