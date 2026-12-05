# SentinalX — Enterprise Scale Backend Migration Guide (500 → 100,000+ Endpoints)

## Scaling Tiers

| Fleet Size | Recommended Stack | Deployment |
|---|---|---|
| **1 – 500 Licenses** *(Launch / SMB)* | Single Node.js App + SQLite WASM (`sentinalx.sqlite`) | Hostinger Node.js Web Hosting or single Hostinger KVM VPS (`docker-compose.yml`) |
| **500 – 10,000 Licenses** *(Growth)* | 2–4 Stateless Node.js API Replicas + **PostgreSQL 16 (RLS)** + **Redis 7** + **ClickHouse** | `infra/enterprise-scale/docker-compose.enterprise.yml` on dedicated VPS / AWS / GCP |
| **10,000 – 100,000+ Licenses** *(Enterprise)* | Kubernetes Multi-Region + Managed RDS/CloudSQL PostgreSQL + ClickHouse Cloud + AWS/GCP KMS HSM | Terraform / Helm + SOC 2 Type II + ISO 27001 |

## Key Components Included
1. **PostgreSQL 16 Multi-Tenant RLS** (`postgres/001_sentinalx_enterprise.sql`): Enforces database-level tenant isolation (`app.current_org_id`) so even a bug in application SQL cannot leak cross-tenant rows.
2. **ClickHouse High-Throughput Telemetry Sink** (`clickhouse/001_telemetry_analytics.sql` + `server/infra/scaleAdapters.js`): Offloads millions of eBPF LSM, macOS ESF, Windows Minifilter, and MCP Action Firewall events per minute into compressed columnar `MergeTree` partitions with 365-day TTL and real-time materialized views.
3. **Redis 7 Event Bus & Distributed Rate Limiting**: Coordinates rate limits, live SSE notifications, and mTLS revocation lists across stateless API replicas.
4. **Cloud KMS / HSM Envelope Encryption** (`KMS_PROVIDER=AWS_KMS|GCP_KMS|AZURE_KEYVAULT|LOCAL_VAULT`): Manages root KEK rotation and per-tenant AES-256-GCM DEK rotation via `POST /api/enterprise/kms/rotate-dek` with SHA-256 tamper-evident audit logging.
5. **Staged Ring Rollouts** (`/api/enterprise/rings`): Gates every driver, YARA-X rule pack, and policy update across **Ring 0 (Canary 1%) → Ring 1 (Pilot 5%) → Ring 2 (GA 94%)** with Ed25519 signatures and 1-click instant rollback.
