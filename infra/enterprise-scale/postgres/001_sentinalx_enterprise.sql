-- ==============================================================================
-- SentinalX — Production PostgreSQL 16 Multi-Tenant Schema with RLS
-- Guarantees hard database-enforced tenant isolation (`SET app.current_org_id`)
-- ==============================================================================

CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE TABLE IF NOT EXISTS organizations (
  id                  TEXT PRIMARY KEY,
  name                TEXT NOT NULL,
  domain              TEXT NOT NULL,
  purchased_licenses  INTEGER NOT NULL DEFAULT 1,
  used_licenses       INTEGER NOT NULL DEFAULT 1,
  billing_status      TEXT NOT NULL DEFAULT 'ACTIVE',
  plan_note           TEXT NOT NULL DEFAULT 'Flat $2.00 USD / license — No bar, No volume discounts',
  kms_key_arn         TEXT,
  created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS users (
  id                   TEXT PRIMARY KEY,
  org_id               TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  email                TEXT NOT NULL UNIQUE,
  full_name            TEXT NOT NULL,
  role                 TEXT NOT NULL DEFAULT 'USER',
  password_hash        TEXT NOT NULL,
  mfa_enabled          BOOLEAN NOT NULL DEFAULT FALSE,
  mfa_secret_enc       TEXT,
  profile_mode         TEXT NOT NULL DEFAULT 'WORK',
  privacy_consent_json JSONB NOT NULL DEFAULT '{}'::jsonb,
  status               TEXT NOT NULL DEFAULT 'ACTIVE',
  license_assigned     BOOLEAN NOT NULL DEFAULT TRUE,
  must_change_password BOOLEAN NOT NULL DEFAULT FALSE,
  invited_by           TEXT,
  last_login           TIMESTAMPTZ,
  created_at           TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS devices (
  id                TEXT PRIMARY KEY,
  org_id            TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  hostname          TEXT NOT NULL,
  os_type           TEXT NOT NULL,
  os_version        TEXT NOT NULL,
  owner_email       TEXT NOT NULL,
  status            TEXT NOT NULL DEFAULT 'PROTECTED',
  isolated          BOOLEAN NOT NULL DEFAULT FALSE,
  trust_score       INTEGER NOT NULL DEFAULT 95,
  av_status         TEXT NOT NULL DEFAULT 'ACTIVE',
  edr_version       TEXT NOT NULL,
  disk_encrypted    BOOLEAN NOT NULL DEFAULT TRUE,
  firewall_enabled  BOOLEAN NOT NULL DEFAULT TRUE,
  mtls_fingerprint  TEXT,
  release_ring      TEXT NOT NULL DEFAULT 'RING_2_GA',
  pending_patches   INTEGER NOT NULL DEFAULT 0,
  critical_cves     INTEGER NOT NULL DEFAULT 0,
  idle_cpu_pct      REAL NOT NULL DEFAULT 0.9,
  quarantined_items INTEGER NOT NULL DEFAULT 0,
  ip_address        INET,
  last_seen         TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS ai_agents (
  id                   TEXT PRIMARY KEY,
  org_id               TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  name                 TEXT NOT NULL,
  owner_email          TEXT NOT NULL,
  environment          TEXT NOT NULL,
  runtime              TEXT NOT NULL,
  approved             BOOLEAN NOT NULL DEFAULT TRUE,
  status               TEXT NOT NULL DEFAULT 'ACTIVE',
  sandboxed            BOOLEAN NOT NULL DEFAULT FALSE,
  approved_model       TEXT NOT NULL,
  task_scope           TEXT NOT NULL,
  permissions_json     JSONB NOT NULL DEFAULT '[]'::jsonb,
  passport_id          TEXT,
  passport_claims_json JSONB,
  passport_signature   TEXT,
  passport_revoked     BOOLEAN NOT NULL DEFAULT FALSE,
  passport_expires_at  TIMESTAMPTZ,
  last_activity        TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS audit_logs (
  id            TEXT PRIMARY KEY,
  org_id        TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  seq           BIGINT NOT NULL,
  actor_type    TEXT NOT NULL,
  actor_id      TEXT NOT NULL,
  category      TEXT NOT NULL,
  action        TEXT NOT NULL,
  target        TEXT NOT NULL,
  outcome       TEXT NOT NULL,
  severity      TEXT NOT NULL,
  metadata_json JSONB NOT NULL DEFAULT '{}'::jsonb,
  prev_hash     CHAR(64) NOT NULL,
  entry_hash    CHAR(64) NOT NULL,
  created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  UNIQUE (org_id, seq)
);

-- High-speed operational indexes
CREATE INDEX IF NOT EXISTS idx_pg_users_org ON users(org_id);
CREATE INDEX IF NOT EXISTS idx_pg_devices_org_ring ON devices(org_id, release_ring);
CREATE INDEX IF NOT EXISTS idx_pg_agents_org ON ai_agents(org_id);
CREATE INDEX IF NOT EXISTS idx_pg_audit_org_seq ON audit_logs(org_id, seq DESC);
CREATE INDEX IF NOT EXISTS idx_pg_audit_meta_gin ON audit_logs USING GIN (metadata_json);

-- Hard Multi-Tenant Row-Level Security (RLS)
ALTER TABLE users ENABLE ROW LEVEL SECURITY;
ALTER TABLE devices ENABLE ROW LEVEL SECURITY;
ALTER TABLE ai_agents ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_logs ENABLE ROW LEVEL SECURITY;

CREATE POLICY tenant_isolation_users ON users
  USING (org_id = current_setting('app.current_org_id', true));

CREATE POLICY tenant_isolation_devices ON devices
  USING (org_id = current_setting('app.current_org_id', true));

CREATE POLICY tenant_isolation_agents ON ai_agents
  USING (org_id = current_setting('app.current_org_id', true));

CREATE POLICY tenant_isolation_audit ON audit_logs
  USING (org_id = current_setting('app.current_org_id', true));
