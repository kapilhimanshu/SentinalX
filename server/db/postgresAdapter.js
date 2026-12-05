import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { config } from '../config.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

let pgPool = null;
let pgStatus = { connected: false, mode: 'DISABLED', lastError: null, rlsEnabled: false };

/**
 * Converts SQLite-style `?` positional parameters to PostgreSQL `$1, $2, ...`.
 */
export function convertPlaceholdersToPg(sql) {
  let idx = 0;
  return sql.replace(/\?/g, () => `$${++idx}`);
}

/**
 * Initialize live PostgreSQL 16 connection pool & apply multi-tenant RLS schema when `DATABASE_URL` is configured.
 */
export async function initPostgresPool() {
  const url = config.enterprise.databaseUrl;
  if (!url) {
    pgStatus = { connected: false, mode: 'SQLITE_WASM_DEFAULT', lastError: null, rlsEnabled: false };
    return null;
  }

  try {
    const { Pool } = await import('pg');
    pgPool = new Pool({
      connectionString: url,
      max: Number(process.env.PG_POOL_MAX || 20),
      idleTimeoutMillis: 30_000,
      connectionTimeoutMillis: 5_000,
      ssl: process.env.PG_SSL === 'true' ? { rejectUnauthorized: false } : undefined,
    });

    await pgPool.query('SELECT 1');

    // Apply idempotent PostgreSQL 16 Multi-Tenant RLS schema on first boot
    const migrationPath = path.resolve(__dirname, '../../infra/enterprise-scale/postgres/001_sentinalx_enterprise.sql');
    if (fs.existsSync(migrationPath)) {
      const ddl = fs.readFileSync(migrationPath, 'utf8');
      try {
        await pgPool.query(ddl);
      } catch (ddlErr) {
        // Ignore duplicate policy creation errors on subsequent restarts
        if (!/already exists/i.test(ddlErr.message)) {
          console.warn('[SentinalX PG] Schema notice:', ddlErr.message);
        }
      }
    }

    pgStatus = { connected: true, mode: 'POSTGRESQL_16_RLS_LIVE', lastError: null, rlsEnabled: true };
    console.log('[SentinalX PG] Connected to PostgreSQL 16 with Multi-Tenant RLS enabled.');
    return pgPool;
  } catch (err) {
    pgStatus = { connected: false, mode: 'POSTGRESQL_FALLBACK_SQLITE', lastError: err.message, rlsEnabled: false };
    console.warn('[SentinalX PG] Could not connect to PostgreSQL, falling back cleanly to SQLite WASM:', err.message);
    return null;
  }
}

/**
 * Execute a callback inside a PostgreSQL transaction bound to a single tenant via Row-Level Security (`app.current_org_id`).
 */
export async function withTenantRls(orgId, fn) {
  if (!pgPool) throw new Error('PostgreSQL pool is not active');
  const client = await pgPool.connect();
  try {
    await client.query('BEGIN');
    await client.query(`SELECT set_config('app.current_org_id', $1, true)`, [orgId]);
    const result = await fn(client);
    await client.query('COMMIT');
    return result;
  } catch (err) {
    await client.query('ROLLBACK');
    throw err;
  } finally {
    client.release();
  }
}

/**
 * Mirror high-value transactional records (e.g., Audit Chain blocks / Device state) to PostgreSQL when live.
 */
export async function mirrorAuditToPostgres(entry) {
  if (!pgPool || !pgStatus.connected) return false;
  try {
    await withTenantRls(entry.orgId, async (client) => {
      await client.query(
        `INSERT INTO audit_logs (id, org_id, seq, actor_type, actor_id, category, action, target, outcome, severity, metadata_json, prev_hash, entry_hash, created_at)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11::jsonb,$12,$13,$14)
         ON CONFLICT (org_id, seq) DO NOTHING`,
        [
          entry.id, entry.orgId, entry.seq, entry.actorType, entry.actorId, entry.category,
          entry.action, entry.target, entry.outcome, entry.severity, JSON.stringify(entry.metadata || {}),
          entry.prevHash, entry.entryHash, entry.createdAt,
        ]
      );
    });
    return true;
  } catch {
    return false;
  }
}

export async function pingPostgres() {
  if (!pgPool) return pgStatus;
  try {
    const t0 = Date.now();
    await pgPool.query('SELECT 1');
    return { ...pgStatus, latencyMs: Date.now() - t0 };
  } catch (err) {
    return { ...pgStatus, connected: false, lastError: err.message };
  }
}

export function getPostgresStatus() {
  return pgStatus;
}
