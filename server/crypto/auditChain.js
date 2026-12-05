import { sha256, randomId } from './vault.js';
import { mirrorAuditToPostgres } from '../db/postgresAdapter.js';

// Privacy-first redaction patterns: NEVER retain passwords, OTPs, bearer tokens, or private card numbers in audit logs.
const SENSITIVE_PATTERNS = [
  { name: 'OTP', regex: /\b(?:otp|one[- ]?time[- ]?password|verification code|passcode)[\s:=#-]*(\d{4,8})\b/gi, replacement: '[REDACTED_OTP]' },
  { name: 'PASSWORD', regex: /\b(?:password|passwd|pwd|secret|pin)[\s:=#-]*([^\s,;]{4,64})/gi, replacement: '[REDACTED_SECRET]' },
  { name: 'CREDIT_CARD', regex: /\b(?:\d[ -]*?){13,16}\b/g, replacement: '[REDACTED_CARD]' },
  { name: 'API_KEY', regex: /\b(?:sk-[a-zA-Z0-9]{16,}|rzp_(?:live|test)_[a-zA-Z0-9]{10,}|AIza[0-9A-Za-z\-_]{25,}|ghp_[a-zA-Z0-9]{20,})\b/g, replacement: '[REDACTED_API_KEY]' },
  { name: 'BEARER', regex: /Bearer\s+[A-Za-z0-9\-._~+/]+=*/gi, replacement: 'Bearer [REDACTED_TOKEN]' },
];

export function scrubPrivateContent(input) {
  if (input === null || input === undefined) return input;
  if (typeof input === 'string') {
    let out = input;
    for (const p of SENSITIVE_PATTERNS) {
      out = out.replace(p.regex, p.replacement);
    }
    return out;
  }
  if (Array.isArray(input)) {
    return input.map(scrubPrivateContent);
  }
  if (typeof input === 'object') {
    const clean = {};
    for (const [k, v] of Object.entries(input)) {
      if (/password|otp|secret|token|privatekey|cvv/i.test(k)) {
        clean[k] = '[REDACTED_FIELD]';
      } else {
        clean[k] = scrubPrivateContent(v);
      }
    }
    return clean;
  }
  return input;
}

/**
 * Append a tamper-evident SHA-256 hash-chained audit entry.
 */
export function appendAuditLog(db, {
  orgId,
  actorType = 'USER',
  actorId = 'system',
  category = 'SECURITY',
  action,
  target = '',
  outcome = 'SUCCESS',
  severity = 'INFO',
  metadata = {},
}) {
  const safeMeta = scrubPrivateContent(metadata);
  const metaJson = JSON.stringify(safeMeta);
  const last = db.get(
    'SELECT seq, entry_hash FROM audit_logs WHERE org_id = ? ORDER BY seq DESC LIMIT 1',
    [orgId]
  );

  const seq = last ? Number(last.seq) + 1 : 1;
  const prevHash = last ? last.entry_hash : '0'.repeat(64);
  const id = randomId('aud');
  const createdAt = new Date().toISOString();

  const canonical = `${prevHash}|${seq}|${createdAt}|${orgId}|${actorType}|${actorId}|${category}|${action}|${target}|${outcome}|${severity}|${metaJson}`;
  const entryHash = sha256(canonical);

  db.run(
    `INSERT INTO audit_logs (id, org_id, seq, actor_type, actor_id, category, action, target, outcome, severity, metadata_json, prev_hash, entry_hash, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    [id, orgId, seq, actorType, actorId, category, action, target, outcome, severity, metaJson, prevHash, entryHash, createdAt]
  );

  // Non-blocking PostgreSQL 16 RLS mirror when DATABASE_URL is connected
  mirrorAuditToPostgres({
    id, orgId, seq, actorType, actorId, category, action, target, outcome, severity,
    metadata: safeMeta, prevHash, entryHash, createdAt,
  }).catch(() => {});

  return { id, seq, prevHash, entryHash, createdAt };
}

/**
 * Cryptographically verify the entire SHA-256 audit hash chain for an organization.
 */
export function verifyAuditChain(db, orgId) {
  const rows = db.all(
    'SELECT * FROM audit_logs WHERE org_id = ? ORDER BY seq ASC',
    [orgId]
  );

  let expectedPrev = '0'.repeat(64);
  let verifiedCount = 0;
  const brokenLinks = [];

  for (const row of rows) {
    const canonical = `${row.prev_hash}|${row.seq}|${row.created_at}|${row.org_id}|${row.actor_type}|${row.actor_id}|${row.category}|${row.action}|${row.target}|${row.outcome}|${row.severity}|${row.metadata_json}`;
    const recomputed = sha256(canonical);

    if (row.prev_hash !== expectedPrev || recomputed !== row.entry_hash) {
      brokenLinks.push({
        seq: row.seq,
        id: row.id,
        reason: row.prev_hash !== expectedPrev ? 'BROKEN_PREV_HASH' : 'PAYLOAD_HASH_MISMATCH',
      });
    } else {
      verifiedCount++;
    }
    expectedPrev = row.entry_hash;
  }

  return {
    intact: brokenLinks.length === 0,
    totalEntries: rows.length,
    verifiedCount,
    headHash: rows.length ? rows[rows.length - 1].entry_hash : null,
    brokenLinks,
    verifiedAt: new Date().toISOString(),
  };
}
