import { Router } from 'express';
import { getDb } from '../db/database.js';
import { requireAuth, requireRole } from '../middleware/auth.js';
import { signAgentPolicyBundle } from '../crypto/passport.js';
import { appendAuditLog } from '../crypto/auditChain.js';
import { fireSecurityTrigger } from '../engines/notificationEngine.js';
import { getEnterpriseScaleStatus, rotateEnvelopeDek } from '../infra/scaleAdapters.js';
import { buildSoc2AndMitreReport } from '../engines/complianceEngine.js';

const router = Router();
router.use(requireAuth);
router.use(requireRole('SUPER_ADMIN', 'OWNER', 'SECURITY_ADMIN', 'ANALYST'));

function ensureDefaultRings(db, orgId) {
  const existing = db.all('SELECT * FROM release_rings WHERE org_id = ? ORDER BY ring_order ASC', [orgId]);
  if (existing.length > 0) return existing;

  const now = new Date().toISOString();
  const defaults = [
    ['ring_0', 0, 'Ring 0 — Canary Lab', 1, '3.0.1-canary', '3.0.0-stable', 'SOAKING', 0.0, 24],
    ['ring_1', 1, 'Ring 1 — Early Adopters', 5, '3.0.0-stable', '2.9.4-stable', 'HEALTHY', 0.0, 24],
    ['ring_2', 2, 'Ring 2 — General Availability', 94, '3.0.0-stable', '2.9.4-stable', 'HEALTHY', 0.0, 0],
  ];
  for (const r of defaults) {
    db.run(
      `INSERT INTO release_rings (id, org_id, ring_order, name, fleet_pct, active_version, previous_version, status, crash_rate_pct, soak_hours_required, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [`${r[0]}_${orgId.slice(-6)}`, orgId, r[1], r[2], r[3], r[4], r[5], r[6], r[7], r[8], now]
    );
  }
  return db.all('SELECT * FROM release_rings WHERE org_id = ? ORDER BY ring_order ASC', [orgId]);
}

router.get('/status', async (req, res) => {
  const db = getDb();
  const rings = ensureDefaultRings(db, req.orgId);
  const scale = await getEnterpriseScaleStatus();
  res.json({
    phase3: {
      windowsMinifilter: 'native-agent/windows-minifilter/driver/sentinalx_minifilter.c (Altitude 328910, BSOD-safe __try/__except + SafeBypass)',
      windowsWfpIsolation: 'native-agent/windows-minifilter/driver/sentinalx_wfp.c (ALE_AUTH_CONNECT_V4)',
      etwTiConsumer: 'native-agent/windows-minifilter/usermode/etw_ti_consumer.cpp',
      rings,
    },
    phase4: scale,
  });
});

// Live Ed25519-Signed SOC 2 Type II + MITRE ATT&CK / AV-TEST Auditor Evidence Bundle
router.get('/compliance/soc2-evidence', (req, res) => {
  const db = getDb();
  ensureDefaultRings(db, req.orgId);
  const report = buildSoc2AndMitreReport(db, req.orgId);
  res.json(report);
});

// Promote a Staged Ring release to the next Ring (with Ed25519 cryptographic signature & crash-rate gate)
router.post('/rings/:id/promote', requireRole('SUPER_ADMIN', 'OWNER', 'SECURITY_ADMIN'), (req, res) => {
  const db = getDb();
  const rings = ensureDefaultRings(db, req.orgId);
  const current = rings.find((r) => r.id === req.params.id);
  if (!current) return res.status(404).json({ error: 'Release ring not found' });

  if (Number(current.crash_rate_pct) > 0.1) {
    return res.status(409).json({
      error: `Auto-Halt Gate Triggered: ${current.name} crash rate (${current.crash_rate_pct}%) exceeds 0.1% maximum safe threshold. Rollback required before promotion.`,
    });
  }

  const nextRing = rings.find((r) => Number(r.ring_order) === Number(current.ring_order) + 1);
  if (!nextRing) {
    return res.status(400).json({ error: 'Ring 2 (GA) is already the final production ring.' });
  }

  const now = new Date().toISOString();
  const signedBundle = signAgentPolicyBundle({
    orgId: req.orgId,
    ringId: nextRing.id,
    promotedVersion: current.active_version,
    fromRing: current.name,
    toRing: nextRing.name,
    promotedBy: req.user.email,
    issuedAt: now,
  });

  db.run('UPDATE release_rings SET status = "HEALTHY", updated_at = ? WHERE id = ?', [now, current.id]);
  db.run(
    'UPDATE release_rings SET previous_version = active_version, active_version = ?, status = "SOAKING", ed25519_sig = ?, updated_at = ? WHERE id = ?',
    [current.active_version, signedBundle.signature, now, nextRing.id]
  );

  appendAuditLog(db, {
    orgId: req.orgId,
    actorType: req.user.role,
    actorId: req.user.email,
    category: 'PHASE3_RING_ROLLOUT',
    action: 'RING_PROMOTED_SIGNED',
    target: `${current.name} -> ${nextRing.name} (${current.active_version})`,
    outcome: 'PROMOTED',
    severity: 'INFO',
    metadata: { signaturePrefix: signedBundle.signature.slice(0, 24), keyId: signedBundle.keyId },
  });

  res.json({
    promoted: true,
    version: current.active_version,
    targetRing: db.get('SELECT * FROM release_rings WHERE id = ?', [nextRing.id]),
    signedBundle: { algorithm: signedBundle.algorithm, keyId: signedBundle.keyId, signaturePrefix: signedBundle.signature.slice(0, 24) },
  });
});

// Emergency Halt & Instant Rollback for any Ring
router.post('/rings/:id/rollback', requireRole('SUPER_ADMIN', 'OWNER', 'SECURITY_ADMIN'), (req, res) => {
  const db = getDb();
  const ring = db.get('SELECT * FROM release_rings WHERE id = ? AND org_id = ?', [req.params.id, req.orgId]);
  if (!ring) return res.status(404).json({ error: 'Release ring not found' });

  const now = new Date().toISOString();
  const rolledBackFrom = ring.active_version;
  const restoredVersion = ring.previous_version;

  db.run(
    'UPDATE release_rings SET active_version = ?, status = "ROLLED_BACK_HALTED", updated_at = ? WHERE id = ?',
    [restoredVersion, now, ring.id]
  );

  fireSecurityTrigger(db, {
    orgId: req.orgId,
    eventType: 'DEVICE_AT_RISK',
    severity: 'HIGH',
    title: `Emergency Staged-Ring Rollback: ${ring.name} (${rolledBackFrom} -> ${restoredVersion})`,
    message: `${req.user.email} triggered instant fleet rollback on ${ring.name}, reverting to verified version ${restoredVersion} and halting further rollouts.`,
    adminSteps: [
      `Confirm endpoints in ${ring.name} have synced back to ${restoredVersion} over mTLS.`,
      'Inspect Canary HLK/Driver Verifier logs before unhalting the channel.',
    ],
  });

  appendAuditLog(db, {
    orgId: req.orgId,
    actorType: req.user.role,
    actorId: req.user.email,
    category: 'PHASE3_RING_ROLLOUT',
    action: 'EMERGENCY_RING_ROLLBACK',
    target: `${ring.name}: ${rolledBackFrom} -> ${restoredVersion}`,
    outcome: 'ROLLED_BACK',
    severity: 'HIGH',
  });

  res.json({
    rolledBack: true,
    fromVersion: rolledBackFrom,
    restoredVersion,
    ring: db.get('SELECT * FROM release_rings WHERE id = ?', [ring.id]),
  });
});

// Rotate Envelope Data Encryption Key (DEK) under Cloud KMS / HSM (AWS KMS / GCP KMS / Local Vault)
router.post('/kms/rotate-dek', requireRole('SUPER_ADMIN', 'OWNER'), async (req, res) => {
  const db = getDb();
  const rotation = await rotateEnvelopeDek();

  appendAuditLog(db, {
    orgId: req.orgId,
    actorType: req.user.role,
    actorId: req.user.email,
    category: 'PHASE4_KMS',
    action: 'ENVELOPE_DEK_ROTATED',
    target: `${rotation.provider} v${rotation.dekVersion}`,
    outcome: 'SUCCESS',
    severity: 'INFO',
    metadata: rotation,
  });

  res.json({ rotated: true, ...rotation });
});

export default router;
