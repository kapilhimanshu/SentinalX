import { Router } from 'express';
import { getDb } from '../db/database.js';
import { requireAuth, requireRole } from '../middleware/auth.js';
import { appendAuditLog } from '../crypto/auditChain.js';
import {
  getXdrOverview,
  scanArtifactPreExecution,
  analyzeProcessBehavior,
  evaluateRansomwareActivity,
  rollbackRansomwareSnapshot,
  applyEndpointIsolation,
  runThreatHunt,
  runBulkIocSweep,
  correlateXdrIncidents,
  executeCoordinatedXdrContainment,
} from '../engines/edrXdrEngine.js';

const router = Router();
router.use(requireAuth);
router.use(requireRole('SUPER_ADMIN', 'OWNER', 'SECURITY_ADMIN', 'ANALYST'));

router.get('/overview', (req, res) => {
  const db = getDb();
  res.json(getXdrOverview(db, req.orgId));
});

// Area 1A: Pre-Execution Malware Prevention Scanner & Quarantine
router.post('/malware/scan', (req, res) => {
  const db = getDb();
  const result = scanArtifactPreExecution(db, {
    ...(req.body || {}),
    orgId: req.orgId,
    actorEmail: req.user.email,
  });
  res.json(result);
});

router.post('/quarantine/:id/action', requireRole('SUPER_ADMIN', 'OWNER', 'SECURITY_ADMIN'), (req, res) => {
  const db = getDb();
  const { action } = req.body || {};
  if (!['RESTORE', 'PURGE'].includes(action)) {
    return res.status(400).json({ error: 'action must be RESTORE or PURGE' });
  }
  const item = db.get('SELECT * FROM quarantine_items WHERE id = ? AND org_id = ?', [req.params.id, req.orgId]);
  if (!item) return res.status(404).json({ error: 'Quarantine item not found' });

  const now = new Date().toISOString();
  const nextStatus = action === 'PURGE' ? 'PURGED' : 'RESTORED';
  db.run('UPDATE quarantine_items SET status = ?, action_by = ?, updated_at = ? WHERE id = ?', [
    nextStatus,
    req.user.email,
    now,
    item.id,
  ]);

  appendAuditLog(db, {
    orgId: req.orgId,
    actorType: req.user.role,
    actorId: req.user.email,
    category: 'MALWARE_PREVENTION',
    action: `QUARANTINE_${nextStatus}`,
    target: `${item.hostname}:${item.file_name}`,
    outcome: nextStatus,
    severity: action === 'RESTORE' ? 'MEDIUM' : 'INFO',
    metadata: { quarantineId: item.id, sha256: item.sha256, threatFamily: item.threat_family },
  });

  res.json({ item: db.get('SELECT * FROM quarantine_items WHERE id = ?', [item.id]) });
});

// Area 1B: Behavioral Detection Engine (MITRE ATT&CK Process Tree & Memory)
router.post('/behavior/analyze', (req, res) => {
  const db = getDb();
  const result = analyzeProcessBehavior(db, {
    ...(req.body || {}),
    orgId: req.orgId,
    actorEmail: req.user.email,
  });
  res.json(result);
});

// Area 1C: Ransomware Protection (Canary + Entropy + VSS Shield + Pre-Write Rollback)
router.post('/ransomware/evaluate', (req, res) => {
  const db = getDb();
  const result = evaluateRansomwareActivity(db, {
    ...(req.body || {}),
    orgId: req.orgId,
    actorEmail: req.user.email,
  });
  res.json(result);
});

router.post('/ransomware/rollback/:id', requireRole('SUPER_ADMIN', 'OWNER', 'SECURITY_ADMIN'), (req, res) => {
  const db = getDb();
  const result = rollbackRansomwareSnapshot(db, {
    orgId: req.orgId,
    snapshotId: req.params.id,
    actorEmail: req.user.email,
    actorRole: req.user.role,
  });
  if (!result) return res.status(404).json({ error: 'Ransomware snapshot not found' });
  res.json(result);
});

// Area 2A: Granular Multi-Mode Endpoint Isolation
router.post('/isolation/:deviceId', requireRole('SUPER_ADMIN', 'OWNER', 'SECURITY_ADMIN'), (req, res) => {
  const db = getDb();
  const { mode = 'FULL_ISOLATION', reason, allowlistCidrs, durationMinutes } = req.body || {};
  const result = applyEndpointIsolation(db, {
    orgId: req.orgId,
    deviceId: req.params.deviceId,
    mode,
    reason,
    allowlistCidrs: Array.isArray(allowlistCidrs) ? allowlistCidrs : ['10.255.0.0/24'],
    durationMinutes,
    actorEmail: req.user.email,
    actorRole: req.user.role,
  });
  if (!result) return res.status(404).json({ error: 'Device not found' });
  res.json(result);
});

// Area 2B: Interactive Threat Hunting & Bulk IOC Sweeper
router.post('/hunt/query', (req, res) => {
  const db = getDb();
  const result = runThreatHunt(db, {
    ...(req.body || {}),
    orgId: req.orgId,
  });
  res.json(result);
});

router.post('/hunt/ioc-sweep', (req, res) => {
  const db = getDb();
  const result = runBulkIocSweep(db, {
    orgId: req.orgId,
    iocs: req.body?.iocs || [],
    actorEmail: req.user.email,
  });
  res.json(result);
});

// Area 2C: Cross-Domain XDR Correlation & Coordinated Containment
router.post('/incidents/correlate', (req, res) => {
  const db = getDb();
  const incident = correlateXdrIncidents(db, req.orgId, req.body?.correlationKey || null);
  const overview = getXdrOverview(db, req.orgId);
  res.json({ correlated: true, latestIncident: incident, incidents: overview.incidents });
});

router.post('/incidents/:id/contain', requireRole('SUPER_ADMIN', 'OWNER', 'SECURITY_ADMIN'), (req, res) => {
  const db = getDb();
  const result = executeCoordinatedXdrContainment(db, {
    orgId: req.orgId,
    incidentId: req.params.id,
    actorEmail: req.user.email,
    actorRole: req.user.role,
  });
  if (!result) return res.status(404).json({ error: 'XDR Incident not found' });
  res.json(result);
});

export default router;
