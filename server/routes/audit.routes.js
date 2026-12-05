import { Router } from 'express';
import { getDb } from '../db/database.js';
import { requireAuth, requireRole } from '../middleware/auth.js';
import { verifyAuditChain } from '../crypto/auditChain.js';

const router = Router();
router.use(requireAuth);
router.use(requireRole('SUPER_ADMIN', 'OWNER', 'SECURITY_ADMIN', 'ANALYST'));

router.get('/', (req, res) => {
  const db = getDb();
  const limit = Math.min(200, Math.max(10, Number(req.query.limit || 80)));
  const logs = db.all(
    'SELECT * FROM audit_logs WHERE org_id = ? ORDER BY seq DESC LIMIT ?',
    [req.orgId, limit]
  ).map((r) => ({
    ...r,
    metadata: JSON.parse(r.metadata_json || '{}'),
  }));
  const integrity = verifyAuditChain(db, req.orgId);
  res.json({ logs, integrity });
});

router.get('/verify', (req, res) => {
  const db = getDb();
  const integrity = verifyAuditChain(db, req.orgId);
  res.json(integrity);
});

router.get('/export.csv', (req, res) => {
  const db = getDb();
  const rows = db.all('SELECT * FROM audit_logs WHERE org_id = ? ORDER BY seq ASC', [req.orgId]);
  const header = 'seq,created_at,actor_type,actor_id,category,action,target,outcome,severity,entry_hash';
  const csvRows = rows.map((r) =>
    [r.seq, r.created_at, r.actor_type, r.actor_id, r.category, r.action, r.target, r.outcome, r.severity, r.entry_hash]
      .map((v) => `"${String(v ?? '').replace(/"/g, '""')}"`)
      .join(',')
  );
  res.setHeader('Content-Type', 'text/csv; charset=utf-8');
  res.setHeader('Content-Disposition', 'attachment; filename="sentinalx-audit-ledger.csv"');
  res.send([header, ...csvRows].join('\n'));
});

export default router;
