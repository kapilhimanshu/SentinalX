import { Router } from 'express';
import { getDb } from '../db/database.js';
import { requireAuth } from '../middleware/auth.js';
import {
  createTrustVerification,
  respondTrustVerification,
  verifyShortTrustCode,
  hydrateVerification,
} from '../engines/trustVerifyEngine.js';

const router = Router();
router.use(requireAuth);

router.get('/', (req, res) => {
  const db = getDb();
  const isSuperOrOwner = ['SUPER_ADMIN', 'OWNER', 'SECURITY_ADMIN'].includes(req.user.role);
  const rows = isSuperOrOwner
    ? db.all('SELECT * FROM trust_verifications WHERE org_id = ? ORDER BY created_at DESC LIMIT 20', [req.orgId])
    : db.all(
        `SELECT * FROM trust_verifications
         WHERE org_id = ? AND (requester_user_id = ? OR target_user_id = ? OR LOWER(target_email) = LOWER(?))
         ORDER BY created_at DESC LIMIT 20`,
        [req.orgId, req.user.id, req.user.id, req.user.email]
      );

  res.json({ verifications: rows.map(hydrateVerification) });
});

router.post('/request', (req, res) => {
  try {
    const db = getDb();
    const { targetEmail, actionSummary, amountOrScope } = req.body || {};
    const result = createTrustVerification(db, {
      orgId: req.orgId,
      requester: req.user,
      targetEmail,
      actionSummary,
      amountOrScope,
    });
    res.status(201).json(result);
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

router.post('/:id/respond', (req, res) => {
  try {
    const db = getDb();
    const { decision } = req.body || {};
    const result = respondTrustVerification(db, {
      orgId: req.orgId,
      user: req.user,
      verificationId: req.params.id,
      decision,
    });
    res.json(result);
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

router.post('/check', (req, res) => {
  const db = getDb();
  const result = verifyShortTrustCode(db, req.orgId, req.body?.shortCode);
  res.json(result);
});

export default router;
