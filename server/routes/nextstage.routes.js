import { Router } from 'express';
import { getDb } from '../db/database.js';
import { requireAuth } from '../middleware/auth.js';
import {
  buildAttackPathGraph,
  runDigitalTwinSimulation,
  runAutonomousSocPlaybook,
  getCryptographicInventory,
} from '../engines/nextStageEngine.js';
import { encryptVault, randomId, sha256 } from '../crypto/vault.js';
import { appendAuditLog } from '../crypto/auditChain.js';

const router = Router();
router.use(requireAuth);

router.get('/attack-paths', (req, res) => {
  const db = getDb();
  res.json(buildAttackPathGraph(db, req.orgId));
});

router.post('/digital-twin/simulate', (req, res) => {
  const db = getDb();
  res.json(runDigitalTwinSimulation(db, req.orgId, req.body));
});

router.post('/autonomous-soc/run', (req, res) => {
  try {
    const db = getDb();
    const { playbookId } = req.body || {};
    const result = runAutonomousSocPlaybook(db, req.orgId, playbookId, req.user.email);
    res.json(result);
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

router.get('/deception', (req, res) => {
  const db = getDb();
  const tokens = db.all('SELECT * FROM deception_tokens WHERE org_id = ? ORDER BY created_at DESC', [req.orgId]);
  res.json({ tokens });
});

router.post('/deception', (req, res) => {
  const db = getDb();
  const { tokenType = 'API_CANARY_KEY', label, deployedLocation = 'Internal RAG Decoy' } = req.body || {};
  if (!label) return res.status(400).json({ error: 'Honeytoken label is required' });

  const id = randomId('dec');
  const now = new Date().toISOString();
  db.run(
    `INSERT INTO deception_tokens (id, org_id, token_type, label, deployed_location, fingerprint, status, triggered_count, created_at)
     VALUES (?, ?, ?, ?, ?, ?, 'ARMED', 0, ?)`,
    [id, req.orgId, tokenType, label, deployedLocation, sha256(`${label}:${now}`).slice(0, 20), now]
  );

  appendAuditLog(db, {
    orgId: req.orgId,
    actorType: 'USER',
    actorId: req.user.email,
    category: 'DECEPTION',
    action: 'HONEYTOKEN_DEPLOYED',
    target: label,
    outcome: 'ARMED',
    severity: 'INFO',
  });

  res.status(201).json({ token: db.get('SELECT * FROM deception_tokens WHERE id = ?', [id]) });
});

router.get('/siem-webhooks', (req, res) => {
  const db = getDb();
  const webhooks = db.all('SELECT id, name, target_url, events_json, enabled, last_status, created_at FROM siem_webhooks WHERE org_id = ?', [req.orgId]).map((w) => ({
    ...w,
    enabled: Boolean(w.enabled),
    events: JSON.parse(w.events_json || '[]'),
  }));
  res.json({ webhooks });
});

router.post('/siem-webhooks', (req, res) => {
  const db = getDb();
  const { name, targetUrl, signingSecret = randomId('whsec'), events = ['ACTION_DENIED', 'AGENT_KILL_SWITCH'] } = req.body || {};
  if (!name || !targetUrl) return res.status(400).json({ error: 'name and targetUrl are required' });

  const id = randomId('wh');
  const now = new Date().toISOString();
  db.run(
    `INSERT INTO siem_webhooks (id, org_id, name, target_url, secret_enc, events_json, enabled, last_status, created_at)
     VALUES (?, ?, ?, ?, ?, ?, 1, 'CONFIGURED', ?)`,
    [id, req.orgId, name, targetUrl, encryptVault(signingSecret, 'siem-webhook'), JSON.stringify(events), now]
  );

  res.status(201).json({ id, name, targetUrl, events, status: 'CONFIGURED' });
});

router.get('/crypto-inventory', (req, res) => {
  const db = getDb();
  res.json(getCryptographicInventory(db, req.orgId));
});

export default router;
