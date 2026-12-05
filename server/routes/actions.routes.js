import { Router } from 'express';
import { getDb } from '../db/database.js';
import { requireAuth } from '../middleware/auth.js';
import { evaluateAction } from '../engines/actionEngine.js';
import { appendAuditLog } from '../crypto/auditChain.js';
import { randomId } from '../crypto/vault.js';

const router = Router();
router.use(requireAuth);

router.get('/events', (req, res) => {
  const db = getDb();
  const events = db.all('SELECT * FROM action_events WHERE org_id = ? ORDER BY created_at DESC LIMIT 60', [req.orgId]);
  res.json({ events });
});

router.get('/policies', (req, res) => {
  const db = getDb();
  const policies = db.all('SELECT * FROM policies WHERE org_id = ? ORDER BY priority ASC', [req.orgId]).map((p) => ({
    ...p,
    enabled: Boolean(p.enabled),
    actorTypes: JSON.parse(p.actor_types_json || '[]'),
    condition: JSON.parse(p.condition_json || '{}'),
  }));
  res.json({ policies });
});

router.post('/policies', (req, res) => {
  const db = getDb();
  const { name, description = '', pillar = 'ACTION', actorTypes = ['AI_AGENT', 'HUMAN'], condition = {}, effect = 'DENY', priority = 50 } = req.body || {};
  if (!name) return res.status(400).json({ error: 'Policy name is required' });

  const id = randomId('pol');
  const now = new Date().toISOString();
  db.run(
    `INSERT INTO policies (id, org_id, name, description, pillar, actor_types_json, condition_json, effect, priority, enabled, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)`,
    [id, req.orgId, name, description, pillar, JSON.stringify(actorTypes), JSON.stringify(condition), effect, Number(priority), now]
  );

  appendAuditLog(db, {
    orgId: req.orgId,
    actorType: 'USER',
    actorId: req.user.email,
    category: 'POLICY',
    action: 'POLICY_CREATED',
    target: name,
    outcome: 'SUCCESS',
    severity: 'INFO',
    metadata: { pillar, effect, priority },
  });

  res.status(201).json({ policy: db.get('SELECT * FROM policies WHERE id = ?', [id]) });
});

router.patch('/policies/:id/toggle', (req, res) => {
  const db = getDb();
  const pol = db.get('SELECT * FROM policies WHERE id = ? AND org_id = ?', [req.params.id, req.orgId]);
  if (!pol) return res.status(404).json({ error: 'Policy not found' });

  const next = pol.enabled ? 0 : 1;
  db.run('UPDATE policies SET enabled = ? WHERE id = ?', [next, pol.id]);

  appendAuditLog(db, {
    orgId: req.orgId,
    actorType: 'USER',
    actorId: req.user.email,
    category: 'POLICY',
    action: next ? 'POLICY_ENABLED' : 'POLICY_DISABLED',
    target: pol.name,
    outcome: 'SUCCESS',
    severity: 'MEDIUM',
  });

  res.json({ id: pol.id, enabled: Boolean(next) });
});

// Unified Action Security Engine Evaluation (Human, AI Agent, Script, App)
router.post('/evaluate', (req, res) => {
  try {
    const db = getDb();
    const result = evaluateAction(db, req.orgId, req.body || {});
    res.json(result);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Real Model Context Protocol (MCP) Proxy Evaluation Endpoint
// Allows live MCP clients / AI runtimes to mediate tool invocations before execution!
router.post('/mcp/evaluate', (req, res) => {
  try {
    const db = getDb();
    const { agentId, toolName, arguments: toolArgs = {}, dataSensitivity = 'CONFIDENTIAL', destination = 'external://mcp-tool' } = req.body || {};

    const result = evaluateAction(db, req.orgId, {
      actorType: 'AI_AGENT',
      actorId: agentId || 'agt_fin_summarizer',
      channel: 'MCP_PROXY',
      actionType: toolName || 'mcp_tool_call',
      resource: toolArgs?.resource || toolArgs?.file || JSON.stringify(toolArgs).slice(0, 80),
      destination: toolArgs?.destination || toolArgs?.url || destination,
      dataSensitivity,
      businessImpact: /payment|wire|delete|upload_external/i.test(String(toolName)) ? 'CRITICAL' : 'MEDIUM',
    });

    res.json({
      jsonrpc: '2.0',
      sentinalxDecision: result.decision,
      allowed: result.decision === 'ALLOW',
      ...result,
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Human-in-the-Loop Approval Queue Resolution
router.post('/events/:id/resolve', (req, res) => {
  const db = getDb();
  const ev = db.get('SELECT * FROM action_events WHERE id = ? AND org_id = ?', [req.params.id, req.orgId]);
  if (!ev) return res.status(404).json({ error: 'Action event not found' });

  const resolution = String(req.body?.resolution || 'DENIED').toUpperCase() === 'APPROVED' ? 'APPROVED' : 'DENIED';
  db.run('UPDATE action_events SET approval_status = ?, approved_by = ? WHERE id = ?', [
    resolution,
    req.user.email,
    ev.id,
  ]);

  appendAuditLog(db, {
    orgId: req.orgId,
    actorType: 'USER',
    actorId: req.user.email,
    category: 'APPROVAL_QUEUE',
    action: `ACTION_${resolution}_BY_HUMAN`,
    target: `${ev.actor_name}: ${ev.action_type} (${ev.resource})`,
    outcome: resolution,
    severity: 'MEDIUM',
    metadata: { eventId: ev.id },
  });

  res.json({ event: db.get('SELECT * FROM action_events WHERE id = ?', [ev.id]) });
});

export default router;
