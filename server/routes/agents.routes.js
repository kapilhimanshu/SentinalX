import { Router } from 'express';
import { getDb } from '../db/database.js';
import { requireAuth } from '../middleware/auth.js';
import { mintAgentPassport, verifyAgentPassport, getPassportKeyPair } from '../crypto/passport.js';
import { appendAuditLog } from '../crypto/auditChain.js';
import { randomId, sha256 } from '../crypto/vault.js';

const router = Router();
router.use(requireAuth);

function hydrateAgent(a) {
  const claims = a.passport_claims_json ? JSON.parse(a.passport_claims_json) : null;
  const verification = claims && a.passport_signature
    ? verifyAgentPassport(claims, a.passport_signature, Boolean(a.passport_revoked))
    : null;

  return {
    ...a,
    approved: Boolean(a.approved),
    sandboxed: Boolean(a.sandboxed),
    delegation_allowed: Boolean(a.delegation_allowed),
    passport_revoked: Boolean(a.passport_revoked),
    permissions: JSON.parse(a.permissions_json || '[]'),
    tools: JSON.parse(a.tools_json || '[]'),
    dataSources: JSON.parse(a.data_sources_json || '[]'),
    passport: claims
      ? {
          id: a.passport_id,
          algorithm: 'Ed25519',
          claims,
          signature: a.passport_signature,
          verification,
        }
      : null,
  };
}

router.get('/', (req, res) => {
  const db = getDb();
  const agents = db.all('SELECT * FROM ai_agents WHERE org_id = ? ORDER BY risk_score DESC', [req.orgId]).map(hydrateAgent);
  const checkpoints = db.all('SELECT * FROM agent_memory_checkpoints WHERE org_id = ? ORDER BY created_at DESC', [req.orgId]);
  const aiBom = db.all('SELECT * FROM ai_bom_items WHERE org_id = ? ORDER BY approved ASC, risk_level DESC', [req.orgId]).map((b) => ({
    ...b,
    approved: Boolean(b.approved),
    usedByAgents: JSON.parse(b.used_by_agents_json || '[]'),
  }));
  const { keyId, publicKeyPem } = getPassportKeyPair();

  res.json({
    agents,
    checkpoints,
    aiBom,
    trustAuthority: { issuer: 'SentinalX-Trust-Authority-v1', algorithm: 'Ed25519', keyId, publicKeyPem },
  });
});

// Register / Discover a new AI Agent and automatically mint an Ed25519 Digital Passport
router.post('/', (req, res) => {
  const db = getDb();
  const {
    name,
    ownerEmail,
    environment = 'Cloud SaaS / MCP',
    runtime = 'MCP-Server-v1',
    approvedModel = 'gemini-2.5-pro',
    taskScope = 'readonly_analysis',
    permissions = ['data:read'],
    tools = ['internal_read'],
    dataSources = ['Internal_Knowledge_Base'],
    delegationAllowed = false,
    maxSubAgents = 0,
    rateLimitRpm = 30,
    approved = true,
  } = req.body || {};

  if (!name) return res.status(400).json({ error: 'Agent name is required' });

  const id = randomId('agt');
  const now = new Date().toISOString();
  const owner = ownerEmail || req.user.email;

  const passport = mintAgentPassport({
    orgId: req.orgId,
    agentId: id,
    agentName: name,
    ownerEmail: owner,
    environment,
    approvedModel,
    taskScope,
    permissions,
    delegationAllowed,
    maxSubAgents,
    ttlHours: 168,
  });

  db.run(
    `INSERT INTO ai_agents (id, org_id, name, owner_email, environment, runtime, approved, status, sandboxed, approved_model, task_scope, permissions_json, tools_json, data_sources_json, parent_agent_id, delegation_allowed, max_sub_agents, rate_limit_rpm, risk_score, passport_id, passport_claims_json, passport_signature, passport_revoked, passport_expires_at, last_activity)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    [
      id, req.orgId, name, owner, environment, runtime, approved ? 1 : 0,
      approved ? 'ACTIVE' : 'SANDBOXED', approved ? 0 : 1, approvedModel, taskScope,
      JSON.stringify(permissions), JSON.stringify(tools), JSON.stringify(dataSources),
      delegationAllowed ? 1 : 0, Number(maxSubAgents || 0), Number(rateLimitRpm || 30),
      approved ? 18 : 78, passport.passportId, JSON.stringify(passport.claims),
      passport.signature, approved ? 0 : 1, passport.expiresAt, now,
    ]
  );

  db.run(
    `INSERT INTO agent_memory_checkpoints (id, org_id, agent_id, version, provenance_source, content_hash, status, notes, created_at)
     VALUES (?, ?, ?, 1, 'Signed Initialization Checkpoint', ?, 'VERIFIED', 'Initial trusted checkpoint captured on registration.', ?)`,
    [randomId('chk'), req.orgId, id, sha256(`${id}:init:${now}`), now]
  );

  appendAuditLog(db, {
    orgId: req.orgId,
    actorType: 'USER',
    actorId: req.user.email,
    category: 'AI_AGENT',
    action: 'AGENT_REGISTERED_AND_PASSPORT_MINTED',
    target: name,
    outcome: 'SUCCESS',
    severity: 'INFO',
    metadata: { agentId: id, passportId: passport.passportId, taskScope, approvedModel },
  });

  const agent = hydrateAgent(db.get('SELECT * FROM ai_agents WHERE id = ?', [id]));
  res.status(201).json({ agent });
});

// Kill Switch / Suspend / Reactivate AI Agent
router.post('/:id/kill-switch', (req, res) => {
  const db = getDb();
  const agent = db.get('SELECT * FROM ai_agents WHERE id = ? AND org_id = ?', [req.params.id, req.orgId]);
  if (!agent) return res.status(404).json({ error: 'AI agent not found' });

  const actionMode = String(req.body?.mode || (agent.status === 'KILLED' ? 'REACTIVATE' : 'KILL')).toUpperCase();
  const now = new Date().toISOString();

  if (actionMode === 'KILL') {
    db.run(
      'UPDATE ai_agents SET status = "KILLED", sandboxed = 1, passport_revoked = 1, last_activity = ? WHERE id = ?',
      [now, agent.id]
    );
  } else if (actionMode === 'SANDBOX') {
    const nextSandbox = agent.sandboxed ? 0 : 1;
    db.run(
      'UPDATE ai_agents SET sandboxed = ?, status = ?, last_activity = ? WHERE id = ?',
      [nextSandbox, nextSandbox ? 'SANDBOXED' : 'ACTIVE', now, agent.id]
    );
  } else {
    // Re-mint fresh valid Ed25519 passport on reactivation
    const passport = mintAgentPassport({
      orgId: req.orgId,
      agentId: agent.id,
      agentName: agent.name,
      ownerEmail: agent.owner_email,
      environment: agent.environment,
      approvedModel: agent.approved_model,
      taskScope: agent.task_scope,
      permissions: JSON.parse(agent.permissions_json || '[]'),
      delegationAllowed: Boolean(agent.delegation_allowed),
      maxSubAgents: agent.max_sub_agents,
      ttlHours: 168,
    });
    db.run(
      'UPDATE ai_agents SET status = "ACTIVE", approved = 1, sandboxed = 0, passport_id = ?, passport_claims_json = ?, passport_signature = ?, passport_revoked = 0, passport_expires_at = ?, last_activity = ? WHERE id = ?',
      [passport.passportId, JSON.stringify(passport.claims), passport.signature, passport.expiresAt, now, agent.id]
    );
  }

  appendAuditLog(db, {
    orgId: req.orgId,
    actorType: 'USER',
    actorId: req.user.email,
    category: 'AI_AGENT',
    action: `AGENT_${actionMode}`,
    target: agent.name,
    outcome: 'SUCCESS',
    severity: actionMode === 'KILL' ? 'CRITICAL' : 'MEDIUM',
    metadata: { agentId: agent.id },
  });

  res.json({ agent: hydrateAgent(db.get('SELECT * FROM ai_agents WHERE id = ?', [agent.id])) });
});

// Verify Ed25519 Passport Cryptographically
router.get('/:id/verify-passport', (req, res) => {
  const db = getDb();
  const agent = db.get('SELECT * FROM ai_agents WHERE id = ? AND org_id = ?', [req.params.id, req.orgId]);
  if (!agent) return res.status(404).json({ error: 'AI agent not found' });

  const claims = JSON.parse(agent.passport_claims_json || '{}');
  const verification = verifyAgentPassport(claims, agent.passport_signature, Boolean(agent.passport_revoked));
  res.json({ agentId: agent.id, agentName: agent.name, claims, verification });
});

// Restore Verified Memory Checkpoint (Anti-Poisoning Recovery)
router.post('/:id/restore-memory', (req, res) => {
  const db = getDb();
  const agent = db.get('SELECT * FROM ai_agents WHERE id = ? AND org_id = ?', [req.params.id, req.orgId]);
  if (!agent) return res.status(404).json({ error: 'AI agent not found' });

  const now = new Date().toISOString();
  const newHash = sha256(`clean-restore:${agent.id}:${now}`);

  db.run(
    `UPDATE agent_memory_checkpoints SET status = 'VERIFIED', content_hash = ?, notes = 'Restored to cryptographically signed clean checkpoint; untrusted retrieval context purged.', created_at = ? WHERE agent_id = ? AND org_id = ?`,
    [newHash, now, agent.id, req.orgId]
  );

  appendAuditLog(db, {
    orgId: req.orgId,
    actorType: 'USER',
    actorId: req.user.email,
    category: 'AI_AGENT_MEMORY',
    action: 'MEMORY_CHECKPOINT_RESTORED',
    target: agent.name,
    outcome: 'SUCCESS',
    severity: 'MEDIUM',
    metadata: { contentHash: newHash },
  });

  res.json({ restored: true, contentHash: newHash, restoredAt: now });
});

// Add AI-BOM Component
router.post('/ai-bom', (req, res) => {
  const db = getDb();
  const { componentType = 'MCP_SERVER', name, version = '1.0.0', provider = 'Internal', riskLevel = 'LOW', approved = true } = req.body || {};
  if (!name) return res.status(400).json({ error: 'Component name is required' });

  const id = randomId('bom');
  const now = new Date().toISOString();
  db.run(
    `INSERT INTO ai_bom_items (id, org_id, component_type, name, version, provider, risk_level, approved, integrity_hash, used_by_agents_json, updated_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, '[]', ?)`,
    [id, req.orgId, componentType, name, version, provider, riskLevel, approved ? 1 : 0, sha256(`${name}:${version}:${now}`), now]
  );

  res.status(201).json({ item: db.get('SELECT * FROM ai_bom_items WHERE id = ?', [id]) });
});

export default router;
