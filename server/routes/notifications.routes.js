import { Router } from 'express';
import { getDb } from '../db/database.js';
import { requireAuth, requireRole } from '../middleware/auth.js';
import { randomId } from '../crypto/vault.js';
import { appendAuditLog } from '../crypto/auditChain.js';
import {
  isAdminRole,
  hydrateNotification,
  executeNotificationAction,
  fireSecurityTrigger,
} from '../engines/notificationEngine.js';

const router = Router();
router.use(requireAuth);

// List role-scoped notifications & unread badge count (+ trigger rules for admins)
router.get('/', (req, res) => {
  const db = getDb();
  const adminView = isAdminRole(req.user.role);

  let rows;
  if (adminView) {
    rows = db.all(
      `SELECT * FROM notifications
       WHERE org_id = ? AND (recipient_role = 'ADMIN_GROUP' OR recipient_role = 'ALL' OR recipient_user_id = ?)
       ORDER BY created_at DESC LIMIT 80`,
      [req.orgId, req.user.id]
    );
  } else {
    rows = db.all(
      `SELECT * FROM notifications
       WHERE org_id = ? AND recipient_user_id = ?
       ORDER BY created_at DESC LIMIT 80`,
      [req.orgId, req.user.id]
    );
  }

  const notifications = rows.map(hydrateNotification);
  const unreadCount = notifications.filter((n) => n.status === 'UNREAD').length;

  let triggers = [];
  if (adminView) {
    triggers = db
      .all('SELECT * FROM trigger_rules WHERE org_id = ? ORDER BY created_at ASC', [req.orgId])
      .map((t) => ({
        ...t,
        enabled: Boolean(t.enabled),
        dispatchSiem: Boolean(t.dispatch_siem),
        notifyRoles: JSON.parse(t.notify_roles_json || '[]'),
        autoActions: JSON.parse(t.auto_actions_json || '[]'),
      }));
  }

  res.json({ notifications, unreadCount, triggers, isAdminView: adminView });
});

router.post('/:id/read', (req, res) => {
  const db = getDb();
  const notif = db.get('SELECT * FROM notifications WHERE id = ? AND org_id = ?', [req.params.id, req.orgId]);
  if (!notif) return res.status(404).json({ error: 'Notification not found' });
  if (!isAdminRole(req.user.role) && notif.recipient_user_id !== req.user.id) {
    return res.status(403).json({ error: 'Forbidden' });
  }

  db.run('UPDATE notifications SET status = CASE WHEN status = "UNREAD" THEN "READ" ELSE status END WHERE id = ?', [notif.id]);
  res.json({ id: notif.id, status: 'READ' });
});

// Execute a real backend-integrated action directly from a threat notification
router.post('/:id/execute-action', (req, res) => {
  try {
    const db = getDb();
    const { actionType, targetId } = req.body || {};
    if (!actionType) return res.status(400).json({ error: 'actionType is required' });

    const receipt = executeNotificationAction(db, {
      orgId: req.orgId,
      user: req.user,
      notificationId: req.params.id,
      actionType,
      targetId,
    });
    res.json(receipt);
  } catch (err) {
    const status = err.message.startsWith('Forbidden') ? 403 : 400;
    res.status(status).json({ error: err.message });
  }
});

// Admin & Super Admin Trigger Rule Management
router.post('/triggers', requireRole('SUPER_ADMIN', 'OWNER', 'SECURITY_ADMIN'), (req, res) => {
  const db = getDb();
  const {
    name,
    description = '',
    eventType = 'ACTION_DENIED',
    minSeverity = 'HIGH',
    notifyRoles = ['USER', 'OWNER', 'SUPER_ADMIN'],
    autoActions = ['DISPATCH_SIEM_WEBHOOK'],
    dispatchSiem = true,
  } = req.body || {};

  if (!name) return res.status(400).json({ error: 'Trigger name is required' });

  const id = randomId('trg');
  const now = new Date().toISOString();
  db.run(
    `INSERT INTO trigger_rules (id, org_id, name, description, event_type, min_severity, notify_roles_json, auto_actions_json, dispatch_siem, enabled, fired_count, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, 0, ?)`,
    [id, req.orgId, name, description, eventType, minSeverity, JSON.stringify(notifyRoles), JSON.stringify(autoActions), dispatchSiem ? 1 : 0, now]
  );

  appendAuditLog(db, {
    orgId: req.orgId,
    actorType: req.user.role,
    actorId: req.user.email,
    category: 'TRIGGERS',
    action: 'TRIGGER_RULE_CREATED',
    target: name,
    outcome: 'SUCCESS',
    severity: 'INFO',
    metadata: { eventType, minSeverity, notifyRoles },
  });

  res.status(201).json({ id, name, eventType, minSeverity });
});

router.patch('/triggers/:id/toggle', requireRole('SUPER_ADMIN', 'OWNER', 'SECURITY_ADMIN'), (req, res) => {
  const db = getDb();
  const tr = db.get('SELECT * FROM trigger_rules WHERE id = ? AND org_id = ?', [req.params.id, req.orgId]);
  if (!tr) return res.status(404).json({ error: 'Trigger rule not found' });

  const next = tr.enabled ? 0 : 1;
  db.run('UPDATE trigger_rules SET enabled = ? WHERE id = ?', [next, tr.id]);
  res.json({ id: tr.id, enabled: Boolean(next) });
});

// Live Test-Fire any Trigger Rule (routed to both affected User & Admins/Super Admin + signed SIEM dispatch)
router.post('/triggers/:id/test', requireRole('SUPER_ADMIN', 'OWNER', 'SECURITY_ADMIN', 'ANALYST'), (req, res) => {
  const db = getDb();
  const tr = db.get('SELECT * FROM trigger_rules WHERE id = ? AND org_id = ?', [req.params.id, req.orgId]);
  if (!tr) return res.status(404).json({ error: 'Trigger rule not found' });

  const sampleUser = db.get('SELECT id, email FROM users WHERE org_id = ? AND role = "USER" LIMIT 1', [req.orgId]);
  const sampleAgent = db.get('SELECT id, name FROM ai_agents WHERE org_id = ? LIMIT 1', [req.orgId]);
  const sampleDevice = db.get('SELECT id, hostname FROM devices WHERE org_id = ? LIMIT 1', [req.orgId]);

  const result = fireSecurityTrigger(db, {
    orgId: req.orgId,
    eventType: tr.event_type,
    severity: tr.min_severity,
    title: `[Trigger Test] ${tr.name}`,
    message: `Automated trigger "${tr.name}" fired by ${req.user.email} to verify end-to-end user & admin alerting and SIEM integration.`,
    affectedUserId: sampleUser?.id || req.user.id,
    userSteps: [
      'Review the alerted activity in Assistant "X" and confirm whether you initiated it.',
      'If unexpected, escalate to the Security Team or revoke your active sessions immediately.',
    ],
    adminSteps: [
      'Inspect the triggered actor and run immediate containment (Kill Agent / Isolate Device) if unauthorized.',
      'Confirm HMAC-SHA256 SIEM collector receipt and mark mitigated.',
    ],
    adminActions: [
      ...(sampleAgent ? [{ type: 'SANDBOX_AGENT', label: `Sandbox ${sampleAgent.name}`, targetId: sampleAgent.id, style: 'primary' }] : []),
      ...(sampleDevice ? [{ type: 'DEPLOY_PATCHES', label: `Harden ${sampleDevice.hostname}`, targetId: sampleDevice.id, style: 'neutral' }] : []),
      { type: 'DISPATCH_SIEM_WEBHOOK', label: 'Send Signed SIEM Alert', targetId: tr.id, style: 'neutral' },
      { type: 'MITIGATE_THREAT', label: 'Mark Resolved', targetId: tr.id, style: 'success' },
    ],
  });

  res.json(result);
});

export default router;
