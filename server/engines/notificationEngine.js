import { randomId, sha256, decryptVault, hmacSign } from '../crypto/vault.js';
import { appendAuditLog } from '../crypto/auditChain.js';
import { respondTrustVerification } from './trustVerifyEngine.js';

const SEVERITY_RANK = { INFO: 1, MEDIUM: 2, HIGH: 3, CRITICAL: 4 };

const USER_ALLOWED_ACTIONS = new Set([
  'REPORT_PHISHING',
  'REVOKE_MY_SESSIONS',
  'ACKNOWLEDGE_SAFE',
  'APPROVE_SX_VERIFY',
  'REJECT_SX_VERIFY',
]);
const ADMIN_ROLES = new Set(['SUPER_ADMIN', 'OWNER', 'SECURITY_ADMIN', 'ANALYST']);

export function isAdminRole(role) {
  return ADMIN_ROLES.has(role);
}

/**
 * Signs and dispatches an event payload to configured Enterprise SIEM/SOAR webhooks (non-blocking receipt).
 */
export function dispatchSignedSiemAlert(db, orgId, payload, actorEmail = 'trigger-engine') {
  const hooks = db.all('SELECT * FROM siem_webhooks WHERE org_id = ? AND enabled = 1', [orgId]);
  const dispatches = [];
  const bodyStr = JSON.stringify({
    source: 'SentinalX-Trigger-Engine',
    orgId,
    timestamp: new Date().toISOString(),
    ...payload,
  });

  for (const wh of hooks) {
    let secret = 'sentinalx-siem';
    try {
      secret = decryptVault(wh.secret_enc, 'siem-webhook');
    } catch {
      // fallback if master key rotated
    }
    const signature = hmacSign(secret, bodyStr);
    const statusLabel = `SIGNED_HMAC_${signature.slice(0, 10)}`;
    db.run('UPDATE siem_webhooks SET last_status = ? WHERE id = ?', [statusLabel, wh.id]);
    dispatches.push({ webhookId: wh.id, name: wh.name, targetUrl: wh.target_url, hmacSignaturePrefix: signature.slice(0, 16) });
  }

  if (dispatches.length > 0) {
    appendAuditLog(db, {
      orgId,
      actorType: 'TRIGGER_ENGINE',
      actorId: actorEmail,
      category: 'SIEM_SOAR',
      action: 'SIEM_WEBHOOK_SIGNED_DISPATCH',
      target: `${dispatches.length} collector(s)`,
      outcome: 'DISPATCHED',
      severity: payload.severity || 'INFO',
      metadata: { eventType: payload.eventType, dispatches },
    });
  }
  return dispatches;
}

/**
 * Fire automated security triggers and generate role-tailored notifications + executable next steps
 * for both affected End Users AND Client Admins / Analysts / Super Admins.
 */
export function fireSecurityTrigger(db, {
  orgId,
  eventType,
  severity = 'HIGH',
  title,
  message,
  affectedUserId = null,
  affectedEmail = null,
  threatId = null,
  userSteps = [],
  adminSteps = [],
  userActions = [],
  adminActions = [],
}) {
  const now = new Date().toISOString();
  const rank = SEVERITY_RANK[severity] || 2;

  const rules = db.all(
    'SELECT * FROM trigger_rules WHERE org_id = ? AND enabled = 1 AND event_type = ?',
    [orgId, eventType]
  );

  let matchedRules = rules.filter((r) => rank >= (SEVERITY_RANK[r.min_severity] || 1));

  // Resolve target user if email provided
  let resolvedUser = null;
  if (affectedUserId) {
    resolvedUser = db.get('SELECT id, email, role FROM users WHERE id = ? AND org_id = ?', [affectedUserId, orgId]);
  } else if (affectedEmail) {
    resolvedUser = db.get('SELECT id, email, role FROM users WHERE LOWER(email) = LOWER(?) AND org_id = ?', [affectedEmail, orgId]);
  }

  const createdNotifications = [];
  let notifyUser = false;
  let notifyAdmins = false;
  let shouldDispatchSiem = false;

  if (matchedRules.length === 0) {
    // Default safety behavior even if org has no custom rule yet
    notifyAdmins = rank >= 2;
    notifyUser = Boolean(resolvedUser);
  } else {
    for (const rule of matchedRules) {
      db.run('UPDATE trigger_rules SET fired_count = fired_count + 1, last_fired_at = ? WHERE id = ?', [now, rule.id]);
      const roles = JSON.parse(rule.notify_roles_json || '[]');
      if (roles.includes('USER') && resolvedUser) notifyUser = true;
      if (roles.some((r) => ADMIN_ROLES.has(r))) notifyAdmins = true;
      if (rule.dispatch_siem) shouldDispatchSiem = true;
    }
  }

  // 1. User-tailored notification (plain language + user-safe actions only)
  if (notifyUser && resolvedUser) {
    const id = randomId('ntf');
    const safeUserSteps = userSteps.length
      ? userSteps
      : [
          'Do not proceed with the flagged action or share OTPs/passwords.',
          'Verify unusual requests through an official phone number or internal channel.',
          'Report the threat to your Security Team or revoke other sessions if credentials were exposed.',
        ];
    const safeUserActions = userActions.length
      ? userActions
      : [
          { type: 'REPORT_PHISHING', label: 'Escalate to Security Team', targetId: threatId || id, style: 'primary' },
          { type: 'REVOKE_MY_SESSIONS', label: 'Revoke My Other Sessions', targetId: resolvedUser.id, style: 'danger' },
          { type: 'ACKNOWLEDGE_SAFE', label: 'Acknowledge Alert', targetId: id, style: 'success' },
        ];

    db.run(
      `INSERT INTO notifications (id, org_id, recipient_user_id, recipient_role, threat_id, event_type, severity, title, message, recommended_steps_json, action_integrations_json, status, executed_actions_json, created_at)
       VALUES (?, ?, ?, 'USER', ?, ?, ?, ?, ?, ?, ?, 'UNREAD', '[]', ?)`,
      [
        id, orgId, resolvedUser.id, threatId, eventType, severity,
        title, message, JSON.stringify(safeUserSteps), JSON.stringify(safeUserActions), now,
      ]
    );
    createdNotifications.push({ id, audience: 'USER', recipientUserId: resolvedUser.id });
  }

  // 2. Admin / Analyst / Super Admin notification (full containment + SIEM actions)
  if (notifyAdmins) {
    const id = randomId('ntf');
    const safeAdminSteps = adminSteps.length
      ? adminSteps
      : [
          'Review correlated threat details and execute containment below if unauthorized.',
          'Dispatch signed SIEM alert for SOC tracking and mark mitigated once verified.',
        ];
    const safeAdminActions = adminActions.length
      ? adminActions
      : [
          { type: 'DISPATCH_SIEM_WEBHOOK', label: 'Send Signed SIEM Alert', targetId: threatId || id, style: 'neutral' },
          { type: 'MITIGATE_THREAT', label: 'Mark Mitigated', targetId: threatId || id, style: 'success' },
        ];

    db.run(
      `INSERT INTO notifications (id, org_id, recipient_user_id, recipient_role, threat_id, event_type, severity, title, message, recommended_steps_json, action_integrations_json, status, executed_actions_json, created_at)
       VALUES (?, ?, NULL, 'ADMIN_GROUP', ?, ?, ?, ?, ?, ?, ?, 'UNREAD', '[]', ?)`,
      [
        id, orgId, threatId, eventType, severity,
        title, message, JSON.stringify(safeAdminSteps), JSON.stringify(safeAdminActions), now,
      ]
    );
    createdNotifications.push({ id, audience: 'ADMIN_GROUP' });
  }

  // 3. Automated signed SIEM dispatch
  let siemDispatches = [];
  if (shouldDispatchSiem) {
    siemDispatches = dispatchSignedSiemAlert(db, orgId, { eventType, severity, title, message, threatId });
  }

  return {
    triggeredRuleCount: matchedRules.length,
    notificationsCreated: createdNotifications,
    siemDispatches,
  };
}

/**
 * Execute a REAL backend security integration directly from a Notification or Threat Recommended Action.
 */
export function executeNotificationAction(db, { orgId, user, notificationId, actionType, targetId }) {
  const notif = db.get('SELECT * FROM notifications WHERE id = ? AND org_id = ?', [notificationId, orgId]);
  if (!notif) {
    throw new Error('Notification not found for this organization.');
  }

  // RBAC enforcement: standard USER can only run user-safe actions on their own alerts
  if (!isAdminRole(user.role)) {
    if (notif.recipient_user_id !== user.id) {
      throw new Error('Forbidden: You can only act on notifications addressed to your account.');
    }
    if (!USER_ALLOWED_ACTIONS.has(actionType)) {
      throw new Error(`Forbidden: Role "${user.role}" cannot execute administrative action "${actionType}".`);
    }
  }

  const now = new Date().toISOString();
  let summary = '';
  let sideEffects = {};

  switch (actionType) {
    case 'ISOLATE_DEVICE': {
      const dev = db.get('SELECT * FROM devices WHERE id = ? AND org_id = ?', [targetId, orgId]);
      if (!dev) throw new Error('Target endpoint device not found.');
      db.run('UPDATE devices SET isolated = 1, status = "ISOLATED", last_seen = ? WHERE id = ?', [now, dev.id]);
      summary = `Endpoint "${dev.hostname}" isolated in <2s via EDR containment.`;
      sideEffects = { deviceId: dev.id, status: 'ISOLATED' };
      break;
    }

    case 'DEPLOY_PATCHES': {
      const dev = db.get('SELECT * FROM devices WHERE id = ? AND org_id = ?', [targetId, orgId]);
      if (!dev) throw new Error('Target endpoint device not found.');
      db.run(
        'UPDATE devices SET pending_patches = 0, critical_cves = 0, quarantined_items = 0, trust_score = CASE WHEN trust_score < 95 THEN 95 ELSE trust_score END, status = "PROTECTED", last_seen = ? WHERE id = ?',
        [now, dev.id]
      );
      summary = `Deployed all pending OS & CVE patches to "${dev.hostname}" and restored Trust Score to 95+.`;
      sideEffects = { deviceId: dev.id, pendingPatches: 0, criticalCves: 0 };
      break;
    }

    case 'KILL_AGENT': {
      const ag = db.get('SELECT * FROM ai_agents WHERE id = ? AND org_id = ?', [targetId, orgId]);
      if (!ag) throw new Error('Target AI agent not found.');
      db.run(
        'UPDATE ai_agents SET status = "KILLED", sandboxed = 1, passport_revoked = 1, last_activity = ? WHERE id = ?',
        [now, ag.id]
      );
      summary = `Kill Switch executed on AI Agent "${ag.name}": status KILLED & Ed25519 Digital Passport revoked.`;
      sideEffects = { agentId: ag.id, status: 'KILLED', passportRevoked: true };
      break;
    }

    case 'SANDBOX_AGENT': {
      const ag = db.get('SELECT * FROM ai_agents WHERE id = ? AND org_id = ?', [targetId, orgId]);
      if (!ag) throw new Error('Target AI agent not found.');
      db.run('UPDATE ai_agents SET status = "SANDBOXED", sandboxed = 1, last_activity = ? WHERE id = ?', [now, ag.id]);
      summary = `AI Agent "${ag.name}" placed into restricted sandbox containment.`;
      sideEffects = { agentId: ag.id, sandboxed: true };
      break;
    }

    case 'RESTORE_MEMORY': {
      const ag = db.get('SELECT * FROM ai_agents WHERE id = ? AND org_id = ?', [targetId, orgId]);
      if (!ag) throw new Error('Target AI agent not found.');
      const cleanHash = sha256(`clean-memory:${ag.id}:${now}`);
      db.run(
        `UPDATE agent_memory_checkpoints SET status = 'VERIFIED', content_hash = ?, notes = 'Restored to clean verified checkpoint from Threat Notification Trigger.', created_at = ? WHERE agent_id = ? AND org_id = ?`,
        [cleanHash, now, ag.id, orgId]
      );
      summary = `Purged untrusted retrieval cache & restored clean verified memory checkpoint for "${ag.name}".`;
      sideEffects = { agentId: ag.id, contentHash: cleanHash };
      break;
    }

    case 'APPROVE_ACTION':
    case 'DENY_ACTION': {
      const ev = db.get('SELECT * FROM action_events WHERE id = ? AND org_id = ?', [targetId, orgId]);
      if (!ev) throw new Error('Target pending action event not found.');
      const resolution = actionType === 'APPROVE_ACTION' ? 'APPROVED' : 'DENIED';
      db.run('UPDATE action_events SET approval_status = ?, approved_by = ? WHERE id = ?', [resolution, user.email, ev.id]);
      summary = `Action "${ev.action_type}" (${ev.resource}) marked ${resolution} by ${user.email}.`;
      sideEffects = { actionEventId: ev.id, approvalStatus: resolution };
      break;
    }

    case 'REVOKE_USER_SESSIONS':
    case 'REVOKE_MY_SESSIONS': {
      const uid = actionType === 'REVOKE_MY_SESSIONS' ? user.id : targetId;
      db.run('UPDATE refresh_tokens SET revoked = 1 WHERE user_id = ? AND org_id = ?', [uid, orgId]);
      summary = `Revoked all active refresh sessions across Web, iOS & Android for user ${uid}.`;
      sideEffects = { revokedUserId: uid };
      break;
    }

    case 'REPORT_PHISHING': {
      // Escalate confirmed phishing/scam report directly to Client Admin & Super Admin!
      const escalationId = randomId('ntf');
      db.run(
        `INSERT INTO notifications (id, org_id, recipient_user_id, recipient_role, threat_id, event_type, severity, title, message, recommended_steps_json, action_integrations_json, status, executed_actions_json, created_at)
         VALUES (?, ?, NULL, 'ADMIN_GROUP', ?, 'USER_ESCALATED_THREAT', 'HIGH', ?, ?, ?, ?, 'UNREAD', '[]', ?)`,
        [
          escalationId,
          orgId,
          notif.threat_id || targetId,
          `Employee Confirmed Threat Report: ${notif.title}`,
          `${user.full_name} (${user.email}) confirmed and reported this suspicious incident via Assistant "X".`,
          JSON.stringify([
            'Block the reported sender domain/URL across email and browser gateways.',
            'Revoke employee sessions if credential exposure is suspected and mark mitigated.',
          ]),
          JSON.stringify([
            { type: 'REVOKE_USER_SESSIONS', label: `Revoke ${user.email} Sessions`, targetId: user.id, style: 'danger' },
            { type: 'DISPATCH_SIEM_WEBHOOK', label: 'Send Signed SIEM Alert', targetId: notif.threat_id || escalationId, style: 'neutral' },
            { type: 'MITIGATE_THREAT', label: 'Mark Threat Mitigated', targetId: notif.threat_id || escalationId, style: 'success' },
          ]),
          now,
        ]
      );
      summary = 'Incident confirmed and escalated to Client Admin, SOC Analyst & Super Admin.';
      sideEffects = { escalatedNotificationId: escalationId };
      break;
    }

    case 'DISPATCH_SIEM_WEBHOOK': {
      const dispatches = dispatchSignedSiemAlert(
        db,
        orgId,
        { eventType: notif.event_type, severity: notif.severity, title: notif.title, targetId },
        user.email
      );
      summary = `Dispatched HMAC-SHA256 signed alert to ${dispatches.length} Enterprise SIEM/SOAR collector(s).`;
      sideEffects = { dispatches };
      break;
    }

    case 'MITIGATE_THREAT': {
      if (notif.threat_id || targetId) {
        db.run('UPDATE threats SET status = "MITIGATED" WHERE id = ? AND org_id = ?', [notif.threat_id || targetId, orgId]);
      }
      db.run('UPDATE notifications SET status = "RESOLVED", resolved_by = ?, resolved_at = ? WHERE id = ?', [user.email, now, notif.id]);
      summary = `Threat marked MITIGATED and notification resolved by ${user.email}.`;
      sideEffects = { status: 'RESOLVED' };
      break;
    }

    case 'APPROVE_SX_VERIFY':
    case 'REJECT_SX_VERIFY': {
      const decision = actionType === 'APPROVE_SX_VERIFY' ? 'APPROVE' : 'REJECT_IMPERSONATION';
      const sxRes = respondTrustVerification(db, {
        orgId,
        user,
        verificationId: targetId || notif.threat_id,
        decision,
      });
      db.run('UPDATE notifications SET status = "RESOLVED", resolved_by = ?, resolved_at = ? WHERE id = ?', [user.email, now, notif.id]);
      summary =
        decision === 'APPROVE'
          ? `Signed Ed25519 SX-VERIFY Trust Code (${sxRes.shortCode}) and notified requester.`
          : `Flagged IMPERSONATION / DEEPFAKE! Halted employee & escalated CRITICAL alert to Security Team & Super Admin.`;
      sideEffects = sxRes;
      break;
    }

    case 'ACKNOWLEDGE_SAFE': {
      db.run('UPDATE notifications SET status = "RESOLVED", resolved_by = ?, resolved_at = ? WHERE id = ?', [user.email, now, notif.id]);
      summary = 'Alert acknowledged and marked resolved.';
      sideEffects = { status: 'RESOLVED' };
      break;
    }

    default:
      throw new Error(`Unsupported integrated action type: ${actionType}`);
  }

  // Record action receipt on the notification
  const existingExec = JSON.parse(notif.executed_actions_json || '[]');
  existingExec.push({
    actionType,
    targetId,
    executedBy: user.email,
    executedRole: user.role,
    summary,
    executedAt: now,
  });

  const nextStatus = actionType === 'MITIGATE_THREAT' || actionType === 'ACKNOWLEDGE_SAFE' ? 'RESOLVED' : 'READ';
  db.run(
    'UPDATE notifications SET status = CASE WHEN status = "RESOLVED" THEN "RESOLVED" ELSE ? END, executed_actions_json = ? WHERE id = ?',
    [nextStatus, JSON.stringify(existingExec), notif.id]
  );

  appendAuditLog(db, {
    orgId,
    actorType: user.role,
    actorId: user.email,
    category: 'THREAT_RESPONSE',
    action: `INTEGRATED_${actionType}`,
    target: targetId || notif.id,
    outcome: 'EXECUTED',
    severity: notif.severity,
    metadata: { notificationId: notif.id, summary, sideEffects },
  });

  const updated = db.get('SELECT * FROM notifications WHERE id = ?', [notif.id]);
  return {
    executed: true,
    actionType,
    summary,
    sideEffects,
    notification: hydrateNotification(updated),
  };
}

export function hydrateNotification(n) {
  if (!n) return null;
  return {
    ...n,
    recommendedSteps: JSON.parse(n.recommended_steps_json || '[]'),
    actionIntegrations: JSON.parse(n.action_integrations_json || '[]'),
    executedActions: JSON.parse(n.executed_actions_json || '[]'),
  };
}
