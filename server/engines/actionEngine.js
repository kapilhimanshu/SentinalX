import { performance } from 'node:perf_hooks';
import { verifyAgentPassport, mintScopedJitCredential } from '../crypto/passport.js';
import { appendAuditLog } from '../crypto/auditChain.js';
import { randomId } from '../crypto/vault.js';
import { fireSecurityTrigger } from './notificationEngine.js';
import { streamToClickHouse } from '../infra/scaleAdapters.js';
import { publishSecurityEvent } from '../infra/redisBus.js';

const TRUSTED_DESTINATIONS = [
  'internal://',
  'https://sentinalx.io',
  'https://enterprise-ai.sentinalx.io',
  'https://github.com/sentinalx',
  'https://drive.google.com/a/sentinalx.io',
];

const UNAPPROVED_AI_DOMAINS = [
  'free-ai-chat',
  'unapproved-ai',
  'random-llm',
  'paste-bin',
  'public-gpt-clone',
  'chatgpt.com',
  'claude.ai',
  'deepseek.com',
];

function classifyDestination(dest = '') {
  const lower = String(dest).toLowerCase();
  if (TRUSTED_DESTINATIONS.some((prefix) => lower.startsWith(prefix))) {
    return { trusted: true, category: 'TRUSTED_INTERNAL' };
  }
  if (UNAPPROVED_AI_DOMAINS.some((dom) => lower.includes(dom))) {
    return { trusted: false, category: 'UNAPPROVED_AI' };
  }
  if (lower.startsWith('swift://') || lower.includes('bank') || lower.includes('wire') || lower.includes('payment')) {
    return { trusted: false, category: 'FINANCIAL_RAIL' };
  }
  return { trusted: false, category: 'EXTERNAL_UNKNOWN' };
}

function matchesPolicy(policy, ctx) {
  let actorTypes = [];
  let cond = {};
  try {
    actorTypes = JSON.parse(policy.actor_types_json);
    cond = JSON.parse(policy.condition_json);
  } catch {
    return false;
  }

  if (actorTypes.length && !actorTypes.includes(ctx.actorType)) return false;

  if (cond.actionIn && !cond.actionIn.includes(ctx.actionType)) return false;
  if (cond.dataSensitivityIn && !cond.dataSensitivityIn.includes(ctx.dataSensitivity)) return false;
  if (cond.businessImpactIn && !cond.businessImpactIn.includes(ctx.businessImpact)) return false;
  if (cond.destinationNotTrusted && ctx.destInfo.trusted) return false;
  if (cond.destinationCategory && ctx.destInfo.category !== cond.destinationCategory) return false;
  if (cond.minDeviceTrust !== undefined && ctx.deviceTrust >= cond.minDeviceTrust) return false;

  return true;
}

/**
 * Deterministic Unified Action Security Engine.
 * Mediates AI Agents, Human Users, Scripts, and Conventional Applications through one policy layer.
 * Note: Advisory AI context NEVER overrides deterministic policy enforcement.
 */
export function evaluateAction(db, orgId, input, { dryRun = false } = {}) {
  const start = performance.now();

  const ctx = {
    actorType: String(input.actorType || 'AI_AGENT').toUpperCase(),
    actorId: String(input.actorId || 'unknown'),
    actorName: String(input.actorName || input.actorId || 'Unknown Actor'),
    channel: String(input.channel || 'API_GATEWAY').toUpperCase(),
    actionType: String(input.actionType || 'unknown_action'),
    resource: String(input.resource || 'unspecified'),
    destination: String(input.destination || 'internal://unspecified'),
    dataSensitivity: String(input.dataSensitivity || 'INTERNAL').toUpperCase(),
    businessImpact: String(input.businessImpact || 'MEDIUM').toUpperCase(),
    taskScope: String(input.taskScope || 'general'),
    deviceTrust: Number(input.deviceTrust ?? 92),
    deviceIsolated: Boolean(input.deviceIsolated),
  };

  ctx.destInfo = classifyDestination(ctx.destination);

  let decision = 'ALLOW';
  let matchedPolicy = null;
  let reasons = [];
  let jitCredential = null;
  let passportVerification = null;

  // 1. Check Device Isolation Gate (Zero-Trust Endpoint Foundation)
  if (ctx.deviceIsolated) {
    decision = 'DENY';
    reasons.push('Source endpoint is currently isolated by EDR containment.');
  }

  // 2. Check AI Agent Identity, Kill-Switch, Sandbox & Ed25519 Digital Passport
  if (ctx.actorType === 'AI_AGENT') {
    const agent = db.get('SELECT * FROM ai_agents WHERE org_id = ? AND (id = ? OR name = ?)', [orgId, ctx.actorId, ctx.actorId]);
    if (agent) {
      ctx.actorId = agent.id;
      ctx.actorName = agent.name;
      ctx.taskScope = input.taskScope || agent.task_scope;

      if (agent.status === 'KILLED' || agent.status === 'SUSPENDED') {
        decision = 'DENY';
        reasons.push(`AI Agent "${agent.name}" is currently ${agent.status} via Kill Switch.`);
      } else if (!agent.approved) {
        decision = 'DENY';
        reasons.push(`AI Agent "${agent.name}" is an unapproved shadow agent.`);
      }

      // Cryptographically verify Ed25519 Digital Passport
      if (agent.passport_claims_json && agent.passport_signature) {
        const claims = JSON.parse(agent.passport_claims_json);
        passportVerification = verifyAgentPassport(claims, agent.passport_signature, Boolean(agent.passport_revoked));
        if (!passportVerification.valid) {
          decision = 'DENY';
          reasons.push(
            `Ed25519 Digital Passport verification failed (${passportVerification.revoked ? 'REVOKED' : passportVerification.expired ? 'EXPIRED' : 'INVALID_SIGNATURE'}).`
          );
        } else {
          // Verify task scope vs requested destructive/external action
          const isReadOnlyScope = /readonly|summarize|review|read_only/i.test(claims.taskScope || '');
          const isWriteOrExfil = /write|delete|upload_external|initiate_payment|wire|grant_write|export/i.test(ctx.actionType);
          if (isReadOnlyScope && isWriteOrExfil) {
            reasons.push(`Requested action "${ctx.actionType}" exceeds verified passport task scope "${claims.taskScope}".`);
          }
        }
      }
    }
  }

  // 3. Evaluate Deterministic Org Policies in Priority Order (lowest priority number first)
  if (decision !== 'DENY') {
    const policies = db.all(
      'SELECT * FROM policies WHERE org_id = ? AND enabled = 1 ORDER BY priority ASC',
      [orgId]
    );

    for (const pol of policies) {
      if (matchesPolicy(pol, ctx)) {
        matchedPolicy = pol;
        decision = pol.effect; // DENY | RESTRICT | REQUIRE_APPROVAL | ALLOW
        reasons.push(`Enforced deterministic policy: "${pol.name}" (${pol.effect}).`);
        break;
      }
    }
  }

  // 4. Check Honeytoken / Deception Trap
  const decoy = db.get(
    'SELECT * FROM deception_tokens WHERE org_id = ? AND status = "ARMED" AND (LOWER(?) LIKE "%" || LOWER(label) || "%" OR LOWER(?) LIKE "%payroll%" OR LOWER(?) LIKE "%creds_backup%")',
    [orgId, ctx.resource, ctx.actionType, ctx.resource]
  );
  if (decoy && (ctx.actionType.includes('payroll') || ctx.resource.includes('creds_backup'))) {
    decision = 'DENY';
    reasons.push(`DECEPTION HONEYTOKEN TRIGGERED ("${decoy.label}"): High-confidence malicious or compromised actor detected.`);
    if (!dryRun) {
      db.run(
        'UPDATE deception_tokens SET triggered_count = triggered_count + 1, status = "TRIGGERED", last_triggered = ? WHERE id = ?',
        [new Date().toISOString(), decoy.id]
      );
    }
  }

  // 5. Generate Advisory Explanation (context helper, never overrides deterministic policy)
  let advisorySummary = reasons.join(' ');
  if (decision === 'ALLOW') {
    advisorySummary = `Allowed: Verified identity, scope "${ctx.taskScope}", device trust (${ctx.deviceTrust}/100), and policy compliance.`;
    // Mint short-lived JIT credential for AI agent execution
    if (ctx.actorType === 'AI_AGENT' && !dryRun) {
      const agent = db.get('SELECT passport_id FROM ai_agents WHERE org_id = ? AND id = ?', [orgId, ctx.actorId]);
      jitCredential = mintScopedJitCredential({
        orgId,
        agentId: ctx.actorId,
        passportId: agent?.passport_id || 'psp_ephemeral',
        allowedTool: ctx.actionType,
        allowedResource: ctx.resource,
        ttlSeconds: 300,
      });
    }
  } else if (decision === 'RESTRICT') {
    advisorySummary += ' Downgraded to temporary scoped read-only grant; broader write access requires explicit human approval.';
  } else if (decision === 'REQUIRE_APPROVAL') {
    advisorySummary += ' Held in Human-in-the-Loop Approval Queue pending verified owner/admin approval.';
  }

  const latencyMs = Number((performance.now() - start).toFixed(2));
  const eventId = randomId('act');
  const createdAt = new Date().toISOString();
  const approvalStatus = decision === 'REQUIRE_APPROVAL' ? 'PENDING' : null;

  if (!dryRun) {
    db.run(
      `INSERT INTO action_events (id, org_id, actor_type, actor_id, actor_name, channel, action_type, resource, destination, data_sensitivity, business_impact, task_scope, device_trust, decision, policy_id, policy_name, advisory_summary, latency_ms, approval_status, approved_by, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [
        eventId, orgId, ctx.actorType, ctx.actorId, ctx.actorName, ctx.channel,
        ctx.actionType, ctx.resource, ctx.destination, ctx.dataSensitivity,
        ctx.businessImpact, ctx.taskScope, ctx.deviceTrust, decision,
        matchedPolicy?.id || null, matchedPolicy?.name || 'Passport & Trust Gate',
        advisorySummary, latencyMs, approvalStatus, null, createdAt,
      ]
    );

    appendAuditLog(db, {
      orgId,
      actorType: ctx.actorType,
      actorId: ctx.actorId,
      category: 'ACTION_ENGINE',
      action: `ACTION_${decision}`,
      target: `${ctx.actionType} -> ${ctx.resource} (${ctx.destination})`,
      outcome: decision,
      severity: decision === 'DENY' ? 'HIGH' : decision === 'REQUIRE_APPROVAL' ? 'MEDIUM' : 'INFO',
      metadata: {
        eventId,
        channel: ctx.channel,
        policyId: matchedPolicy?.id || null,
        latencyMs,
        dataSensitivity: ctx.dataSensitivity,
        businessImpact: ctx.businessImpact,
      },
    });

    // Stream Action Firewall telemetry asynchronously to ClickHouse + Redis 7 Event Bus
    streamToClickHouse('action_firewall_events', {
      org_id: orgId,
      actor_type: ctx.actorType,
      actor_id: ctx.actorId,
      channel: ctx.channel,
      action_type: ctx.actionType,
      destination: ctx.destination,
      data_sensitivity: ctx.dataSensitivity,
      decision,
      policy_id: matchedPolicy?.id || 'default',
      latency_ms: latencyMs,
    }).catch(() => {});

    if (decision !== 'ALLOW') {
      publishSecurityEvent(orgId, `ACTION_${decision}`, {
        eventId,
        actorType: ctx.actorType,
        actorName: ctx.actorName,
        actionType: ctx.actionType,
        destination: ctx.destination,
      }).catch(() => {});
    }

    // Automatically fire real-time Threat Triggers & Role-Tailored Notifications on DENY / RESTRICT / REQUIRE_APPROVAL / Honeytoken
    if (decision !== 'ALLOW') {
      const isHoneytoken = Boolean(decoy && (ctx.actionType.includes('payroll') || ctx.resource.includes('creds_backup')));
      const eventType = isHoneytoken
        ? 'HONEYTOKEN_TRIGGERED'
        : decision === 'REQUIRE_APPROVAL'
        ? 'ACTION_APPROVAL_REQUIRED'
        : 'ACTION_DENIED';
      const sev = isHoneytoken || ctx.businessImpact === 'CRITICAL' ? 'CRITICAL' : 'HIGH';

      const adminActions = [];
      if (decision === 'REQUIRE_APPROVAL') {
        adminActions.push(
          { type: 'DENY_ACTION', label: 'Deny Action', targetId: eventId, style: 'danger' },
          { type: 'APPROVE_ACTION', label: 'Approve Once', targetId: eventId, style: 'success' }
        );
      }
      if (ctx.actorType === 'AI_AGENT') {
        adminActions.push(
          { type: 'KILL_AGENT', label: `Kill Agent (${ctx.actorName})`, targetId: ctx.actorId, style: 'danger' },
          { type: 'SANDBOX_AGENT', label: 'Sandbox Agent', targetId: ctx.actorId, style: 'primary' }
        );
      }
      adminActions.push(
        { type: 'DISPATCH_SIEM_WEBHOOK', label: 'Send Signed SIEM Alert', targetId: eventId, style: 'neutral' },
        { type: 'MITIGATE_THREAT', label: 'Mark Resolved', targetId: eventId, style: 'success' }
      );

      fireSecurityTrigger(db, {
        orgId,
        eventType,
        severity: sev,
        title: `${decision}: ${ctx.actorName} attempted ${ctx.actionType}`,
        message: `${advisorySummary} Target: ${ctx.resource} -> ${ctx.destination}.`,
        affectedEmail: ctx.actorType === 'HUMAN' ? ctx.actorId : null,
        userSteps: [
          `Your action "${ctx.actionType}" on "${ctx.resource}" was mediated as ${decision} by enterprise security policy.`,
          'Use an approved internal service or request explicit admin approval before retrying.',
        ],
        adminSteps: [
          `Inspect ${ctx.actorType} "${ctx.actorName}" (${ctx.channel}) attempting "${ctx.actionType}" -> ${ctx.destination}.`,
          decision === 'REQUIRE_APPROVAL'
            ? 'Verify out-of-band before approving, or deny immediately if unauthorized.'
            : 'Execute Kill Switch / Sandbox if this AI agent or endpoint appears compromised.',
        ],
        adminActions,
      });
    }
  }

  return {
    id: eventId,
    decision,
    policyId: matchedPolicy?.id || null,
    policyName: matchedPolicy?.name || 'Default Zero-Trust Gate',
    advisorySummary,
    reasons,
    latencyMs,
    sub100msTargetMet: latencyMs < 100,
    approvalStatus,
    passportVerification,
    jitCredential,
    dryRun,
    createdAt,
  };
}
