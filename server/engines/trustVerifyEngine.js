import crypto from 'node:crypto';
import { getPassportKeyPair } from '../crypto/passport.js';
import { randomId } from '../crypto/vault.js';
import { appendAuditLog } from '../crypto/auditChain.js';
import { fireSecurityTrigger } from './notificationEngine.js';

const CODE_CHARS = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';

function generateShortTrustCode() {
  const bytes = crypto.randomBytes(6);
  let raw = '';
  for (let i = 0; i < 6; i++) {
    raw += CODE_CHARS[bytes[i] % CODE_CHARS.length];
  }
  return `SX-${raw.slice(0, 3)}-${raw.slice(3, 6)}`;
}

/**
 * Step 1 (1 tap by Employee): Request out-of-band cryptographic SX-VERIFY confirmation
 * from an executive/colleague before executing a high-risk payment, credential change, or urgent voice/email request.
 * Only used for high-risk actions — zero friction on routine tasks.
 */
export function createTrustVerification(db, { orgId, requester, targetEmail, actionSummary, amountOrScope = 'High-Risk Request' }) {
  const cleanTarget = String(targetEmail || '').trim().toLowerCase();
  if (!cleanTarget || !cleanTarget.includes('@')) {
    throw new Error('Enter the valid corporate email of the person you are verifying.');
  }
  if (!actionSummary || String(actionSummary).trim().length < 3) {
    throw new Error('Briefly describe the action being verified (e.g., Wire $48,500 to Vendor X).');
  }

  const targetUser = db.get('SELECT id, email, full_name, role FROM users WHERE org_id = ? AND LOWER(email) = LOWER(?)', [
    orgId,
    cleanTarget,
  ]);

  const id = randomId('sxv');
  const shortCode = generateShortTrustCode();
  const now = new Date().toISOString();
  const expiresAt = new Date(Date.now() + 5 * 60 * 1000).toISOString(); // 5-minute ephemeral window

  const payload = {
    verificationId: id,
    orgId,
    requesterEmail: requester.email,
    targetEmail: cleanTarget,
    actionSummary: String(actionSummary).trim(),
    amountOrScope: String(amountOrScope).trim(),
    shortCode,
    expiresAt,
  };

  db.run(
    `INSERT INTO trust_verifications (id, org_id, requester_user_id, requester_email, target_user_id, target_email, action_summary, amount_or_scope, short_code, status, payload_json, expires_at, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'PENDING', ?, ?, ?)`,
    [
      id, orgId, requester.id, requester.email, targetUser?.id || null, cleanTarget,
      payload.actionSummary, payload.amountOrScope, shortCode, JSON.stringify(payload), expiresAt, now,
    ]
  );

  // Deliver instant 1-tap notification to the real executive/target inside SentinalX (never via spoofable email!)
  if (targetUser) {
    const ntfId = randomId('ntf');
    db.run(
      `INSERT INTO notifications (id, org_id, recipient_user_id, recipient_role, threat_id, event_type, severity, title, message, recommended_steps_json, action_integrations_json, status, executed_actions_json, created_at)
       VALUES (?, ?, ?, ?, ?, 'SX_VERIFY_REQUEST', 'HIGH', ?, ?, ?, ?, 'UNREAD', '[]', ?)`,
      [
        ntfId,
        orgId,
        targetUser.id,
        targetUser.role === 'USER' ? 'USER' : 'ADMIN_GROUP',
        id,
        `1-Tap SX-VERIFY Check from ${requester.full_name}`,
        `${requester.email} is verifying whether YOU genuinely requested: "${payload.actionSummary}" (${payload.amountOrScope}). Tap below in 2 seconds.`,
        JSON.stringify([
          'If you genuinely requested this, tap Approve to issue a 5-minute Ed25519 Trust Code.',
          'If you did NOT send this request, tap FAKE / Impersonation to immediately stop the employee and alert Security.',
        ]),
        JSON.stringify([
          { type: 'APPROVE_SX_VERIFY', label: 'Yes — Sign SX-VERIFY Code', targetId: id, style: 'success' },
          { type: 'REJECT_SX_VERIFY', label: 'FAKE! Flag Impersonation / Deepfake', targetId: id, style: 'danger' },
        ]),
        now,
      ]
    );
  }

  appendAuditLog(db, {
    orgId,
    actorType: requester.role,
    actorId: requester.email,
    category: 'SX_VERIFY',
    action: 'TRUST_CODE_REQUESTED',
    target: `${cleanTarget} (${payload.amountOrScope})`,
    outcome: 'PENDING',
    severity: 'INFO',
    metadata: { verificationId: id, targetMatchedInOrg: Boolean(targetUser) },
  });

  return {
    id,
    status: 'PENDING',
    targetEmail: cleanTarget,
    targetMatchedInOrg: Boolean(targetUser),
    actionSummary: payload.actionSummary,
    amountOrScope: payload.amountOrScope,
    expiresAt,
    note: targetUser
      ? `1-tap verification sent directly to ${targetUser.full_name}'s authenticated SentinalX app (valid 5 min).`
      : 'Recipient email is not registered in your SentinalX org — treat urgent payment requests from external/unverified addresses as high risk.',
  };
}

/**
 * Step 2 (1 tap by Executive/Target): Cryptographically sign with Ed25519 OR Flag Impersonation/Deepfake!
 */
export function respondTrustVerification(db, { orgId, user, verificationId, decision }) {
  const rec = db.get('SELECT * FROM trust_verifications WHERE id = ? AND org_id = ?', [verificationId, orgId]);
  if (!rec) throw new Error('SX-VERIFY request not found.');

  if (rec.status !== 'PENDING') {
    return { alreadyResolved: true, verification: hydrateVerification(rec) };
  }

  if (new Date(rec.expires_at).getTime() <= Date.now()) {
    db.run('UPDATE trust_verifications SET status = "EXPIRED" WHERE id = ?', [rec.id]);
    throw new Error('This SX-VERIFY request has expired (5-minute security window). Request a fresh check.');
  }

  const isTarget = rec.target_user_id === user.id || rec.target_email.toLowerCase() === user.email.toLowerCase();
  const isSuperOrOwner = ['SUPER_ADMIN', 'OWNER'].includes(user.role);
  if (!isTarget && !isSuperOrOwner) {
    throw new Error('Only the named verifier (or org Owner/Super Admin) can sign or reject this SX-VERIFY request.');
  }

  const now = new Date().toISOString();
  const approve = String(decision).toUpperCase() === 'APPROVE';

  if (approve) {
    const { privateKey } = getPassportKeyPair();
    const signature = crypto.sign(null, Buffer.from(rec.payload_json, 'utf8'), privateKey).toString('base64url');
    db.run(
      'UPDATE trust_verifications SET status = "VERIFIED", ed25519_signature = ?, verified_at = ? WHERE id = ?',
      [signature, now, rec.id]
    );

    // Notify requester with their live Ed25519 signed SX-VERIFY code
    db.run(
      `INSERT INTO notifications (id, org_id, recipient_user_id, recipient_role, threat_id, event_type, severity, title, message, recommended_steps_json, action_integrations_json, status, executed_actions_json, created_at)
       VALUES (?, ?, ?, 'USER', ?, 'SX_VERIFY_APPROVED', 'INFO', ?, ?, ?, ?, 'UNREAD', '[]', ?)`,
      [
        randomId('ntf'),
        orgId,
        rec.requester_user_id,
        rec.id,
        `SX-VERIFY Confirmed: ${rec.short_code}`,
        `${user.full_name} cryptographically signed and confirmed "${rec.action_summary}" (${rec.amount_or_scope}). Ed25519 proof valid until ${rec.expires_at}.`,
        JSON.stringify([`Verified Trust Code: ${rec.short_code} — safe to proceed within the exact approved amount/scope.`]),
        JSON.stringify([{ type: 'ACKNOWLEDGE_SAFE', label: 'Acknowledge Verified Code', targetId: rec.id, style: 'success' }]),
        now,
      ]
    );

    appendAuditLog(db, {
      orgId,
      actorType: user.role,
      actorId: user.email,
      category: 'SX_VERIFY',
      action: 'TRUST_CODE_SIGNED_ED25519',
      target: `${rec.short_code} (${rec.action_summary})`,
      outcome: 'VERIFIED',
      severity: 'INFO',
      metadata: { verificationId: rec.id, requester: rec.requester_email },
    });

    return {
      status: 'VERIFIED',
      shortCode: rec.short_code,
      algorithm: 'Ed25519',
      signaturePreview: signature.slice(0, 28),
      verification: hydrateVerification(db.get('SELECT * FROM trust_verifications WHERE id = ?', [rec.id])),
    };
  }

  // REJECTED_IMPERSONATION -> Confirmed spoofing / deepfake attack!
  db.run('UPDATE trust_verifications SET status = "REJECTED_IMPERSONATION", verified_at = ? WHERE id = ?', [now, rec.id]);

  // Create correlated XDR threat + fire CRITICAL trigger to both Employee and Super Admin / Client Admin!
  const threatId = randomId('thr');
  db.run(
    `INSERT INTO threats (id, org_id, pillar, title, severity, status, source_entity, xdr_correlation_id, mitre_tactic, summary, recommended_action, created_at)
     VALUES (?, ?, 'USER', ?, 'CRITICAL', 'OPEN', ?, ?, 'TA0001 Impersonation / BEC', ?, ?, ?)`,
    [
      threatId,
      orgId,
      `CONFIRMED IMPERSONATION / DEEPFAKE: Spoofed ${rec.target_email}`,
      rec.requester_email,
      `XDR-SXV-${Date.now().toString().slice(-4)}`,
      `${user.full_name} confirmed via SX-VERIFY they NEVER sent "${rec.action_summary}" (${rec.amount_or_scope}) to ${rec.requester_email}.`,
      'Halt all transfers immediately, block attacker channel, and inspect email/call headers.',
      now,
    ]
  );

  fireSecurityTrigger(db, {
    orgId,
    eventType: 'ASSISTANT_THREAT_DETECTED',
    severity: 'CRITICAL',
    title: `STOP — CONFIRMED IMPERSONATION / DEEPFAKE (${rec.target_email})`,
    message: `${user.full_name} explicitly REJECTED your SX-VERIFY check for "${rec.action_summary}" (${rec.amount_or_scope}). Do NOT execute this payment or request!`,
    affectedUserId: rec.requester_user_id,
    threatId,
    userSteps: [
      'STOP immediately — do NOT send money, share OTPs, or reply to the attacker.',
      'Your Security Team & Super Admin have been alerted automatically.',
    ],
    adminSteps: [
      `Confirmed impersonation/deepfake targeting ${rec.requester_email} posing as ${rec.target_email}.`,
      'Dispatch signed SIEM alert and revoke employee sessions if any link/credential was touched.',
    ],
    adminActions: [
      { type: 'REVOKE_USER_SESSIONS', label: `Revoke ${rec.requester_email} Sessions`, targetId: rec.requester_user_id, style: 'danger' },
      { type: 'DISPATCH_SIEM_WEBHOOK', label: 'Send Signed SIEM Alert', targetId: threatId, style: 'neutral' },
      { type: 'MITIGATE_THREAT', label: 'Mark Incident Mitigated', targetId: threatId, style: 'success' },
    ],
  });

  appendAuditLog(db, {
    orgId,
    actorType: user.role,
    actorId: user.email,
    category: 'SX_VERIFY',
    action: 'IMPERSONATION_CONFIRMED_AND_BLOCKED',
    target: `${rec.requester_email} <- spoofed ${rec.target_email}`,
    outcome: 'REJECTED_IMPERSONATION',
    severity: 'CRITICAL',
    metadata: { verificationId: rec.id, threatId },
  });

  return {
    status: 'REJECTED_IMPERSONATION',
    threatId,
    verification: hydrateVerification(db.get('SELECT * FROM trust_verifications WHERE id = ?', [rec.id])),
  };
}

/**
 * Step 3 (Optional instant verification): Cryptographically verify a 6-character SX-VERIFY code.
 */
export function verifyShortTrustCode(db, orgId, shortCodeRaw) {
  const code = String(shortCodeRaw || '').trim().toUpperCase();
  const rec = db.get(
    'SELECT * FROM trust_verifications WHERE org_id = ? AND UPPER(short_code) = ? ORDER BY created_at DESC LIMIT 1',
    [orgId, code]
  );
  if (!rec) {
    return { valid: false, reason: 'Trust code not found in your organization.' };
  }
  if (rec.status !== 'VERIFIED' || !rec.ed25519_signature) {
    return { valid: false, status: rec.status, reason: `Code status is ${rec.status} (not cryptographically approved).` };
  }
  if (new Date(rec.expires_at).getTime() <= Date.now()) {
    return { valid: false, status: 'EXPIRED', reason: 'Trust code expired after its 5-minute window.' };
  }

  const { publicKey } = getPassportKeyPair();
  const sigValid = crypto.verify(
    null,
    Buffer.from(rec.payload_json, 'utf8'),
    publicKey,
    Buffer.from(rec.ed25519_signature, 'base64url')
  );

  return {
    valid: sigValid,
    algorithm: 'Ed25519',
    shortCode: rec.short_code,
    verifiedSigner: rec.target_email,
    actionSummary: rec.action_summary,
    amountOrScope: rec.amount_or_scope,
    expiresAt: rec.expires_at,
  };
}

export function hydrateVerification(rec) {
  if (!rec) return null;
  const expired = rec.status === 'PENDING' && new Date(rec.expires_at).getTime() <= Date.now();
  return {
    id: rec.id,
    requesterEmail: rec.requester_email,
    targetEmail: rec.target_email,
    actionSummary: rec.action_summary,
    amountOrScope: rec.amount_or_scope,
    shortCode: rec.status === 'VERIFIED' ? rec.short_code : null, // Only reveal signed code once Ed25519 approved!
    status: expired ? 'EXPIRED' : rec.status,
    algorithm: rec.ed25519_signature ? 'Ed25519' : null,
    expiresAt: rec.expires_at,
    verifiedAt: rec.verified_at,
    createdAt: rec.created_at,
  };
}
