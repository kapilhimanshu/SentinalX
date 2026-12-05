import { Router } from 'express';
import { z } from 'zod';
import { getDb } from '../db/database.js';
import {
  hashPassword,
  verifyPassword,
  randomId,
  sha256,
  generateTotpSecret,
  verifyTotp,
  encryptVault,
  decryptVault,
} from '../crypto/vault.js';
import { appendAuditLog } from '../crypto/auditChain.js';
import { signAccessToken, issueRefreshToken, setRefreshCookie, requireAuth } from '../middleware/auth.js';
import { syncAndComputeSeatPool } from './users.routes.js';

const router = Router();

const registerSchema = z.object({
  organizationName: z.string().min(2).max(120),
  fullName: z.string().min(2).max(120),
  email: z.string().email(),
  password: z.string().min(10, 'Password must be at least 10 characters with strong entropy'),
  initialLicenses: z.number().int().min(1).optional().default(1),
});

const loginSchema = z.object({
  email: z.string().email(),
  password: z.string().min(1),
  totpCode: z.string().optional(),
});

const acceptInviteSchema = z.object({
  token: z.string().min(10),
  fullName: z.string().min(2).max(120).optional(),
  password: z.string().min(10, 'Password must be at least 10 characters'),
});

const changePasswordSchema = z.object({
  currentPassword: z.string().min(1).optional(),
  newPassword: z.string().min(10, 'New password must be at least 10 characters'),
});

function sanitizeUser(user, org) {
  const canViewBilling = ['SUPER_ADMIN', 'OWNER', 'SECURITY_ADMIN'].includes(user.role);
  return {
    id: user.id,
    orgId: user.org_id,
    email: user.email,
    fullName: user.full_name,
    role: user.role,
    status: user.status || 'ACTIVE',
    licenseAssigned: user.license_assigned !== undefined ? Boolean(user.license_assigned) : true,
    mustChangePassword: Boolean(user.must_change_password),
    mfaEnabled: Boolean(user.mfa_enabled),
    profileMode: user.profile_mode,
    privacyConsent: JSON.parse(user.privacy_consent_json || '{}'),
    organization: org
      ? {
          id: org.id,
          name: org.name,
          domain: org.domain,
          // Never expose billing seat totals or billing status to standard non-admin users
          ...(canViewBilling
            ? {
                purchasedLicenses: org.purchased_licenses,
                usedLicenses: org.used_licenses,
                billingStatus: org.billing_status,
                planNote: org.plan_note,
              }
            : {}),
        }
      : null,
  };
}

router.post('/register', (req, res) => {
  try {
    const parsed = registerSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid registration data' });
    }

    const { organizationName, fullName, email, password, initialLicenses } = parsed.data;
    const db = getDb();
    const existing = db.get('SELECT id FROM users WHERE LOWER(email) = LOWER(?)', [email]);
    if (existing) {
      return res.status(409).json({ error: 'An account with this email already exists' });
    }

    const now = new Date().toISOString();
    const orgId = randomId('org');
    const userId = randomId('usr');
    const domain = email.split('@')[1].toLowerCase();

    db.run(
      `INSERT INTO organizations (id, name, domain, purchased_licenses, used_licenses, billing_status, plan_note, created_at)
       VALUES (?, ?, ?, ?, 1, 'TRIAL', 'Flat $2.00 USD / license — No bar, No volume discounts', ?)`,
      [orgId, organizationName, domain, initialLicenses, now]
    );

    const defaultConsent = JSON.stringify({
      explicitConsentGiven: true,
      localRedactionOnly: true,
      neverCollectPasswordsOrOtps: true,
      separatePersonalProfile: true,
      emailCompanionEnabled: true,
      browserCompanionEnabled: true,
      mobileShareSheetEnabled: true,
      breachMonitoringConsent: false,
      shadowAiAlertsEnabled: true,
    });

    db.run(
      `INSERT INTO users (id, org_id, email, full_name, role, password_hash, mfa_enabled, profile_mode, privacy_consent_json, status, license_assigned, must_change_password, last_login, created_at)
       VALUES (?, ?, ?, ?, 'OWNER', ?, 0, 'WORK', ?, 'ACTIVE', 1, 0, ?, ?)`,
      [userId, orgId, email.toLowerCase(), fullName, hashPassword(password), defaultConsent, now, now]
    );

    // Seed baseline deterministic policies & automated threat triggers for the new tenant
    const basePolicies = [
      ['Block AI Agent Exfiltration', 'Prevents AI agents from uploading confidential data externally.', 'AI_AGENT', ['AI_AGENT', 'SCRIPT'], { dataSensitivityIn: ['CONFIDENTIAL', 'RESTRICTED'], destinationNotTrusted: true, actionIn: ['upload_external', 'http_post_external'] }, 'DENY', 10],
      ['Require Approval for Payment Initiation', 'Requires human approval before any payment or wire transfer.', 'ACTION', ['AI_AGENT', 'HUMAN', 'APP', 'SCRIPT'], { actionIn: ['initiate_payment', 'wire_transfer'] }, 'REQUIRE_APPROVAL', 15],
      ['Block Customer PII to Unapproved AI', 'Blocks uploading PII to shadow AI tools.', 'USER', ['HUMAN', 'APP'], { dataSensitivityIn: ['CONFIDENTIAL', 'RESTRICTED'], destinationCategory: 'UNAPPROVED_AI' }, 'DENY', 20],
    ];
    for (const p of basePolicies) {
      db.run(
        `INSERT INTO policies (id, org_id, name, description, pillar, actor_types_json, condition_json, effect, priority, enabled, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)`,
        [randomId('pol'), orgId, p[0], p[1], p[2], JSON.stringify(p[3]), JSON.stringify(p[4]), p[5], p[6], now]
      );
    }

    const baseTriggers = [
      ['Shadow AI & Policy Deny Alert', 'Notifies affected user and client admins whenever a sensitive action is blocked.', 'ACTION_DENIED', 'HIGH', ['USER', 'OWNER', 'SECURITY_ADMIN', 'SUPER_ADMIN'], ['DISPATCH_SIEM_WEBHOOK']],
      ['Assistant X Threat Escalation', 'Delivers recommended next steps to the user and escalates critical phishing/scams to admins.', 'ASSISTANT_THREAT_DETECTED', 'MEDIUM', ['USER', 'ANALYST', 'OWNER', 'SUPER_ADMIN'], ['CREATE_XDR_THREAT']],
    ];
    for (const tr of baseTriggers) {
      db.run(
        `INSERT INTO trigger_rules (id, org_id, name, description, event_type, min_severity, notify_roles_json, auto_actions_json, dispatch_siem, enabled, fired_count, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, 1, 0, ?)`,
        [randomId('trg'), orgId, tr[0], tr[1], tr[2], tr[3], JSON.stringify(tr[4]), JSON.stringify(tr[5]), now]
      );
    }

    appendAuditLog(db, {
      orgId,
      actorType: 'USER',
      actorId: email.toLowerCase(),
      category: 'AUTH',
      action: 'TENANT_REGISTERED',
      target: organizationName,
      outcome: 'SUCCESS',
      severity: 'INFO',
      metadata: { initialLicenses },
    });

    const user = db.get('SELECT * FROM users WHERE id = ?', [userId]);
    const org = db.get('SELECT * FROM organizations WHERE id = ?', [orgId]);
    const accessToken = signAccessToken(user);
    const { rawToken } = issueRefreshToken(db, user);
    setRefreshCookie(res, rawToken);

    res.status(201).json({ accessToken, user: sanitizeUser(user, org) });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

router.post('/login', (req, res) => {
  try {
    const parsed = loginSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: 'Valid email and password are required' });
    }

    const { email, password, totpCode } = parsed.data;
    const db = getDb();
    const user = db.get('SELECT * FROM users WHERE LOWER(email) = LOWER(?)', [email]);
    if (!user || !verifyPassword(password, user.password_hash)) {
      return res.status(401).json({ error: 'Invalid email or password' });
    }

    if (user.status === 'SUSPENDED') {
      return res.status(403).json({ error: 'This account has been suspended by your organization admin.' });
    }
    if (!user.license_assigned && !['OWNER', 'SUPER_ADMIN'].includes(user.role)) {
      return res.status(403).json({ error: 'No active SentinalX license is assigned to your account. Contact your organization admin.' });
    }

    if (user.mfa_enabled) {
      if (!totpCode) {
        return res.status(200).json({ mfaRequired: true, message: 'Enter your 6-digit TOTP authenticator code' });
      }
      const secret = decryptVault(user.mfa_secret_enc, `mfa:${user.id}`);
      if (!verifyTotp(secret, totpCode)) {
        return res.status(401).json({ error: 'Invalid 6-digit MFA code' });
      }
    }

    db.run('UPDATE users SET last_login = ? WHERE id = ?', [new Date().toISOString(), user.id]);

    const org = db.get('SELECT * FROM organizations WHERE id = ?', [user.org_id]);
    const accessToken = signAccessToken(user);
    const { rawToken } = issueRefreshToken(db, user);
    setRefreshCookie(res, rawToken);

    appendAuditLog(db, {
      orgId: user.org_id,
      actorType: user.role,
      actorId: user.email,
      category: 'AUTH',
      action: 'LOGIN_SUCCESS',
      target: 'Web/Mobile Console',
      outcome: 'SUCCESS',
      severity: 'INFO',
      metadata: { mfaUsed: Boolean(user.mfa_enabled), role: user.role },
    });

    res.json({ accessToken, user: sanitizeUser(user, org) });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Public Invite Preview (used when an invited employee clicks their signed invite link)
router.get('/invite/:token', (req, res) => {
  const db = getDb();
  const tokenHash = sha256(req.params.token);
  const inv = db.get('SELECT * FROM user_invites WHERE token_hash = ?', [tokenHash]);
  if (!inv || inv.revoked || inv.accepted_at) {
    return res.status(404).json({ error: 'Invite link is invalid, revoked, or already used.' });
  }
  if (new Date(inv.expires_at).getTime() <= Date.now()) {
    return res.status(410).json({ error: 'Invite link has expired. Ask your organization admin for a new link.' });
  }
  const org = db.get('SELECT name, domain FROM organizations WHERE id = ?', [inv.org_id]);
  res.json({
    email: inv.email,
    fullName: inv.full_name,
    role: inv.role,
    organizationName: org?.name || 'SentinalX Tenant',
    expiresAt: inv.expires_at,
  });
});

// Accept Signed Invite Link -> Create Licensed User & Sign In
router.post('/accept-invite', (req, res) => {
  try {
    const parsed = acceptInviteSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid invite acceptance payload' });
    }

    const { token, fullName, password } = parsed.data;
    const db = getDb();
    const inv = db.get('SELECT * FROM user_invites WHERE token_hash = ?', [sha256(token)]);
    if (!inv || inv.revoked || inv.accepted_at) {
      return res.status(400).json({ error: 'Invite link is invalid, revoked, or already accepted.' });
    }
    if (new Date(inv.expires_at).getTime() <= Date.now()) {
      return res.status(410).json({ error: 'Invite link has expired.' });
    }

    const existing = db.get('SELECT id FROM users WHERE LOWER(email) = LOWER(?)', [inv.email]);
    if (existing) {
      return res.status(409).json({ error: 'An account for this email already exists.' });
    }

    const now = new Date().toISOString();
    const userId = randomId('usr');
    const defaultConsent = JSON.stringify({
      explicitConsentGiven: true,
      localRedactionOnly: true,
      neverCollectPasswordsOrOtps: true,
      separatePersonalProfile: true,
      emailCompanionEnabled: true,
      browserCompanionEnabled: true,
      mobileShareSheetEnabled: true,
      breachMonitoringConsent: false,
      shadowAiAlertsEnabled: true,
    });

    db.run(
      `INSERT INTO users (id, org_id, email, full_name, role, password_hash, mfa_enabled, profile_mode, privacy_consent_json, status, license_assigned, must_change_password, invited_by, last_login, created_at)
       VALUES (?, ?, ?, ?, ?, ?, 0, 'WORK', ?, 'ACTIVE', ?, 0, ?, ?, ?)`,
      [
        userId, inv.org_id, inv.email.toLowerCase(), fullName || inv.full_name, inv.role,
        hashPassword(password), defaultConsent, inv.assign_license, inv.invited_by, now, now,
      ]
    );

    db.run('UPDATE user_invites SET accepted_at = ? WHERE id = ?', [now, inv.id]);
    syncAndComputeSeatPool(db, inv.org_id);

    appendAuditLog(db, {
      orgId: inv.org_id,
      actorType: inv.role,
      actorId: inv.email.toLowerCase(),
      category: 'USER_ADMIN',
      action: 'USER_INVITE_ACCEPTED',
      target: inv.email.toLowerCase(),
      outcome: 'SUCCESS',
      severity: 'INFO',
      metadata: { invitedBy: inv.invited_by, role: inv.role },
    });

    const user = db.get('SELECT * FROM users WHERE id = ?', [userId]);
    const org = db.get('SELECT * FROM organizations WHERE id = ?', [inv.org_id]);
    const accessToken = signAccessToken(user);
    const { rawToken } = issueRefreshToken(db, user);
    setRefreshCookie(res, rawToken);

    res.status(201).json({ accessToken, user: sanitizeUser(user, org) });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Change Password (handles mandatory first-login password change for admin-provisioned accounts)
router.post('/change-password', requireAuth, (req, res) => {
  const parsed = changePasswordSchema.safeParse(req.body);
  if (!parsed.success) {
    return res.status(400).json({ error: parsed.error.issues[0]?.message || 'Strong password required (min 10 chars)' });
  }

  const db = getDb();
  const fullUser = db.get('SELECT * FROM users WHERE id = ?', [req.user.id]);
  if (!fullUser.must_change_password) {
    if (!parsed.data.currentPassword || !verifyPassword(parsed.data.currentPassword, fullUser.password_hash)) {
      return res.status(401).json({ error: 'Current password is incorrect.' });
    }
  }

  db.run('UPDATE users SET password_hash = ?, must_change_password = 0 WHERE id = ?', [
    hashPassword(parsed.data.newPassword),
    req.user.id,
  ]);

  appendAuditLog(db, {
    orgId: req.orgId,
    actorType: req.user.role,
    actorId: req.user.email,
    category: 'AUTH',
    action: 'PASSWORD_UPDATED',
    target: req.user.email,
    outcome: 'SUCCESS',
    severity: 'INFO',
  });

  const updated = db.get('SELECT * FROM users WHERE id = ?', [req.user.id]);
  const org = db.get('SELECT * FROM organizations WHERE id = ?', [req.orgId]);
  res.json({ updated: true, user: sanitizeUser(updated, org) });
});

router.post('/refresh', (req, res) => {
  const raw = req.cookies?.sx_refresh;
  if (!raw) return res.status(401).json({ error: 'No refresh token' });

  const db = getDb();
  const tokenHash = sha256(raw);
  const stored = db.get('SELECT * FROM refresh_tokens WHERE token_hash = ? AND revoked = 0', [tokenHash]);
  if (!stored || new Date(stored.expires_at).getTime() <= Date.now()) {
    return res.status(401).json({ error: 'Refresh token expired or revoked' });
  }

  db.run('UPDATE refresh_tokens SET revoked = 1 WHERE id = ?', [stored.id]);
  const user = db.get('SELECT * FROM users WHERE id = ?', [stored.user_id]);
  if (!user || user.status === 'SUSPENDED' || (!user.license_assigned && !['OWNER', 'SUPER_ADMIN'].includes(user.role))) {
    return res.status(401).json({ error: 'User account inactive or unlicensed' });
  }

  const org = db.get('SELECT * FROM organizations WHERE id = ?', [user.org_id]);
  const accessToken = signAccessToken(user);
  const { rawToken } = issueRefreshToken(db, user);
  setRefreshCookie(res, rawToken);

  res.json({ accessToken, user: sanitizeUser(user, org) });
});

router.post('/logout', (req, res) => {
  const raw = req.cookies?.sx_refresh;
  if (raw) {
    const db = getDb();
    db.run('UPDATE refresh_tokens SET revoked = 1 WHERE token_hash = ?', [sha256(raw)]);
  }
  res.clearCookie('sx_refresh', { path: '/api/auth' });
  res.json({ ok: true });
});

router.get('/me', requireAuth, (req, res) => {
  const db = getDb();
  const org = db.get('SELECT * FROM organizations WHERE id = ?', [req.orgId]);
  res.json({ user: sanitizeUser(req.user, org) });
});

// TOTP MFA Enrollment
router.post('/mfa/setup', requireAuth, (req, res) => {
  const db = getDb();
  const secret = generateTotpSecret();
  const encrypted = encryptVault(secret, `mfa:${req.user.id}`);
  db.run('UPDATE users SET mfa_secret_enc = ? WHERE id = ?', [encrypted, req.user.id]);
  const otpauthUrl = `otpauth://totp/SentinalX:${encodeURIComponent(req.user.email)}?secret=${secret}&issuer=SentinalX`;
  res.json({ secret, otpauthUrl });
});

router.post('/mfa/verify', requireAuth, (req, res) => {
  const db = getDb();
  const user = db.get('SELECT * FROM users WHERE id = ?', [req.user.id]);
  if (!user?.mfa_secret_enc) {
    return res.status(400).json({ error: 'Run MFA setup first' });
  }
  const secret = decryptVault(user.mfa_secret_enc, `mfa:${user.id}`);
  if (!verifyTotp(secret, req.body?.code)) {
    return res.status(400).json({ error: 'Invalid TOTP verification code' });
  }
  db.run('UPDATE users SET mfa_enabled = 1 WHERE id = ?', [req.user.id]);
  appendAuditLog(db, {
    orgId: req.orgId,
    actorType: req.user.role,
    actorId: req.user.email,
    category: 'SECURITY',
    action: 'TOTP_MFA_ENABLED',
    target: req.user.email,
    outcome: 'SUCCESS',
    severity: 'INFO',
  });
  res.json({ mfaEnabled: true });
});

// Privacy & Consent + Work/Personal Profile Separation
router.patch('/privacy', requireAuth, (req, res) => {
  const db = getDb();
  const current = JSON.parse(req.user.privacy_consent_json || '{}');
  const updated = {
    ...current,
    ...(req.body?.privacyConsent || {}),
    neverCollectPasswordsOrOtps: true,
  };
  const profileMode = req.body?.profileMode === 'PERSONAL' ? 'PERSONAL' : 'WORK';

  db.run(
    'UPDATE users SET profile_mode = ?, privacy_consent_json = ? WHERE id = ?',
    [profileMode, JSON.stringify(updated), req.user.id]
  );

  appendAuditLog(db, {
    orgId: req.orgId,
    actorType: req.user.role,
    actorId: req.user.email,
    category: 'PRIVACY',
    action: 'PRIVACY_PREFERENCES_UPDATED',
    target: `Profile:${profileMode}`,
    outcome: 'SUCCESS',
    severity: 'INFO',
    metadata: { profileMode, localRedactionOnly: updated.localRedactionOnly },
  });

  res.json({ profileMode, privacyConsent: updated });
});

export default router;
