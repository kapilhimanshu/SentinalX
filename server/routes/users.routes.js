import { Router } from 'express';
import crypto from 'node:crypto';
import { z } from 'zod';
import { getDb } from '../db/database.js';
import { config } from '../config.js';
import { requireAuth, requireRole } from '../middleware/auth.js';
import { hashPassword, randomId, sha256 } from '../crypto/vault.js';
import { appendAuditLog } from '../crypto/auditChain.js';

const router = Router();
router.use(requireAuth);
router.use(requireRole('SUPER_ADMIN', 'OWNER', 'SECURITY_ADMIN'));

const ALLOWED_ROLES = ['OWNER', 'SECURITY_ADMIN', 'ANALYST', 'USER'];

function generateTempPassword() {
  const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%';
  const bytes = crypto.randomBytes(14);
  let out = 'Sx!';
  for (let i = 0; i < 11; i++) {
    out += chars[bytes[i] % chars.length];
  }
  return out;
}

export function syncAndComputeSeatPool(db, orgId) {
  const org = db.get('SELECT * FROM organizations WHERE id = ?', [orgId]);
  const usedRow = db.get(
    `SELECT COUNT(*) as cnt FROM users WHERE org_id = ? AND license_assigned = 1 AND status != 'SUSPENDED'`,
    [orgId]
  );
  const now = new Date().toISOString();
  const invRow = db.get(
    `SELECT COUNT(*) as cnt FROM user_invites WHERE org_id = ? AND assign_license = 1 AND revoked = 0 AND accepted_at IS NULL AND expires_at > ?`,
    [orgId, now]
  );

  const usedLicenses = Number(usedRow?.cnt || 0);
  const reservedByInvites = Number(invRow?.cnt || 0);
  const purchasedLicenses = Number(org?.purchased_licenses || 0);
  const availableLicenses = Math.max(0, purchasedLicenses - usedLicenses - reservedByInvites);

  if (org && Number(org.used_licenses) !== usedLicenses) {
    db.run('UPDATE organizations SET used_licenses = ? WHERE id = ?', [usedLicenses, orgId]);
  }

  return { purchasedLicenses, usedLicenses, reservedByInvites, availableLicenses };
}

const createUserSchema = z.object({
  fullName: z.string().min(2).max(120),
  email: z.string().email(),
  role: z.enum(['OWNER', 'SECURITY_ADMIN', 'ANALYST', 'USER']).default('USER'),
  assignLicense: z.boolean().optional().default(true),
  temporaryPassword: z.string().min(10).optional(),
});

const inviteUserSchema = z.object({
  fullName: z.string().min(2).max(120),
  email: z.string().email(),
  role: z.enum(['OWNER', 'SECURITY_ADMIN', 'ANALYST', 'USER']).default('USER'),
  assignLicense: z.boolean().optional().default(true),
  expiresInDays: z.number().int().min(1).max(30).optional().default(7),
});

router.get('/', (req, res) => {
  const db = getDb();
  const seatPool = syncAndComputeSeatPool(db, req.orgId);

  const users = db
    .all(
      `SELECT id, org_id, email, full_name, role, mfa_enabled, profile_mode, status, license_assigned, must_change_password, invited_by, last_login, created_at
       FROM users WHERE org_id = ? ORDER BY created_at ASC`,
      [req.orgId]
    )
    .map((u) => {
      const devCount = db.get('SELECT COUNT(*) as cnt FROM devices WHERE org_id = ? AND LOWER(owner_email) = LOWER(?)', [
        req.orgId,
        u.email,
      ]);
      return {
        ...u,
        mfaEnabled: Boolean(u.mfa_enabled),
        licenseAssigned: Boolean(u.license_assigned),
        mustChangePassword: Boolean(u.must_change_password),
        deviceCount: Number(devCount?.cnt || 0),
      };
    });

  const invites = db
    .all(
      `SELECT id, email, full_name, role, assign_license, invited_by, expires_at, accepted_at, revoked, created_at
       FROM user_invites WHERE org_id = ? AND revoked = 0 AND accepted_at IS NULL ORDER BY created_at DESC`,
      [req.orgId]
    )
    .map((inv) => ({
      ...inv,
      assignLicense: Boolean(inv.assign_license),
      expired: new Date(inv.expires_at).getTime() <= Date.now(),
    }));

  res.json({ seatPool, users, invites });
});

// Direct Admin Provisioning: Create user with temporary password & assign license seat
router.post('/create', (req, res) => {
  try {
    const parsed = createUserSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid user data' });
    }

    const { fullName, email, role, assignLicense, temporaryPassword } = parsed.data;
    const db = getDb();

    if (role === 'OWNER' && !['SUPER_ADMIN', 'OWNER'].includes(req.user.role)) {
      return res.status(403).json({ error: 'Only an Owner or Super Admin can assign the OWNER role.' });
    }

    const existing = db.get('SELECT id FROM users WHERE LOWER(email) = LOWER(?)', [email]);
    if (existing) {
      return res.status(409).json({ error: 'A user with this email already exists.' });
    }

    const seatPool = syncAndComputeSeatPool(db, req.orgId);
    if (assignLicense && seatPool.availableLicenses < 1) {
      return res.status(402).json({
        code: 'SEATS_EXHAUSTED',
        error: 'No available SentinalX licenses left. Purchase additional licenses ($2/license flat via Razorpay) or reclaim an existing seat.',
        seatPool,
      });
    }

    const tempPassword = temporaryPassword || generateTempPassword();
    const userId = randomId('usr');
    const now = new Date().toISOString();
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
      `INSERT INTO users (id, org_id, email, full_name, role, password_hash, mfa_enabled, profile_mode, privacy_consent_json, status, license_assigned, must_change_password, invited_by, created_at)
       VALUES (?, ?, ?, ?, ?, ?, 0, 'WORK', ?, 'ACTIVE', ?, 1, ?, ?)`,
      [userId, req.orgId, email.toLowerCase(), fullName, role, hashPassword(tempPassword), defaultConsent, assignLicense ? 1 : 0, req.user.email, now]
    );

    const updatedPool = syncAndComputeSeatPool(db, req.orgId);

    appendAuditLog(db, {
      orgId: req.orgId,
      actorType: req.user.role,
      actorId: req.user.email,
      category: 'USER_ADMIN',
      action: 'USER_PROVISIONED_AND_LICENSE_ASSIGNED',
      target: email.toLowerCase(),
      outcome: 'SUCCESS',
      severity: 'INFO',
      metadata: { role, assignLicense, mustChangePassword: true },
    });

    const user = db.get(
      'SELECT id, org_id, email, full_name, role, status, license_assigned, must_change_password, invited_by, created_at FROM users WHERE id = ?',
      [userId]
    );

    res.status(201).json({
      user: {
        ...user,
        licenseAssigned: Boolean(user.license_assigned),
        mustChangePassword: Boolean(user.must_change_password),
      },
      temporaryPassword: tempPassword,
      loginUrl: config.appUrl,
      seatPool: updatedPool,
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Generate Signed One-Time Invite Link reserving 1 license seat
router.post('/invite', (req, res) => {
  try {
    const parsed = inviteUserSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid invite payload' });
    }

    const { fullName, email, role, assignLicense, expiresInDays } = parsed.data;
    const db = getDb();

    const existing = db.get('SELECT id FROM users WHERE LOWER(email) = LOWER(?)', [email]);
    if (existing) {
      return res.status(409).json({ error: 'A user with this email already exists.' });
    }

    const seatPool = syncAndComputeSeatPool(db, req.orgId);
    if (assignLicense && seatPool.availableLicenses < 1) {
      return res.status(402).json({
        code: 'SEATS_EXHAUSTED',
        error: 'All purchased licenses are currently allocated or reserved by pending invites. Add seats via Razorpay ($2/license flat).',
        seatPool,
      });
    }

    const rawToken = `sxinv_${randomId()}${randomId().slice(0, 8)}`;
    const tokenHash = sha256(rawToken);
    const id = randomId('inv');
    const now = new Date().toISOString();
    const expiresAt = new Date(Date.now() + expiresInDays * 86400 * 1000).toISOString();

    db.run(
      `INSERT INTO user_invites (id, org_id, email, full_name, role, token_hash, assign_license, invited_by, expires_at, revoked, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?)`,
      [id, req.orgId, email.toLowerCase(), fullName, role, tokenHash, assignLicense ? 1 : 0, req.user.email, expiresAt, now]
    );

    const updatedPool = syncAndComputeSeatPool(db, req.orgId);

    appendAuditLog(db, {
      orgId: req.orgId,
      actorType: req.user.role,
      actorId: req.user.email,
      category: 'USER_ADMIN',
      action: 'USER_INVITE_ISSUED',
      target: email.toLowerCase(),
      outcome: 'SUCCESS',
      severity: 'INFO',
      metadata: { role, assignLicense, expiresAt },
    });

    const origin = req.headers.origin || config.appUrl;
    res.status(201).json({
      invite: { id, email: email.toLowerCase(), fullName, role, assignLicense, expiresAt },
      inviteToken: rawToken,
      inviteUrl: `${origin}/?invite=${rawToken}`,
      seatPool: updatedPool,
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

router.delete('/invite/:id', (req, res) => {
  const db = getDb();
  const inv = db.get('SELECT * FROM user_invites WHERE id = ? AND org_id = ?', [req.params.id, req.orgId]);
  if (!inv) return res.status(404).json({ error: 'Invite not found' });

  db.run('UPDATE user_invites SET revoked = 1 WHERE id = ?', [inv.id]);
  const seatPool = syncAndComputeSeatPool(db, req.orgId);

  appendAuditLog(db, {
    orgId: req.orgId,
    actorType: req.user.role,
    actorId: req.user.email,
    category: 'USER_ADMIN',
    action: 'USER_INVITE_REVOKED',
    target: inv.email,
    outcome: 'REVOKED',
    severity: 'INFO',
  });

  res.json({ revoked: true, seatPool });
});

// Update User Role, License Assignment, or Active/Suspended Status
router.patch('/:id', (req, res) => {
  const db = getDb();
  const target = db.get('SELECT * FROM users WHERE id = ? AND org_id = ?', [req.params.id, req.orgId]);
  if (!target) return res.status(404).json({ error: 'User not found in your organization' });
  if (target.role === 'SUPER_ADMIN' && req.user.role !== 'SUPER_ADMIN') {
    return res.status(403).json({ error: 'Cannot modify a Super Admin account.' });
  }

  const nextRole = req.body.role && ALLOWED_ROLES.includes(req.body.role) ? req.body.role : target.role;
  const nextStatus = req.body.status === 'SUSPENDED' ? 'SUSPENDED' : req.body.status === 'ACTIVE' ? 'ACTIVE' : target.status;
  const nextLicense =
    req.body.licenseAssigned !== undefined ? (req.body.licenseAssigned ? 1 : 0) : target.license_assigned;

  // Prevent locking out the last active org admin/owner
  if (target.id === req.user.id && (nextStatus === 'SUSPENDED' || !['SUPER_ADMIN', 'OWNER', 'SECURITY_ADMIN'].includes(nextRole))) {
    return res.status(400).json({ error: 'You cannot suspend or remove admin privileges from your own account.' });
  }

  const wasConsumingSeat = Boolean(target.license_assigned) && target.status !== 'SUSPENDED';
  const willConsumeSeat = Boolean(nextLicense) && nextStatus !== 'SUSPENDED';

  if (!wasConsumingSeat && willConsumeSeat) {
    const pool = syncAndComputeSeatPool(db, req.orgId);
    if (pool.availableLicenses < 1) {
      return res.status(402).json({
        code: 'SEATS_EXHAUSTED',
        error: 'No available license seats left. Purchase more licenses ($2/license flat via Razorpay) first.',
        seatPool: pool,
      });
    }
  }

  db.run('UPDATE users SET role = ?, status = ?, license_assigned = ? WHERE id = ?', [
    nextRole,
    nextStatus,
    nextLicense,
    target.id,
  ]);

  // Immediately revoke sessions if suspended or license removed
  if (nextStatus === 'SUSPENDED' || !nextLicense) {
    db.run('UPDATE refresh_tokens SET revoked = 1 WHERE user_id = ? AND org_id = ?', [target.id, req.orgId]);
  }

  const seatPool = syncAndComputeSeatPool(db, req.orgId);

  appendAuditLog(db, {
    orgId: req.orgId,
    actorType: req.user.role,
    actorId: req.user.email,
    category: 'USER_ADMIN',
    action: 'USER_ASSIGNMENT_UPDATED',
    target: target.email,
    outcome: 'SUCCESS',
    severity: nextStatus === 'SUSPENDED' ? 'MEDIUM' : 'INFO',
    metadata: { role: nextRole, status: nextStatus, licenseAssigned: Boolean(nextLicense) },
  });

  res.json({
    user: {
      id: target.id,
      email: target.email,
      full_name: target.full_name,
      role: nextRole,
      status: nextStatus,
      licenseAssigned: Boolean(nextLicense),
    },
    seatPool,
  });
});

// Admin Reset User Password -> sets temporary password + forces password change on next login
router.post('/:id/reset-password', (req, res) => {
  const db = getDb();
  const target = db.get('SELECT * FROM users WHERE id = ? AND org_id = ?', [req.params.id, req.orgId]);
  if (!target) return res.status(404).json({ error: 'User not found' });

  const tempPassword = generateTempPassword();
  db.run('UPDATE users SET password_hash = ?, must_change_password = 1 WHERE id = ?', [
    hashPassword(tempPassword),
    target.id,
  ]);
  db.run('UPDATE refresh_tokens SET revoked = 1 WHERE user_id = ? AND org_id = ?', [target.id, req.orgId]);

  appendAuditLog(db, {
    orgId: req.orgId,
    actorType: req.user.role,
    actorId: req.user.email,
    category: 'USER_ADMIN',
    action: 'USER_PASSWORD_RESET_ISSUED',
    target: target.email,
    outcome: 'SUCCESS',
    severity: 'MEDIUM',
  });

  res.json({ email: target.email, temporaryPassword: tempPassword, mustChangePassword: true });
});

// Force Revoke All Active User Sessions
router.post('/:id/revoke-sessions', (req, res) => {
  const db = getDb();
  const target = db.get('SELECT * FROM users WHERE id = ? AND org_id = ?', [req.params.id, req.orgId]);
  if (!target) return res.status(404).json({ error: 'User not found' });

  db.run('UPDATE refresh_tokens SET revoked = 1 WHERE user_id = ? AND org_id = ?', [target.id, req.orgId]);

  appendAuditLog(db, {
    orgId: req.orgId,
    actorType: req.user.role,
    actorId: req.user.email,
    category: 'USER_ADMIN',
    action: 'USER_SESSIONS_REVOKED',
    target: target.email,
    outcome: 'SUCCESS',
    severity: 'MEDIUM',
  });

  res.json({ revoked: true, email: target.email });
});

export default router;
