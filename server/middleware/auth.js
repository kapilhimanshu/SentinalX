import jwt from 'jsonwebtoken';
import { config } from '../config.js';
import { getDb } from '../db/database.js';
import { sha256, randomId } from '../crypto/vault.js';

export function signAccessToken(user) {
  return jwt.sign(
    {
      sub: user.id,
      orgId: user.org_id,
      email: user.email,
      role: user.role,
      fullName: user.full_name,
    },
    config.jwtAccessSecret,
    { expiresIn: config.accessTokenTtl }
  );
}

export function issueRefreshToken(db, user) {
  const rawToken = `sxr_${randomId()}${randomId()}`;
  const tokenHash = sha256(rawToken);
  const expiresAt = new Date(Date.now() + config.refreshTokenTtlDays * 86400 * 1000).toISOString();
  db.run(
    `INSERT INTO refresh_tokens (id, user_id, org_id, token_hash, expires_at, revoked, created_at)
     VALUES (?, ?, ?, ?, ?, 0, ?)`,
    [randomId('rtk'), user.id, user.org_id, tokenHash, expiresAt, new Date().toISOString()]
  );
  return { rawToken, expiresAt };
}

export function setRefreshCookie(res, rawToken) {
  res.cookie('sx_refresh', rawToken, {
    httpOnly: true,
    secure: config.isProd,
    sameSite: 'lax',
    path: '/api/auth',
    maxAge: config.refreshTokenTtlDays * 86400 * 1000,
  });
}

export function requireAuth(req, res, next) {
  try {
    const authHeader = req.headers.authorization || '';
    const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : null;
    if (!token) {
      return res.status(401).json({ error: 'Authentication required' });
    }

    const decoded = jwt.verify(token, config.jwtAccessSecret);
    const db = getDb();
    const user = db.get(
      `SELECT id, org_id, email, full_name, role, mfa_enabled, profile_mode, privacy_consent_json,
              status, license_assigned, must_change_password, invited_by, last_login
       FROM users WHERE id = ?`,
      [decoded.sub]
    );
    if (!user) {
      return res.status(401).json({ error: 'Invalid session user' });
    }
    if (user.status === 'SUSPENDED') {
      return res.status(403).json({ error: 'Account has been suspended by your organization admin.' });
    }
    if (!user.license_assigned && user.role !== 'OWNER') {
      return res.status(403).json({ error: 'No active SentinalX license is assigned to this account.' });
    }

    req.user = user;
    req.orgId = user.org_id;
    next();
  } catch {
    return res.status(401).json({ error: 'Invalid or expired access token' });
  }
}

export function requireRole(...allowedRoles) {
  return (req, res, next) => {
    if (!req.user || !allowedRoles.includes(req.user.role)) {
      return res.status(403).json({ error: 'Insufficient role permissions for this security action' });
    }
    next();
  };
}
