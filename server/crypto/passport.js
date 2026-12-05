import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { config } from '../config.js';
import { encryptVault, decryptVault, randomId, sha256 } from './vault.js';

let cachedKeyPair = null;

function getKeyFilePath() {
  return path.join(path.dirname(config.dbPath), 'ed25519-passport.key.enc');
}

/**
 * Load or generate persistent Ed25519 signing keypair (private key stored AES-256-GCM encrypted on disk).
 */
export function getPassportKeyPair() {
  if (cachedKeyPair) return cachedKeyPair;
  const keyPath = getKeyFilePath();
  fs.mkdirSync(path.dirname(keyPath), { recursive: true });

  if (fs.existsSync(keyPath)) {
    try {
      const encrypted = fs.readFileSync(keyPath, 'utf8');
      const parsed = JSON.parse(decryptVault(encrypted, 'ed25519-passport-key'));
      cachedKeyPair = {
        keyId: parsed.keyId,
        publicKeyPem: parsed.publicKeyPem,
        privateKeyPem: parsed.privateKeyPem,
        publicKey: crypto.createPublicKey(parsed.publicKeyPem),
        privateKey: crypto.createPrivateKey(parsed.privateKeyPem),
      };
      return cachedKeyPair;
    } catch {
      // Regenerate if vault master key changed
    }
  }

  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const publicKeyPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();
  const privateKeyPem = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
  const keyId = `sxk_${sha256(publicKeyPem).slice(0, 16)}`;

  const payload = JSON.stringify({ keyId, publicKeyPem, privateKeyPem });
  fs.writeFileSync(keyPath, encryptVault(payload, 'ed25519-passport-key'), { mode: 0o600 });

  cachedKeyPair = { keyId, publicKeyPem, privateKeyPem, publicKey, privateKey };
  return cachedKeyPair;
}

/**
 * Deterministic canonical JSON stringify so Ed25519 signatures verify reliably.
 */
function canonicalJson(obj) {
  if (obj === null || typeof obj !== 'object') return JSON.stringify(obj);
  if (Array.isArray(obj)) return `[${obj.map(canonicalJson).join(',')}]`;
  const keys = Object.keys(obj).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(obj[k])}`).join(',')}}`;
}

/**
 * Mint an Ed25519 cryptographically signed AI Agent Digital Passport.
 */
export function mintAgentPassport({
  orgId,
  agentId,
  agentName,
  ownerEmail,
  environment,
  approvedModel,
  taskScope,
  permissions,
  delegationAllowed = false,
  maxSubAgents = 0,
  ttlHours = 168,
}) {
  const { keyId, privateKey } = getPassportKeyPair();
  const issuedAt = new Date().toISOString();
  const expiresAt = new Date(Date.now() + ttlHours * 3600 * 1000).toISOString();
  const passportId = randomId('psp');

  const claims = {
    passportId,
    issuer: 'SentinalX-Trust-Authority-v1',
    keyId,
    orgId,
    agentId,
    agentName,
    ownerEmail,
    environment,
    approvedModel,
    taskScope,
    permissions: Array.isArray(permissions) ? [...permissions].sort() : [],
    delegationAllowed: Boolean(delegationAllowed),
    maxSubAgents: Number(maxSubAgents || 0),
    issuedAt,
    expiresAt,
  };

  const canonical = canonicalJson(claims);
  const signature = crypto.sign(null, Buffer.from(canonical, 'utf8'), privateKey).toString('base64url');

  return {
    passportId,
    claims,
    signature,
    algorithm: 'Ed25519',
    keyId,
    issuedAt,
    expiresAt,
    fingerprint: sha256(signature).slice(0, 24),
  };
}

/**
 * Verify an AI Agent Digital Passport's Ed25519 signature and expiry.
 */
export function verifyAgentPassport(claims, signature, revoked = false) {
  const { publicKey } = getPassportKeyPair();
  const canonical = canonicalJson(claims);
  let signatureValid = false;
  try {
    signatureValid = crypto.verify(
      null,
      Buffer.from(canonical, 'utf8'),
      publicKey,
      Buffer.from(signature, 'base64url')
    );
  } catch {
    signatureValid = false;
  }

  const now = Date.now();
  const expired = new Date(claims.expiresAt).getTime() <= now;

  return {
    valid: signatureValid && !expired && !revoked,
    signatureValid,
    expired,
    revoked: Boolean(revoked),
    algorithm: 'Ed25519',
    verifiedAt: new Date().toISOString(),
  };
}

/**
 * Mint a short-lived (default 5-minute) narrowly scoped JIT credential for an AI agent action.
 */
export function mintScopedJitCredential({ orgId, agentId, passportId, allowedTool, allowedResource, ttlSeconds = 300 }) {
  const { keyId, privateKey } = getPassportKeyPair();
  const jti = randomId('jit');
  const now = Math.floor(Date.now() / 1000);
  const payload = {
    jti,
    keyId,
    orgId,
    agentId,
    passportId,
    scope: `${allowedTool}:${allowedResource}`,
    iat: now,
    exp: now + ttlSeconds,
  };
  const encoded = Buffer.from(canonicalJson(payload), 'utf8').toString('base64url');
  const sig = crypto.sign(null, Buffer.from(encoded, 'utf8'), privateKey).toString('base64url');
  return {
    token: `sxjit.${encoded}.${sig}`,
    jti,
    expiresAt: new Date((now + ttlSeconds) * 1000).toISOString(),
    scope: payload.scope,
  };
}

/**
 * Sign a Native Rust / eBPF / macOS ESF Policy & Isolation Bundle with Ed25519.
 * Uses identical canonical JSON verified by `native-agent/sentinalx-agent/src/policy_verify.rs`.
 */
export function signAgentPolicyBundle(bundleObj) {
  const { keyId, privateKey, publicKeyPem } = getPassportKeyPair();
  const canonical = canonicalJson(bundleObj);
  const signature = crypto.sign(null, Buffer.from(canonical, 'utf8'), privateKey).toString('base64url');
  return {
    bundle: bundleObj,
    signature,
    algorithm: 'Ed25519',
    keyId,
    publicKeyPem,
  };
}
