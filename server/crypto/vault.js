import crypto from 'node:crypto';
import { config } from '../config.js';

// Derive 32-byte AES-256 key from configured master secret
const AES_KEY = crypto
  .createHash('sha256')
  .update(config.vaultMasterKey)
  .digest();

/**
 * Hash password using scrypt with 16-byte cryptographic salt.
 * Output format: scrypt$N$r$p$saltHex$hashHex
 */
export function hashPassword(password) {
  const salt = crypto.randomBytes(16);
  const N = 16384;
  const r = 8;
  const p = 1;
  const derived = crypto.scryptSync(password, salt, 64, { N, r, p });
  return `scrypt$${N}$${r}$${p}$${salt.toString('hex')}$${derived.toString('hex')}`;
}

/**
 * Constant-time password verification against scrypt hash.
 */
export function verifyPassword(password, storedHash) {
  if (!storedHash || !storedHash.startsWith('scrypt$')) return false;
  const parts = storedHash.split('$');
  if (parts.length !== 6) return false;
  const [, nStr, rStr, pStr, saltHex, hashHex] = parts;
  const salt = Buffer.from(saltHex, 'hex');
  const expected = Buffer.from(hashHex, 'hex');
  const derived = crypto.scryptSync(password, salt, expected.length, {
    N: Number(nStr),
    r: Number(rStr),
    p: Number(pStr),
  });
  return expected.length === derived.length && crypto.timingSafeEqual(expected, derived);
}

/**
 * AES-256-GCM Authenticated Encryption for secrets & sensitive tenant data at rest.
 * Format: aes256gcm:ivHex:tagHex:ciphertextHex
 */
export function encryptVault(plaintext, aad = 'sentinalx-vault') {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', AES_KEY, iv);
  cipher.setAAD(Buffer.from(aad, 'utf8'));
  const encrypted = Buffer.concat([cipher.update(String(plaintext), 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `aes256gcm:${iv.toString('hex')}:${tag.toString('hex')}:${encrypted.toString('hex')}`;
}

/**
 * Decrypt AES-256-GCM vault payload with authenticated integrity check.
 */
export function decryptVault(payload, aad = 'sentinalx-vault') {
  if (!payload || !payload.startsWith('aes256gcm:')) {
    throw new Error('Invalid encrypted vault format');
  }
  const [, ivHex, tagHex, ctHex] = payload.split(':');
  const decipher = crypto.createDecipheriv('aes-256-gcm', AES_KEY, Buffer.from(ivHex, 'hex'));
  decipher.setAAD(Buffer.from(aad, 'utf8'));
  decipher.setAuthTag(Buffer.from(tagHex, 'hex'));
  const decrypted = Buffer.concat([decipher.update(Buffer.from(ctHex, 'hex')), decipher.final()]);
  return decrypted.toString('utf8');
}

/**
 * Constant-time HMAC-SHA256 signing & verification (used for Razorpay & SIEM/SOAR webhooks).
 */
export function hmacSign(secret, data) {
  return crypto.createHmac('sha256', secret).update(data).digest('hex');
}

export function hmacVerify(secret, data, providedSignature) {
  if (!providedSignature || !secret) return false;
  const expected = hmacSign(secret, data);
  const a = Buffer.from(expected, 'utf8');
  const b = Buffer.from(String(providedSignature), 'utf8');
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

export function sha256(data) {
  return crypto.createHash('sha256').update(typeof data === 'string' ? data : JSON.stringify(data)).digest('hex');
}

export function randomId(prefix = '') {
  const hex = crypto.randomBytes(12).toString('hex');
  return prefix ? `${prefix}_${hex}` : hex;
}

// --- RFC 6238 TOTP MFA (Google Authenticator / Authy compatible) ---
const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

export function base32Encode(buffer) {
  let bits = 0;
  let value = 0;
  let output = '';
  for (const byte of buffer) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      output += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    output += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  }
  return output;
}

export function base32Decode(str) {
  const clean = str.toUpperCase().replace(/[^A-Z2-7]/g, '');
  let bits = 0;
  let value = 0;
  const bytes = [];
  for (const char of clean) {
    const idx = BASE32_ALPHABET.indexOf(char);
    if (idx === -1) continue;
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      bytes.push((value >>> (bits - 8)) & 255);
      bits -= 8;
    }
  }
  return Buffer.from(bytes);
}

export function generateTotpSecret() {
  return base32Encode(crypto.randomBytes(20));
}

export function generateTotpCode(secretBase32, timeStepOffset = 0) {
  const key = base32Decode(secretBase32);
  const counter = Math.floor(Date.now() / 1000 / 30) + timeStepOffset;
  const buf = Buffer.alloc(8);
  buf.writeBigUInt64BE(BigInt(counter));
  const hmac = crypto.createHmac('sha1', key).update(buf).digest();
  const offset = hmac[hmac.length - 1] & 0x0f;
  const code = ((hmac.readUInt32BE(offset) & 0x7fffffff) % 1000000).toString().padStart(6, '0');
  return code;
}

export function verifyTotp(secretBase32, token) {
  const clean = String(token || '').replace(/\s+/g, '');
  if (!/^\d{6}$/.test(clean)) return false;
  for (const offset of [-1, 0, 1]) {
    const expected = generateTotpCode(secretBase32, offset);
    if (crypto.timingSafeEqual(Buffer.from(expected), Buffer.from(clean))) {
      return true;
    }
  }
  return false;
}
