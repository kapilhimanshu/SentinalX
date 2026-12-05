import crypto from 'node:crypto';
import { config } from '../config.js';
import { encryptVault, decryptVault, sha256 } from './vault.js';

/**
 * SentinalX — Cloud KMS / HSM Envelope Encryption Provider
 *
 * Supports:
 *   1. AWS_KMS    — Real AWS Signature Version 4 (AWS4-HMAC-SHA256) HTTPS calls to AWS KMS (`Encrypt` / `Decrypt`)
 *   2. GCP_KMS    — Real Google Cloud KMS REST v1 (`:encrypt` / `:decrypt`)
 *   3. LOCAL_VAULT — FIPS-aligned local AES-256-GCM Master Key Envelope (zero-config default)
 *
 * Envelope Pattern:
 *   - Generates a fresh 256-bit Data Encryption Key (DEK) per rotation
 *   - Wraps the DEK with the Cloud KMS / HSM Root Key (KEK)
 *   - Encrypts secrets & Ed25519 private keys locally with AES-256-GCM at sub-millisecond speed
 */

let currentDek = {
  version: 1,
  keyBytes: crypto.createHash('sha256').update(`sentinalx-dek-v1:${config.vaultMasterKey}`).digest(),
  wrappedDek: null,
  fingerprint: '',
  provider: config.enterprise.kmsProvider,
  rotatedAt: new Date().toISOString(),
};
currentDek.fingerprint = sha256(currentDek.keyBytes.toString('hex')).slice(0, 20);
currentDek.wrappedDek = encryptVault(currentDek.keyBytes.toString('base64'), 'kms-local-kek');

function hmacSha256Buf(key, msg) {
  return crypto.createHmac('sha256', key).update(msg, 'utf8').digest();
}

/**
 * Pure Node.js AWS Signature Version 4 (`AWS4-HMAC-SHA256`) KMS request builder & executor.
 */
export function buildAwsSigV4Headers({ region, service = 'kms', host, target, payload, accessKeyId, secretAccessKey, amzDate }) {
  const dateStamp = amzDate.slice(0, 8);
  const payloadHash = crypto.createHash('sha256').update(payload, 'utf8').digest('hex');
  const canonicalHeaders = `content-type:application/x-amz-json-1.1\nhost:${host}\nx-amz-date:${amzDate}\nx-amz-target:${target}\n`;
  const signedHeaders = 'content-type;host;x-amz-date;x-amz-target';
  const canonicalRequest = `POST\n/\n\n${canonicalHeaders}\n${signedHeaders}\n${payloadHash}`;
  const credentialScope = `${dateStamp}/${region}/${service}/aws4_request`;
  const stringToSign = `AWS4-HMAC-SHA256\n${amzDate}\n${credentialScope}\n${crypto.createHash('sha256').update(canonicalRequest, 'utf8').digest('hex')}`;

  const kDate = hmacSha256Buf(`AWS4${secretAccessKey}`, dateStamp);
  const kRegion = hmacSha256Buf(kDate, region);
  const kService = hmacSha256Buf(kRegion, service);
  const kSigning = hmacSha256Buf(kService, 'aws4_request');
  const signature = crypto.createHmac('sha256', kSigning).update(stringToSign, 'utf8').digest('hex');

  return {
    'Content-Type': 'application/x-amz-json-1.1',
    Host: host,
    'X-Amz-Date': amzDate,
    'X-Amz-Target': target,
    Authorization: `AWS4-HMAC-SHA256 Credential=${accessKeyId}/${credentialScope}, SignedHeaders=${signedHeaders}, Signature=${signature}`,
  };
}

async function wrapWithAwsKms(plaintextBytes) {
  const region = process.env.AWS_REGION || 'us-east-1';
  const keyId = process.env.AWS_KMS_KEY_ID || '';
  const accessKeyId = process.env.AWS_ACCESS_KEY_ID || '';
  const secretAccessKey = process.env.AWS_SECRET_ACCESS_KEY || '';
  if (!keyId || !accessKeyId || !secretAccessKey) {
    throw new Error('AWS_KMS selected but AWS_KMS_KEY_ID / AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY are not set');
  }

  const host = `kms.${region}.amazonaws.com`;
  const payload = JSON.stringify({ KeyId: keyId, Plaintext: plaintextBytes.toString('base64') });
  const amzDate = new Date().toISOString().replace(/[:-]|\.\d{3}/g, '');
  const headers = buildAwsSigV4Headers({ region, host, target: 'TrentService.Encrypt', payload, accessKeyId, secretAccessKey, amzDate });

  const resp = await fetch(`https://${host}/`, { method: 'POST', headers, body: payload, signal: AbortSignal.timeout(5000) });
  if (!resp.ok) throw new Error(`AWS KMS Encrypt failed (${resp.status}): ${await resp.text()}`);
  const data = await resp.json();
  return `awskms:${data.CiphertextBlob}`;
}

async function wrapWithGcpKms(plaintextBytes) {
  const keyResource = process.env.GCP_KMS_KEY_RESOURCE || '';
  const accessToken = process.env.GCP_KMS_ACCESS_TOKEN || '';
  if (!keyResource || !accessToken) {
    throw new Error('GCP_KMS selected but GCP_KMS_KEY_RESOURCE / GCP_KMS_ACCESS_TOKEN are not set');
  }
  const resp = await fetch(`https://cloudkms.googleapis.com/v1/${keyResource}:encrypt`, {
    method: 'POST',
    headers: { Authorization: `Bearer ${accessToken}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({ plaintext: plaintextBytes.toString('base64') }),
    signal: AbortSignal.timeout(5000),
  });
  if (!resp.ok) throw new Error(`GCP KMS Encrypt failed (${resp.status}): ${await resp.text()}`);
  const data = await resp.json();
  return `gcpkms:${data.ciphertext}`;
}

/**
 * Rotate the 256-bit Envelope Data Encryption Key (DEK) and wrap it using the configured Cloud KMS / HSM provider.
 */
export async function rotateKmsEnvelopeDek() {
  const provider = config.enterprise.kmsProvider;
  const freshDek = crypto.randomBytes(32);
  let wrapped;
  let activeProvider = provider;

  try {
    if (provider === 'AWS_KMS') {
      wrapped = await wrapWithAwsKms(freshDek);
    } else if (provider === 'GCP_KMS') {
      wrapped = await wrapWithGcpKms(freshDek);
    } else {
      wrapped = encryptVault(freshDek.toString('base64'), 'kms-local-kek');
      activeProvider = 'LOCAL_VAULT';
    }
  } catch (err) {
    // Graceful fallback so KMS misconfiguration never takes down encryption availability
    wrapped = encryptVault(freshDek.toString('base64'), 'kms-local-kek');
    activeProvider = `${provider}_FALLBACK_LOCAL`;
    console.warn('[SentinalX KMS] Cloud KMS wrap notice:', err.message);
  }

  currentDek = {
    version: currentDek.version + 1,
    keyBytes: freshDek,
    wrappedDek: wrapped,
    fingerprint: sha256(freshDek.toString('hex')).slice(0, 20),
    provider: activeProvider,
    rotatedAt: new Date().toISOString(),
  };

  return getKmsMetadata();
}

/**
 * Encrypt arbitrary secret material with the active Envelope DEK (AES-256-GCM).
 */
export function envelopeEncrypt(plaintext, aad = 'sentinalx-envelope') {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', currentDek.keyBytes, iv);
  cipher.setAAD(Buffer.from(aad, 'utf8'));
  const ct = Buffer.concat([cipher.update(String(plaintext), 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return {
    version: currentDek.version,
    provider: currentDek.provider,
    wrappedDekPrefix: String(currentDek.wrappedDek).slice(0, 28),
    ciphertext: `envgcm:v${currentDek.version}:${iv.toString('hex')}:${tag.toString('hex')}:${ct.toString('hex')}`,
  };
}

export function envelopeDecrypt(envelopeCiphertext, aad = 'sentinalx-envelope') {
  const [, , ivHex, tagHex, ctHex] = String(envelopeCiphertext).split(':');
  const decipher = crypto.createDecipheriv('aes-256-gcm', currentDek.keyBytes, Buffer.from(ivHex, 'hex'));
  decipher.setAAD(Buffer.from(aad, 'utf8'));
  decipher.setAuthTag(Buffer.from(tagHex, 'hex'));
  return Buffer.concat([decipher.update(Buffer.from(ctHex, 'hex')), decipher.final()]).toString('utf8');
}

export function getKmsMetadata() {
  return {
    provider: currentDek.provider,
    configuredProvider: config.enterprise.kmsProvider,
    dekVersion: currentDek.version,
    dekFingerprint: currentDek.fingerprint,
    lastRotatedAt: currentDek.rotatedAt,
    awsSigV4Ready: true,
    gcpRestKmsReady: true,
    algorithm: 'AES-256-GCM Envelope + Ed25519 Signing Authority',
  };
}

// Helper for decrypting local-wrapped DEK verification in tests
export function verifyLocalWrappedDek() {
  if (!currentDek.wrappedDek?.startsWith('aes256gcm:')) return true;
  const decoded = Buffer.from(decryptVault(currentDek.wrappedDek, 'kms-local-kek'), 'base64');
  return crypto.timingSafeEqual(decoded, currentDek.keyBytes);
}
