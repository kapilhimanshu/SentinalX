import dotenv from 'dotenv';
import crypto from 'node:crypto';
import path from 'node:path';

dotenv.config();

const isProd = process.env.NODE_ENV === 'production';

function resolveSecret(envKey, fallbackSeed) {
  const val = process.env[envKey];
  if (val && !val.startsWith('replace-with-') && val.length >= 32) {
    return val;
  }
  if (isProd) {
    console.warn(`[SECURITY WARNING] ${envKey} is missing or weak in production. Set a strong 64-char hex secret in .env!`);
  }
  // Deterministic dev fallback derived from machine/process so restarts don't break local dev DB vault
  return crypto.createHash('sha256').update(`sentinalx-local-dev-${fallbackSeed}`).digest('hex');
}

export const config = {
  env: process.env.NODE_ENV || 'development',
  isProd,
  port: Number(process.env.PORT || 3000),
  appUrl: process.env.APP_URL || 'http://localhost:3000',
  corsOrigins: (process.env.CORS_ORIGINS || 'http://localhost:5173,http://localhost:3000,capacitor://localhost,http://localhost')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean),

  // Cryptographic secrets
  jwtAccessSecret: resolveSecret('JWT_ACCESS_SECRET', 'jwt-access'),
  jwtRefreshSecret: resolveSecret('JWT_REFRESH_SECRET', 'jwt-refresh'),
  vaultMasterKey: resolveSecret('VAULT_MASTER_KEY', 'vault-master-aes256'),
  accessTokenTtl: '30m',
  refreshTokenTtlDays: 14,

  // Database path
  dbPath: path.resolve(process.cwd(), process.env.DB_PATH || './data/sentinalx.sqlite'),

  // Pricing Policy: Strictly flat $2.00 USD equivalent per license
  // NO minimum/maximum user bar, NO volume discounts for more or fewer users.
  billing: {
    licensePriceUsd: 2.00,
    noVolumeDiscounts: true,
    minLicenses: 1,
    maxLicenses: null, // Unbounded — no bar for more or fewer users
    usdToInrRate: Number(process.env.USD_TO_INR_RATE || 84.5),
    razorpayKeyId: process.env.RAZORPAY_KEY_ID || '',
    razorpayKeySecret: process.env.RAZORPAY_KEY_SECRET || '',
    razorpayWebhookSecret: process.env.RAZORPAY_WEBHOOK_SECRET || '',
  },

  // Optional external LLM enrichment (Assistant X works 100% deterministically without keys)
  ai: {
    openaiApiKey: process.env.OPENAI_API_KEY || '',
    geminiApiKey: process.env.GEMINI_API_KEY || '',
  },

  // Live Threat Intelligence Feeds (VirusTotal, AbuseIPDB, MISP, AlienVault OTX, URLhaus, Have I Been Pwned)
  // Local IOC & heuristic engine always runs; external APIs activate when enabled/keyed.
  threatIntel: {
    externalEnabled: process.env.THREAT_INTEL_ENABLED === 'true',
    virusTotalApiKey: process.env.VIRUSTOTAL_API_KEY || '',
    abuseIpDbApiKey: process.env.ABUSEIPDB_API_KEY || '',
    otxApiKey: process.env.OTX_API_KEY || '',
    mispBaseUrl: (process.env.MISP_BASE_URL || '').replace(/\/+$/, ''),
    mispApiKey: process.env.MISP_API_KEY || '',
    urlhausAuthKey: process.env.URLHAUS_AUTH_KEY || '',
    hibpApiKey: process.env.HIBP_API_KEY || '',
  },

  // Enterprise Scale Adapters (PostgreSQL RLS, ClickHouse Telemetry, Redis Streams, Cloud KMS)
  enterprise: {
    databaseUrl: process.env.DATABASE_URL || '',
    clickhouseUrl: process.env.CLICKHOUSE_URL || '',
    redisUrl: process.env.REDIS_URL || '',
    kmsProvider: process.env.KMS_PROVIDER || 'LOCAL_VAULT',
  },
};

export function isRazorpayLiveConfigured() {
  return Boolean(
    config.billing.razorpayKeyId &&
    config.billing.razorpayKeySecret &&
    !config.billing.razorpayKeyId.includes('replace')
  );
}
