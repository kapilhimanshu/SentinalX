import express from 'express';
import path from 'node:path';
import fs from 'node:fs';
import { fileURLToPath } from 'node:url';
import helmet from 'helmet';
import cors from 'cors';
import compression from 'compression';
import cookieParser from 'cookie-parser';
import rateLimit from 'express-rate-limit';

import { config } from './config.js';
import { initDatabase } from './db/database.js';
import { initPostgresPool } from './db/postgresAdapter.js';
import { initRedisBus } from './infra/redisBus.js';
import { getPassportKeyPair } from './crypto/passport.js';

import authRoutes from './routes/auth.routes.js';
import dashboardRoutes from './routes/dashboard.routes.js';
import devicesRoutes from './routes/devices.routes.js';
import agentsRoutes from './routes/agents.routes.js';
import actionsRoutes from './routes/actions.routes.js';
import assistantRoutes from './routes/assistant.routes.js';
import nextstageRoutes from './routes/nextstage.routes.js';
import auditRoutes from './routes/audit.routes.js';
import billingRoutes from './routes/billing.routes.js';
import usersRoutes from './routes/users.routes.js';
import notificationsRoutes from './routes/notifications.routes.js';
import verifyRoutes from './routes/verify.routes.js';
import enterpriseRoutes from './routes/enterprise.routes.js';
import xdrRoutes from './routes/xdr.routes.js';
import { getDb } from './db/database.js';
import { verifyAuditChain } from './crypto/auditChain.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

export async function createApp({ dbPath = null } = {}) {
  await initDatabase(dbPath);
  getPassportKeyPair(); // Initialize Ed25519 signing authority on boot

  // Enterprise Scale Runtime Init (auto-activates PostgreSQL 16 RLS + Redis 7 when env vars are set)
  if (dbPath !== ':memory:') {
    await Promise.all([initPostgresPool(), initRedisBus()]);
  }

  const app = express();
  app.disable('x-powered-by');
  app.set('trust proxy', 1);

  // Security headers hardened for Web, Mobile Capacitor & Razorpay Checkout SDK
  app.use(
    helmet({
      contentSecurityPolicy: {
        directives: {
          defaultSrc: ["'self'"],
          scriptSrc: ["'self'", "'unsafe-inline'", 'https://checkout.razorpay.com'],
          frameSrc: ["'self'", 'https://api.razorpay.com', 'https://checkout.razorpay.com'],
          connectSrc: ["'self'", 'https://api.razorpay.com', 'https://lumberjack.razorpay.com'],
          styleSrc: ["'self'", "'unsafe-inline'", 'https://fonts.googleapis.com'],
          fontSrc: ["'self'", 'https://fonts.gstatic.com', 'data:'],
          imgSrc: ["'self'", 'data:', 'blob:', 'https:'],
          objectSrc: ["'none'"],
          baseUri: ["'self'"],
          frameAncestors: ["'self'"],
        },
      },
      referrerPolicy: { policy: 'strict-origin-when-cross-origin' },
      hsts: config.isProd ? { maxAge: 31536000, includeSubDomains: true, preload: true } : false,
      crossOriginEmbedderPolicy: false,
    })
  );

  app.use((_req, res, next) => {
    res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=(), payment=(self "https://checkout.razorpay.com")');
    next();
  });

  app.use(
    cors({
      origin(origin, callback) {
        if (!origin) return callback(null, true);
        if (config.corsOrigins.includes(origin) || origin.startsWith('chrome-extension://') || origin.startsWith('capacitor://')) {
          return callback(null, true);
        }
        if (config.isProd && config.corsOrigins.length > 0 && !config.corsOrigins.includes('*')) {
          return callback(new Error('Origin blocked by SentinalX Zero-Trust CORS policy'), false);
        }
        return callback(null, true);
      },
      credentials: true,
    })
  );

  app.use(compression());
  app.use(cookieParser());

  // Preserve raw body buffer for Razorpay HMAC-SHA256 webhook verification
  app.use(
    express.json({
      limit: '2mb',
      verify: (req, _res, buf) => {
        req.rawBody = buf.toString('utf8');
      },
    })
  );

  // Tiered Rate Limiting
  const apiLimiter = rateLimit({
    windowMs: 60 * 1000,
    max: 240,
    standardHeaders: true,
    legacyHeaders: false,
    message: { error: 'Too many requests. Please slow down.' },
  });

  const authLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 60,
    message: { error: 'Too many authentication attempts. Try again shortly.' },
  });

  app.use('/api', apiLimiter);
  app.use('/api/auth/login', authLimiter);
  app.use('/api/auth/register', authLimiter);

  // Health, Liveness & Readiness Probes (for Hostinger / Nginx / Docker / Kubernetes)
  app.get('/api/health', (_req, res) => {
    res.json({
      status: 'ok',
      service: 'SentinalX Unified Security Platform',
      version: '2.0.0',
      timestamp: new Date().toISOString(),
      pricingModel: 'Flat $2.00 USD / license (no user bar, no volume discounts)',
    });
  });

  app.get('/api/health/live', (_req, res) => {
    res.json({ status: 'alive', uptimeSeconds: Math.round(process.uptime()) });
  });

  app.get('/api/health/ready', (_req, res) => {
    try {
      const db = getDb();
      const org = db.get('SELECT id FROM organizations LIMIT 1');
      const kp = getPassportKeyPair();
      const chain = org ? verifyAuditChain(db, org.id) : { intact: true, verifiedCount: 0 };
      if (!kp?.keyId || !chain.intact) {
        return res.status(503).json({ status: 'degraded', auditChainValid: chain.intact });
      }
      res.json({
        status: 'ready',
        signingAuthority: kp.keyId,
        auditChainValid: chain.intact,
        auditRecordsVerified: chain.verifiedCount,
        timestamp: new Date().toISOString(),
      });
    } catch (err) {
      res.status(503).json({ status: 'not_ready', error: err.message });
    }
  });

  // Mount API Routes
  app.use('/api/auth', authRoutes);
  app.use('/api/dashboard', dashboardRoutes);
  app.use('/api/devices', devicesRoutes);
  app.use('/api/agents', agentsRoutes);
  app.use('/api/actions', actionsRoutes);
  app.use('/api/assistant', assistantRoutes);
  app.use('/api/nextstage', nextstageRoutes);
  app.use('/api/audit', auditRoutes);
  app.use('/api/billing', billingRoutes);
  app.use('/api/users', usersRoutes);
  app.use('/api/notifications', notificationsRoutes);
  app.use('/api/verify', verifyRoutes);
  app.use('/api/enterprise', enterpriseRoutes);
  app.use('/api/xdr', xdrRoutes);

  // Serve Built Frontend SPA (Hostinger single-app deployment)
  const publicDir = path.resolve(__dirname, '../dist/public');
  if (fs.existsSync(publicDir)) {
    app.use(
      express.static(publicDir, {
        maxAge: '7d',
        index: 'index.html',
        setHeaders(res, filePath) {
          if (filePath.endsWith('index.html') || filePath.endsWith('sw.js')) {
            res.setHeader('Cache-Control', 'no-cache, no-store, must-revalidate');
          }
        },
      })
    );
    app.get('*', (req, res, next) => {
      if (req.path.startsWith('/api')) return next();
      res.setHeader('Cache-Control', 'no-cache, no-store, must-revalidate');
      res.sendFile(path.join(publicDir, 'index.html'));
    });
  }

  // Global error handler
  app.use((err, _req, res, _next) => {
    console.error('[SentinalX Error]', err);
    res.status(500).json({ error: config.isProd ? 'Internal security service error' : err.message });
  });

  return app;
}

// Start server when run directly
const isDirectRun = process.argv[1] && path.resolve(process.argv[1]) === __filename;
if (isDirectRun) {
  createApp()
    .then((app) => {
      app.listen(config.port, '0.0.0.0', () => {
        console.log(`\n=============================================================`);
        console.log(`  SentinalX + Assistant "X" Platform running on port ${config.port}`);
        console.log(`  URL: http://localhost:${config.port}`);
        console.log(`  Pricing: Flat $2.00 USD / license (No bar, No discounts)`);
        console.log(`  Demo CISO Login: founder@sentinalx.io / SentinalX@2026!`);
        console.log(`=============================================================\n`);
      });
    })
    .catch((err) => {
      console.error('Failed to start SentinalX server:', err);
      process.exit(1);
    });
}
