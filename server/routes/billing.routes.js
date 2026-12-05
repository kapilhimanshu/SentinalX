import { Router } from 'express';
import { getDb } from '../db/database.js';
import { config, isRazorpayLiveConfigured } from '../config.js';
import { requireAuth, requireRole } from '../middleware/auth.js';
import { hmacVerify } from '../crypto/vault.js';
import {
  calculateFlatLicenseQuote,
  createRazorpayLicenseOrder,
  verifyAndProvisionRazorpayPayment,
} from '../engines/razorpayEngine.js';

const router = Router();

// Public live pricing quote — strictly flat $2.00 USD per license, no bar, no discounts
router.get('/quote', (req, res) => {
  try {
    const licenses = Number(req.query.licenses || 1);
    const currency = String(req.query.currency || 'INR');
    const quote = calculateFlatLicenseQuote(licenses, currency);
    res.json(quote);
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

// Official Razorpay Webhook Endpoint (HMAC-SHA256 verified against raw request body)
router.post('/webhook', (req, res) => {
  try {
    const sig = req.headers['x-razorpay-signature'];
    const secret = config.billing.razorpayWebhookSecret || config.billing.razorpayKeySecret;
    if (!secret || !req.rawBody || !hmacVerify(secret, req.rawBody, sig)) {
      return res.status(400).json({ error: 'Invalid Razorpay webhook signature' });
    }

    const event = req.body;
    if (event?.event === 'payment.captured' || event?.event === 'order.paid') {
      const payment = event?.payload?.payment?.entity;
      const orderId = payment?.order_id;
      if (orderId) {
        const db = getDb();
        const order = db.get('SELECT * FROM billing_orders WHERE razorpay_order_id = ?', [orderId]);
        if (order && order.status !== 'PAID') {
          db.run(
            `UPDATE billing_orders SET status = 'PAID', razorpay_payment_id = ?, paid_at = ? WHERE id = ?`,
            [payment.id, new Date().toISOString(), order.id]
          );
          db.run(
            `UPDATE organizations SET purchased_licenses = purchased_licenses + ?, billing_status = 'ACTIVE' WHERE id = ?`,
            [order.license_count, order.org_id]
          );
        }
      }
    }

    res.json({ received: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Authenticated Billing Routes — STRICTLY restricted to Client Admins & Super Admins (NEVER visible/accessible to Users or Analysts)
router.use(requireAuth);
router.use(requireRole('SUPER_ADMIN', 'OWNER', 'SECURITY_ADMIN'));

router.get('/summary', (req, res) => {
  const db = getDb();
  const org = db.get('SELECT * FROM organizations WHERE id = ?', [req.orgId]);
  const orders = db.all('SELECT * FROM billing_orders WHERE org_id = ? ORDER BY created_at DESC', [req.orgId]);

  res.json({
    organization: org,
    pricingPolicy: {
      unitPriceUsd: config.billing.licensePriceUsd,
      usdToInrRate: config.billing.usdToInrRate,
      minLicenses: 1,
      maxLicenses: null,
      volumeDiscounts: false,
      statement: 'Flat $2.00 USD equivalent per license. No minimum/maximum user bar and strictly zero discounts for more or fewer users.',
      razorpayLiveMode: isRazorpayLiveConfigured(),
    },
    orders,
  });
});

router.post('/create-order', async (req, res) => {
  try {
    const db = getDb();
    const { licenseCount, currency = 'INR' } = req.body || {};
    const result = await createRazorpayLicenseOrder(db, {
      orgId: req.orgId,
      userId: req.user.id,
      licenseCount,
      currency,
    });
    res.status(201).json(result);
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

router.post('/verify-payment', (req, res) => {
  try {
    const db = getDb();
    const { razorpayOrderId, razorpayPaymentId, razorpaySignature, sandboxAutoSign } = req.body || {};
    const result = verifyAndProvisionRazorpayPayment(db, {
      orgId: req.orgId,
      userId: req.user.id,
      razorpayOrderId,
      razorpayPaymentId,
      razorpaySignature,
      sandboxAutoSign: Boolean(sandboxAutoSign),
    });
    res.json(result);
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

router.get('/invoice/:orderId', (req, res) => {
  const db = getDb();
  const order = db.get('SELECT * FROM billing_orders WHERE (id = ? OR razorpay_order_id = ?) AND org_id = ?', [
    req.params.orderId,
    req.params.orderId,
    req.orgId,
  ]);
  if (!order) return res.status(404).json({ error: 'Invoice not found' });
  const org = db.get('SELECT * FROM organizations WHERE id = ?', [req.orgId]);

  res.json({
    invoiceNumber: order.invoice_number,
    issuedTo: org.name,
    domain: org.domain,
    status: order.status,
    paidAt: order.paid_at,
    razorpayOrderId: order.razorpay_order_id,
    razorpayPaymentId: order.razorpay_payment_id,
    lineItems: [
      {
        description: 'SentinalX Full-Deck Security License (Device + Assistant X + AI Agent + Action Engine)',
        quantity: order.license_count,
        unitPriceUsd: `$${Number(order.unit_price_usd).toFixed(2)} USD`,
        discount: '$0.00 (Flat $2/license — No volume discounts)',
        subtotalUsd: `$${Number(order.total_usd).toFixed(2)} USD`,
      },
    ],
    totalCharged: order.display_total,
    currency: order.currency,
  });
});

export default router;
