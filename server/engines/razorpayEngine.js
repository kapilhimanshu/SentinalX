import { config, isRazorpayLiveConfigured } from '../config.js';
import { hmacSign, hmacVerify, randomId } from '../crypto/vault.js';
import { appendAuditLog } from '../crypto/auditChain.js';

/**
 * Calculate strictly linear flat license pricing:
 * - Fixed equivalent to $2.00 USD per license
 * - NO minimum bar (starts at 1 license)
 * - NO maximum bar (unlimited licenses)
 * - NO volume discounts for more or fewer users
 */
export function calculateFlatLicenseQuote(licenseCountRaw, currencyRaw = 'INR') {
  const licenseCount = Math.floor(Number(licenseCountRaw));
  if (!Number.isFinite(licenseCount) || licenseCount < 1) {
    throw new Error('License count must be a positive integer (>= 1).');
  }

  const currency = String(currencyRaw || 'INR').toUpperCase() === 'USD' ? 'USD' : 'INR';
  const unitPriceUsd = config.billing.licensePriceUsd; // Strictly 2.00
  const totalUsd = Number((licenseCount * unitPriceUsd).toFixed(2));
  const exchangeRate = config.billing.usdToInrRate;

  let amountSubunit;
  let displayTotal;
  let unitDisplay;

  if (currency === 'USD') {
    amountSubunit = Math.round(totalUsd * 100); // USD cents
    displayTotal = `$${totalUsd.toFixed(2)} USD`;
    unitDisplay = `$${unitPriceUsd.toFixed(2)} USD / license`;
  } else {
    const totalInr = Number((totalUsd * exchangeRate).toFixed(2));
    amountSubunit = Math.round(totalInr * 100); // INR paise
    displayTotal = `₹${totalInr.toLocaleString('en-IN', { minimumFractionDigits: 2, maximumFractionDigits: 2 })} INR ($${totalUsd.toFixed(2)} USD eq.)`;
    unitDisplay = `₹${(unitPriceUsd * exchangeRate).toFixed(2)} INR ($2.00 USD eq.) / license`;
  }

  return {
    licenseCount,
    unitPriceUsd,
    totalUsd,
    discountApplied: 0,
    pricingRule: 'Flat $2.00 USD equivalent per license — strictly no user bar and no volume discounts.',
    currency,
    exchangeRate,
    amountSubunit,
    displayTotal,
    unitDisplay,
    razorpayLiveMode: isRazorpayLiveConfigured(),
  };
}

/**
 * Create a Razorpay Order (uses real Razorpay REST API when configured, or verified Sandbox Test Mode when keys are unset).
 */
export async function createRazorpayLicenseOrder(db, { orgId, userId, licenseCount, currency = 'INR' }) {
  const quote = calculateFlatLicenseQuote(licenseCount, currency);
  const receipt = `sx_rcpt_${Date.now()}`;
  const invoiceNumber = `INV-SX-${new Date().getFullYear()}-${String(Math.floor(100000 + Math.random() * 900000))}`;
  const now = new Date().toISOString();

  let razorpayOrderId;
  let mode = 'SANDBOX';
  let keyId = 'rzp_test_sentinalx_sandbox';

  if (isRazorpayLiveConfigured()) {
    const auth = Buffer.from(`${config.billing.razorpayKeyId}:${config.billing.razorpayKeySecret}`).toString('base64');
    const resp = await fetch('https://api.razorpay.com/v1/orders', {
      method: 'POST',
      headers: {
        Authorization: `Basic ${auth}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        amount: quote.amountSubunit,
        currency: quote.currency,
        receipt,
        notes: {
          orgId,
          licenseCount: String(quote.licenseCount),
          unitPriceUsd: '2.00',
          pricingPolicy: 'FLAT_2_USD_NO_DISCOUNT',
        },
      }),
    });

    if (!resp.ok) {
      const errText = await resp.text();
      throw new Error(`Razorpay Order API error (${resp.status}): ${errText}`);
    }

    const rzpOrder = await resp.json();
    razorpayOrderId = rzpOrder.id;
    mode = 'LIVE_RAZORPAY';
    keyId = config.billing.razorpayKeyId;
  } else {
    razorpayOrderId = `order_sxtest_${randomId().slice(0, 14)}`;
  }

  const orderDbId = randomId('ord');
  db.run(
    `INSERT INTO billing_orders (id, org_id, user_id, razorpay_order_id, license_count, unit_price_usd, total_usd, currency, exchange_rate, amount_subunit, display_total, status, mode, invoice_number, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'CREATED', ?, ?, ?)`,
    [
      orderDbId, orgId, userId, razorpayOrderId, quote.licenseCount, quote.unitPriceUsd,
      quote.totalUsd, quote.currency, quote.exchangeRate, quote.amountSubunit,
      quote.displayTotal, mode, invoiceNumber, now,
    ]
  );

  appendAuditLog(db, {
    orgId,
    actorType: 'USER',
    actorId: userId,
    category: 'BILLING',
    action: 'RAZORPAY_ORDER_CREATED',
    target: razorpayOrderId,
    outcome: 'CREATED',
    severity: 'INFO',
    metadata: { licenseCount: quote.licenseCount, totalUsd: quote.totalUsd, currency: quote.currency, mode },
  });

  return {
    orderId: orderDbId,
    razorpayOrderId,
    keyId,
    mode,
    invoiceNumber,
    quote,
  };
}

/**
 * Verify Razorpay Payment Signature (HMAC-SHA256 of `${razorpay_order_id}|${razorpay_payment_id}`)
 * and atomically provision licenses for the organization.
 */
export function verifyAndProvisionRazorpayPayment(db, {
  orgId,
  userId,
  razorpayOrderId,
  razorpayPaymentId,
  razorpaySignature,
  sandboxAutoSign = false,
}) {
  const order = db.get(
    'SELECT * FROM billing_orders WHERE razorpay_order_id = ? AND org_id = ?',
    [razorpayOrderId, orgId]
  );

  if (!order) {
    throw new Error('Billing order not found for this organization.');
  }

  if (order.status === 'PAID') {
    return { alreadyProvisioned: true, order };
  }

  const signingSecret =
    order.mode === 'LIVE_RAZORPAY'
      ? config.billing.razorpayKeySecret
      : config.jwtAccessSecret; // Sandbox deterministic HMAC key

  const paymentId = razorpayPaymentId || `pay_sxtest_${randomId().slice(0, 14)}`;
  const payload = `${razorpayOrderId}|${paymentId}`;
  const effectiveSignature =
    order.mode === 'SANDBOX' && sandboxAutoSign
      ? hmacSign(signingSecret, payload)
      : razorpaySignature;

  const signatureValid = hmacVerify(signingSecret, payload, effectiveSignature);
  if (!signatureValid) {
    appendAuditLog(db, {
      orgId,
      actorType: 'USER',
      actorId: userId,
      category: 'BILLING',
      action: 'RAZORPAY_SIGNATURE_FAILED',
      target: razorpayOrderId,
      outcome: 'DENIED',
      severity: 'HIGH',
      metadata: { paymentId },
    });
    throw new Error('Razorpay payment signature verification failed (HMAC-SHA256 mismatch).');
  }

  const paidAt = new Date().toISOString();
  db.run(
    `UPDATE billing_orders SET status = 'PAID', razorpay_payment_id = ?, razorpay_signature = ?, paid_at = ? WHERE id = ?`,
    [paymentId, effectiveSignature, paidAt, order.id]
  );

  // Provision purchased licenses directly to organization
  db.run(
    `UPDATE organizations SET purchased_licenses = purchased_licenses + ?, billing_status = 'ACTIVE' WHERE id = ?`,
    [order.license_count, orgId]
  );

  const updatedOrg = db.get('SELECT * FROM organizations WHERE id = ?', [orgId]);
  const updatedOrder = db.get('SELECT * FROM billing_orders WHERE id = ?', [order.id]);

  appendAuditLog(db, {
    orgId,
    actorType: 'USER',
    actorId: userId,
    category: 'BILLING',
    action: 'LICENSES_PROVISIONED',
    target: razorpayOrderId,
    outcome: 'PAID',
    severity: 'INFO',
    metadata: {
      paymentId,
      addedLicenses: order.license_count,
      totalPurchasedLicenses: updatedOrg.purchased_licenses,
      totalUsd: order.total_usd,
      invoiceNumber: order.invoice_number,
    },
  });

  return {
    verified: true,
    order: updatedOrder,
    organization: updatedOrg,
  };
}
