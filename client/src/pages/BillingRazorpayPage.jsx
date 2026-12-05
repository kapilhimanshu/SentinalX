import React, { useEffect, useState } from 'react';
import {
  CreditCard,
  CheckCircle2,
  ShieldCheck,
  Receipt,
  Sparkles,
  Lock,
  AlertCircle,
} from 'lucide-react';
import { apiFetch } from '../lib/api.js';
import { useAuth } from '../context/AuthContext.jsx';

export default function BillingRazorpayPage() {
  const { user, refreshProfile } = useAuth();
  const [summary, setSummary] = useState(null);
  const [licenseCount, setLicenseCount] = useState(10);
  const [currency, setCurrency] = useState('INR');
  const [quote, setQuote] = useState(null);
  const [processing, setProcessing] = useState(false);
  const [statusMsg, setStatusMsg] = useState(null);
  const [selectedInvoice, setSelectedInvoice] = useState(null);

  const loadSummary = async () => {
    const res = await apiFetch('/api/billing/summary');
    setSummary(res);
  };

  useEffect(() => {
    loadSummary();
  }, []);

  useEffect(() => {
    const safeCount = Math.max(1, Math.floor(Number(licenseCount) || 1));
    apiFetch(`/api/billing/quote?licenses=${safeCount}&currency=${currency}`)
      .then(setQuote)
      .catch(() => {});
  }, [licenseCount, currency]);

  const handleCheckout = async () => {
    setProcessing(true);
    setStatusMsg(null);
    try {
      const safeCount = Math.max(1, Math.floor(Number(licenseCount) || 1));
      const orderData = await apiFetch('/api/billing/create-order', {
        method: 'POST',
        body: JSON.stringify({ licenseCount: safeCount, currency }),
      });

      // Live Razorpay Modal when live/test Razorpay keys are configured in .env AND Razorpay SDK loaded
      if (orderData.mode === 'LIVE_RAZORPAY' && window.Razorpay) {
        const rzp = new window.Razorpay({
          key: orderData.keyId,
          amount: orderData.quote.amountSubunit,
          currency: orderData.quote.currency,
          name: 'SentinalX Security',
          description: `${safeCount} License(s) @ Flat $2.00 USD each (No discounts)`,
          order_id: orderData.razorpayOrderId,
          prefill: {
            name: user?.fullName || '',
            email: user?.email || '',
          },
          theme: { color: '#06B6D4' },
          handler: async (response) => {
            try {
              const verified = await apiFetch('/api/billing/verify-payment', {
                method: 'POST',
                body: JSON.stringify({
                  razorpayOrderId: response.razorpay_order_id,
                  razorpayPaymentId: response.razorpay_payment_id,
                  razorpaySignature: response.razorpay_signature,
                }),
              });
              setStatusMsg({
                type: 'success',
                text: `Payment verified via HMAC-SHA256! Added ${safeCount} license(s). Total active seats: ${verified.organization.purchased_licenses}.`,
              });
              await loadSummary();
              await refreshProfile();
            } catch (err) {
              setStatusMsg({ type: 'error', text: err.message });
            }
          },
        });
        rzp.open();
      } else {
        // Verified Sandbox Mode (completes cryptographic HMAC-SHA256 verification + seat provisioning end-to-end)
        const verified = await apiFetch('/api/billing/verify-payment', {
          method: 'POST',
          body: JSON.stringify({
            razorpayOrderId: orderData.razorpayOrderId,
            sandboxAutoSign: true,
          }),
        });
        setStatusMsg({
          type: 'success',
          text: `Razorpay Sandbox Checkout Verified (HMAC-SHA256)! Provisioned +${safeCount} license(s) (${orderData.invoiceNumber}). Active seats: ${verified.organization.purchased_licenses}. Add your live RAZORPAY_KEY_ID & RAZORPAY_KEY_SECRET in .env to switch to Live Razorpay Checkout.`,
        });
        await loadSummary();
        await refreshProfile();
      }
    } catch (err) {
      setStatusMsg({ type: 'error', text: err.message });
    } finally {
      setProcessing(false);
    }
  };

  const viewInvoice = async (orderId) => {
    const inv = await apiFetch(`/api/billing/invoice/${orderId}`);
    setSelectedInvoice(inv);
  };

  const org = summary?.organization;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-extrabold text-white flex items-center gap-2">
            <CreditCard className="w-6 h-6 text-emerald-400" />
            Razorpay Licensing & Billing — Flat $2.00 USD / License
          </h1>
          <p className="text-xs sm:text-sm text-slate-400 mt-0.5">
            Pure linear pricing: equivalent to $2.00 USD per license with strictly NO user bar (1 to unlimited) and ZERO volume discounts.
          </p>
        </div>
        <span className={`text-xs font-mono px-3 py-1.5 rounded-full border ${
          summary?.pricingPolicy?.razorpayLiveMode
            ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/35'
            : 'bg-cyan-500/15 text-cyan-300 border-cyan-500/35'
        }`}>
          {summary?.pricingPolicy?.razorpayLiveMode ? 'RAZORPAY LIVE API CONNECTED' : 'RAZORPAY SANDBOX READY (.env keys optional)'}
        </span>
      </div>

      {/* Seat Allocation Summary */}
      <div className="grid sm:grid-cols-3 gap-4">
        <div className="sx-card rounded-2xl p-5">
          <div className="text-xs text-slate-400">Purchased Licenses</div>
          <div className="text-3xl font-extrabold font-mono text-white mt-1">{org?.purchased_licenses ?? '—'}</div>
          <div className="text-xs text-emerald-400 mt-1">Status: {org?.billing_status || 'ACTIVE'}</div>
        </div>
        <div className="sx-card rounded-2xl p-5">
          <div className="text-xs text-slate-400">Fixed License Rate</div>
          <div className="text-3xl font-extrabold font-mono text-cyan-400 mt-1">$2.00 <span className="text-sm font-normal text-slate-400">USD / seat</span></div>
          <div className="text-xs text-slate-400 mt-1">Zero tiers • Zero volume discounts • No seat bar</div>
        </div>
        <div className="sx-card rounded-2xl p-5">
          <div className="text-xs text-slate-400">Included in Every $2 License</div>
          <div className="text-xs text-slate-200 mt-2 space-y-1">
            <div className="flex items-center gap-1.5"><CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" /> Full EDR + Assistant "X" + AI Passports</div>
            <div className="flex items-center gap-1.5"><CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" /> Web + Native iOS & Android + Chrome Extension</div>
          </div>
        </div>
      </div>

      {statusMsg && (
        <div className={`rounded-xl p-4 text-xs flex items-start gap-2.5 border ${
          statusMsg.type === 'success'
            ? 'bg-emerald-500/15 border-emerald-500/40 text-emerald-200'
            : 'bg-rose-500/15 border-rose-500/40 text-rose-200'
        }`}>
          {statusMsg.type === 'success' ? <CheckCircle2 className="w-4 h-4 shrink-0 mt-0.5 text-emerald-400" /> : <AlertCircle className="w-4 h-4 shrink-0 mt-0.5 text-rose-400" />}
          <span>{statusMsg.text}</span>
        </div>
      )}

      {/* Razorpay Checkout Card */}
      <div className="sx-card-glow rounded-2xl p-6 space-y-5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-base font-bold text-white flex items-center gap-2">
              <Sparkles className="w-4 h-4 text-cyan-400" />
              Purchase Additional Licenses Instantly
            </h2>
            <p className="text-xs text-slate-400 mt-0.5">
              Server-side immutable pricing guarantees exact $2.00 × N calculation with HMAC-SHA256 Razorpay verification.
            </p>
          </div>
          <div className="flex rounded-lg bg-slate-950 p-1 border border-slate-800 text-xs">
            {['INR', 'USD'].map((c) => (
              <button
                key={c}
                onClick={() => setCurrency(c)}
                className={`px-3 py-1 rounded-md font-bold cursor-pointer ${
                  currency === c ? 'bg-cyan-500 text-slate-950' : 'text-slate-400 hover:text-white'
                }`}
              >
                Bill in {c}
              </button>
            ))}
          </div>
        </div>

        <div className="grid md:grid-cols-12 gap-5 items-center">
          <div className="md:col-span-5 space-y-2">
            <label className="text-xs font-semibold text-slate-300 block">
              Enter Any License Quantity (1 to 100,000+ — No Bar)
            </label>
            <input
              type="number"
              min={1}
              value={licenseCount}
              onChange={(e) => setLicenseCount(Math.max(1, Number(e.target.value) || 1))}
              className="w-full rounded-xl bg-slate-950 border border-slate-700 px-4 py-3 text-lg font-mono font-bold text-white focus:outline-none focus:border-cyan-400"
            />
            <div className="flex flex-wrap gap-1.5">
              {[1, 5, 25, 100, 500, 1000].map((preset) => (
                <button
                  key={preset}
                  type="button"
                  onClick={() => setLicenseCount(preset)}
                  className="text-[11px] font-mono px-2.5 py-1 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700 text-slate-300 cursor-pointer"
                >
                  {preset} seat{preset > 1 ? 's' : ''}
                </button>
              ))}
            </div>
          </div>

          <div className="md:col-span-7 rounded-2xl bg-slate-950/90 border border-slate-800 p-5 space-y-3">
            <div className="flex justify-between text-xs text-slate-400">
              <span>Unit Rate (Fixed Global Rate)</span>
              <span className="font-mono text-white">{quote?.unitDisplay || '$2.00 USD / license'}</span>
            </div>
            <div className="flex justify-between text-xs text-slate-400">
              <span>Volume Discount (Any Seat Count)</span>
              <span className="font-mono text-slate-300">$0.00 (No Discounts Policy)</span>
            </div>
            <div className="flex justify-between items-baseline pt-3 border-t border-slate-800">
              <span className="text-sm font-bold text-white">Total Payable via Razorpay</span>
              <span className="text-2xl font-extrabold font-mono text-emerald-400">
                {quote?.displayTotal || `$${(licenseCount * 2).toFixed(2)} USD`}
              </span>
            </div>

            <button
              onClick={handleCheckout}
              disabled={processing}
              className="w-full py-3 rounded-xl bg-gradient-to-r from-emerald-500 to-cyan-500 hover:from-emerald-400 hover:to-cyan-400 text-slate-950 font-extrabold text-sm flex items-center justify-center gap-2 transition cursor-pointer disabled:opacity-60"
            >
              <Lock className="w-4 h-4" />
              {processing ? 'Processing Razorpay Order...' : `Pay with Razorpay — Provision ${licenseCount} License(s)`}
            </button>
          </div>
        </div>
      </div>

      {/* Billing & Invoice History */}
      <div className="sx-card rounded-2xl p-5 space-y-3">
        <h2 className="text-sm font-bold text-white flex items-center gap-2">
          <Receipt className="w-4 h-4 text-cyan-400" />
          Razorpay Payment History & Invoices
        </h2>
        {!summary?.orders?.length ? (
          <div className="text-xs text-slate-400 py-6 text-center">
            No Razorpay orders yet. Purchase any number of licenses above to test live order creation, HMAC verification, and instant seat provisioning!
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-800 text-slate-400">
                  <th className="py-2 pr-3">Invoice</th>
                  <th className="py-2 pr-3">Razorpay Order ID</th>
                  <th className="py-2 pr-3">Licenses</th>
                  <th className="py-2 pr-3">Amount</th>
                  <th className="py-2 pr-3">Status</th>
                  <th className="py-2">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {summary.orders.map((ord) => (
                  <tr key={ord.id}>
                    <td className="py-2.5 pr-3 font-mono text-white">{ord.invoice_number}</td>
                    <td className="py-2.5 pr-3 font-mono text-slate-400">{ord.razorpay_order_id}</td>
                    <td className="py-2.5 pr-3 font-mono text-cyan-300">{ord.license_count} × $2.00</td>
                    <td className="py-2.5 pr-3 font-mono text-emerald-300">{ord.display_total}</td>
                    <td className="py-2.5 pr-3">
                      <span className={`text-[10px] font-bold px-2 py-0.5 rounded-full ${
                        ord.status === 'PAID' ? 'bg-emerald-500/20 text-emerald-300' : 'bg-amber-500/20 text-amber-300'
                      }`}>
                        {ord.status}
                      </span>
                    </td>
                    <td className="py-2.5">
                      <button
                        onClick={() => viewInvoice(ord.id)}
                        className="text-cyan-400 hover:underline font-semibold cursor-pointer"
                      >
                        View Invoice
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Invoice Modal */}
      {selectedInvoice && (
        <div className="fixed inset-0 z-50 bg-black/75 backdrop-blur-sm flex items-center justify-center p-4" onClick={() => setSelectedInvoice(null)}>
          <div className="sx-card-glow rounded-2xl max-w-lg w-full p-6 space-y-4" onClick={(e) => e.stopPropagation()}>
            <div className="flex items-center justify-between border-b border-slate-800 pb-3">
              <div>
                <div className="text-sm font-extrabold text-white flex items-center gap-2">
                  <ShieldCheck className="w-4 h-4 text-emerald-400" />
                  SentinalX Official License Invoice
                </div>
                <div className="text-xs font-mono text-cyan-400">{selectedInvoice.invoiceNumber}</div>
              </div>
              <button onClick={() => setSelectedInvoice(null)} className="text-xs text-slate-400 hover:text-white cursor-pointer">Close</button>
            </div>
            <div className="text-xs space-y-2">
              <div className="flex justify-between"><span className="text-slate-400">Billed To:</span><span className="text-white font-semibold">{selectedInvoice.issuedTo} ({selectedInvoice.domain})</span></div>
              <div className="flex justify-between"><span className="text-slate-400">Razorpay Order:</span><span className="font-mono text-slate-200">{selectedInvoice.razorpayOrderId}</span></div>
              <div className="flex justify-between"><span className="text-slate-400">Payment ID:</span><span className="font-mono text-slate-200">{selectedInvoice.razorpayPaymentId || '—'}</span></div>
              <div className="rounded-xl bg-slate-950 border border-slate-800 p-3 mt-2 space-y-1">
                <div className="font-semibold text-white">{selectedInvoice.lineItems[0].description}</div>
                <div className="text-slate-400">Qty: {selectedInvoice.lineItems[0].quantity} • Unit: {selectedInvoice.lineItems[0].unitPriceUsd}</div>
                <div className="text-slate-400">{selectedInvoice.lineItems[0].discount}</div>
                <div className="text-emerald-400 font-mono font-bold text-sm pt-1">Total Paid: {selectedInvoice.totalCharged}</div>
              </div>
            </div>
            <button onClick={() => window.print()} className="w-full py-2 rounded-xl bg-cyan-500 text-slate-950 font-bold text-xs cursor-pointer">
              Print / Save PDF Invoice
            </button>
          </div>
        </div>
      )}
    </div>
  );
}
