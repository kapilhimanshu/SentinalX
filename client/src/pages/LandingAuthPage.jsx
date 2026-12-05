import React, { useState, useEffect } from 'react';
import {
  Shield,
  Bot,
  Laptop,
  Lock,
  Sparkles,
  CheckCircle2,
  ArrowRight,
  Smartphone,
  CreditCard,
  KeyRound,
  AlertCircle,
} from 'lucide-react';
import { useAuth } from '../context/AuthContext.jsx';
import { apiFetch } from '../lib/api.js';

export default function LandingAuthPage() {
  const { login, register, acceptInvite } = useAuth();
  const [mode, setMode] = useState('login'); // login | register | invite
  const [email, setEmail] = useState('founder@sentinalx.io');
  const [password, setPassword] = useState('SentinalX@2026!');
  const [totpCode, setTotpCode] = useState('');
  const [mfaRequired, setMfaRequired] = useState(false);
  const [orgName, setOrgName] = useState('');
  const [fullName, setFullName] = useState('');
  const [initialLicenses, setInitialLicenses] = useState(5);
  const [inviteToken, setInviteToken] = useState('');
  const [invitePreview, setInvitePreview] = useState(null);
  const [calcSeats, setCalcSeats] = useState(25);
  const [calcCurrency, setCalcCurrency] = useState('INR');
  const [quote, setQuote] = useState(null);
  const [error, setError] = useState('');
  const [submitting, setSubmitting] = useState(false);

  // Auto-detect ?invite=sxinv_... link from Client Admin
  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    const inv = params.get('invite');
    if (inv) {
      setMode('invite');
      setInviteToken(inv);
      apiFetch(`/api/auth/invite/${encodeURIComponent(inv)}`)
        .then((preview) => {
          setInvitePreview(preview);
          setFullName(preview.fullName || '');
          setPassword('');
        })
        .catch((err) => setError(err.message));
    }
  }, []);

  useEffect(() => {
    apiFetch(`/api/billing/quote?licenses=${Math.max(1, Number(calcSeats) || 1)}&currency=${calcCurrency}`)
      .then(setQuote)
      .catch(() => {});
  }, [calcSeats, calcCurrency]);

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError('');
    setSubmitting(true);
    try {
      if (mode === 'login') {
        const res = await login(email, password, totpCode || undefined);
        if (res?.mfaRequired) {
          setMfaRequired(true);
        }
      } else if (mode === 'invite') {
        await acceptInvite({ token: inviteToken.trim(), fullName: fullName || undefined, password });
        window.history.replaceState({}, '', '/');
      } else {
        await register({
          organizationName: orgName,
          fullName,
          email,
          password,
          initialLicenses: Math.max(1, Number(initialLicenses) || 1),
        });
      }
    } catch (err) {
      setError(err.message);
    } finally {
      setSubmitting(false);
    }
  };

  const quickDemoLogin = async (demoEmail, demoPass) => {
    setError('');
    setSubmitting(true);
    try {
      await login(demoEmail, demoPass);
    } catch (err) {
      setError(err.message);
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="min-h-screen sx-grid-bg flex flex-col">
      {/* Top bar — Invisible Guardian Brand Header */}
      <header className="border-b border-[#0066FF]/25 bg-[#070A12]/90 backdrop-blur-md sticky top-0 z-20">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 h-16 flex items-center justify-between">
          <div className="flex items-center gap-3">
            <img
              src="/sentinalx-logo.png"
              alt="SentinalX Logo"
              className="w-10 h-10 rounded-xl bg-white/95 p-0.5 object-contain shadow-[0_0_18px_rgba(0,240,255,0.35)]"
            />
            <div>
              <div className="flex items-center gap-2">
                <span className="font-extrabold tracking-tight text-lg text-white">Sentinal<span className="text-[#00F0FF]">X</span></span>
                <span className="text-[10px] font-mono px-2 py-0.5 rounded-full bg-[#1A1464]/70 text-[#00F0FF] border border-[#00F0FF]/35">
                  Invisible Guardian
                </span>
              </div>
              <div className="text-[10px] text-slate-400 tracking-wide">Silent Protection. Visible Confidence.</div>
            </div>
          </div>
          <div className="hidden sm:flex items-center gap-3 text-xs text-slate-400">
            <span className="flex items-center gap-1.5 px-2.5 py-1 rounded-full bg-slate-900 border border-slate-800">
              <Smartphone className="w-3.5 h-3.5 text-emerald-400" /> Web + iOS + Android
            </span>
            <span className="flex items-center gap-1.5 px-2.5 py-1 rounded-full bg-slate-900 border border-slate-800">
              <Lock className="w-3.5 h-3.5 text-cyan-400" /> AES-256-GCM • Ed25519
            </span>
            <span className="flex items-center gap-1.5 px-2.5 py-1 rounded-full bg-emerald-500/10 text-emerald-300 border border-emerald-500/30 font-semibold">
              <CreditCard className="w-3.5 h-3.5" /> Flat $2 / License
            </span>
          </div>
        </div>
      </header>

      <main className="flex-1 max-w-7xl w-full mx-auto px-4 sm:px-6 py-8 lg:py-12 grid lg:grid-cols-12 gap-8 items-start">
        {/* Left Pitch & Live $2/License Calculator */}
        <div className="lg:col-span-7 space-y-6">
          <div className="inline-flex items-center gap-2 px-3 py-1 rounded-full bg-[#1A1464]/60 border border-[#00F0FF]/35 text-[#00F0FF] text-xs font-medium">
            <Sparkles className="w-3.5 h-3.5" />
            Silent Protection. Visible Confidence.
          </div>

          <h1 className="text-3xl sm:text-5xl font-extrabold tracking-tight text-white leading-tight">
            Invisible Guardian for every{' '}
            <span className="text-transparent bg-clip-text bg-gradient-to-r from-[#0066FF] via-[#00D4FF] to-[#00F0FF]">
              Device, Person &amp; AI Agent.
            </span>
          </h1>

          <p className="text-slate-300 text-sm sm:text-base leading-relaxed max-w-2xl">
            An AI-powered endpoint security identity built around invisible vigilance, rapid defense, and trusted resilience.{' '}
            <strong className="text-white">SentinalX</strong> unifies endpoint EDR,{' '}
            <strong className="text-white">Assistant "X"</strong> local-first human guidance,{' '}
            <strong className="text-white">Ed25519 AI Agent Passports</strong>, and a sub-100ms{' '}
            <strong className="text-white">Action &amp; MCP Firewall</strong>.
          </p>

          {/* Brand Keywords Pill Strip */}
          <div className="flex flex-wrap gap-2 text-[11px] font-mono">
            {['Adaptive', 'Vigilant', 'Resilient', 'Intelligent', 'Secure'].map((kw) => (
              <span key={kw} className="px-2.5 py-1 rounded-lg bg-[#1A1464]/45 border border-[#0066FF]/35 text-[#7AEFFF]">
                {kw}
              </span>
            ))}
          </div>

          {/* Four Pillars */}
          <div className="grid sm:grid-cols-2 gap-3">
            {[
              { icon: Laptop, title: '1. Device Protection (EDR/NGAV)', desc: 'Ransomware defense, device isolation, firewall, USB/App control, DLP, encryption & XDR.' },
              { icon: Sparkles, title: '2. Assistant "X" (Guardian AI)', desc: 'Real-time email, browser, OAuth, Shadow AI, OTP scam & local PII redaction assistant.' },
              { icon: Bot, title: '3. AI Agent Protection', desc: 'Shadow AI discovery, signed Ed25519 Passports, Kill Switch, Memory checkpoints & AI-BOM.' },
              { icon: Shield, title: '4. Action Security & Future Lab', desc: 'MCP proxy firewall, Attack-Path graph, Digital Twin simulator & Bounded Autonomous SOC.' },
            ].map((item) => (
              <div key={item.title} className="sx-card rounded-xl p-4 flex gap-3">
                <div className="w-9 h-9 rounded-lg bg-cyan-500/10 border border-cyan-500/20 flex items-center justify-center shrink-0">
                  <item.icon className="w-4 h-4 text-cyan-400" />
                </div>
                <div>
                  <h3 className="text-sm font-semibold text-white">{item.title}</h3>
                  <p className="text-xs text-slate-400 mt-1 leading-relaxed">{item.desc}</p>
                </div>
              </div>
            ))}
          </div>

          {/* Transparent Flat $2/License Calculator */}
          <div className="sx-card-glow rounded-2xl p-5 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h2 className="text-sm font-bold text-white flex items-center gap-2">
                  <CreditCard className="w-4 h-4 text-emerald-400" />
                  Transparent Razorpay Licensing — Flat $2.00 USD / License
                </h2>
                <p className="text-xs text-slate-400 mt-0.5">
                  Strictly no user minimum/maximum bar and zero volume discounts for more or fewer users.
                </p>
              </div>
              <div className="flex rounded-lg bg-slate-900 p-1 border border-slate-800 text-xs">
                {['INR', 'USD'].map((cur) => (
                  <button
                    key={cur}
                    type="button"
                    onClick={() => setCalcCurrency(cur)}
                    className={`px-3 py-1 rounded-md font-medium transition ${
                      calcCurrency === cur ? 'bg-cyan-500 text-slate-950' : 'text-slate-400 hover:text-white'
                    }`}
                  >
                    {cur}
                  </button>
                ))}
              </div>
            </div>

            <div className="grid sm:grid-cols-2 gap-4 items-center">
              <div>
                <label className="text-xs text-slate-400 block mb-1">Number of Licenses (1 to unlimited)</label>
                <input
                  type="number"
                  min={1}
                  value={calcSeats}
                  onChange={(e) => setCalcSeats(Math.max(1, Number(e.target.value) || 1))}
                  className="w-full rounded-lg bg-slate-950 border border-slate-700 px-3 py-2 text-white font-mono text-sm focus:outline-none focus:border-cyan-400"
                />
              </div>
              <div className="rounded-xl bg-slate-950/90 border border-slate-800 p-3.5">
                <div className="text-[11px] uppercase tracking-wider text-slate-400">Exact Total (No Discounts)</div>
                <div className="text-xl font-extrabold text-emerald-400 font-mono mt-0.5">
                  {quote ? quote.displayTotal : `$${(calcSeats * 2).toFixed(2)} USD`}
                </div>
                <div className="text-[11px] text-slate-400 mt-0.5">
                  {calcSeats} × $2.00 USD = ${(calcSeats * 2).toFixed(2)} USD • Powered by Razorpay
                </div>
              </div>
            </div>
          </div>
        </div>

        {/* Right Auth Card */}
        <div className="lg:col-span-5">
          <div className="sx-card-glow rounded-2xl p-6 sm:p-7 space-y-5">
            <div className="flex rounded-xl bg-slate-950 p-1 border border-slate-800">
              <button
                type="button"
                onClick={() => { setMode('login'); setError(''); setMfaRequired(false); }}
                className={`flex-1 py-2 text-xs font-semibold rounded-lg transition cursor-pointer ${
                  mode === 'login' ? 'bg-cyan-500 text-slate-950' : 'text-slate-400 hover:text-white'
                }`}
              >
                Sign In
              </button>
              <button
                type="button"
                onClick={() => { setMode('register'); setError(''); setMfaRequired(false); }}
                className={`flex-1 py-2 text-xs font-semibold rounded-lg transition cursor-pointer ${
                  mode === 'register' ? 'bg-cyan-500 text-slate-950' : 'text-slate-400 hover:text-white'
                }`}
              >
                New Client Org
              </button>
              <button
                type="button"
                onClick={() => { setMode('invite'); setError(''); setPassword(''); }}
                className={`flex-1 py-2 text-xs font-semibold rounded-lg transition cursor-pointer ${
                  mode === 'invite' ? 'bg-cyan-500 text-slate-950' : 'text-slate-400 hover:text-white'
                }`}
              >
                Accept Invite
              </button>
            </div>

            {mode === 'login' && (
              <div className="rounded-xl bg-cyan-500/10 border border-cyan-500/25 p-3.5 space-y-2">
                <div className="text-xs font-semibold text-cyan-200">Sandbox Quick Sign-In</div>
                <div className="grid grid-cols-3 gap-1.5">
                  <button
                    type="button"
                    onClick={() => quickDemoLogin('superadmin@sentinalx.io', 'SuperAdmin@2026!')}
                    disabled={submitting}
                    className="px-2 py-1.5 rounded-lg bg-violet-500/25 hover:bg-violet-500/35 text-violet-200 border border-violet-500/40 font-bold text-[11px] transition cursor-pointer"
                  >
                    Super Admin
                  </button>
                  <button
                    type="button"
                    onClick={() => quickDemoLogin('founder@sentinalx.io', 'SentinalX@2026!')}
                    disabled={submitting}
                    className="px-2 py-1.5 rounded-lg bg-cyan-400 hover:bg-cyan-300 text-slate-950 font-bold text-[11px] transition cursor-pointer"
                  >
                    Client Admin
                  </button>
                  <button
                    type="button"
                    onClick={() => quickDemoLogin('priya.sharma@sentinalx.io', 'Employee@2026!')}
                    disabled={submitting}
                    className="px-2 py-1.5 rounded-lg bg-emerald-500/25 hover:bg-emerald-500/35 text-emerald-200 border border-emerald-500/40 font-bold text-[11px] transition cursor-pointer"
                  >
                    Employee User
                  </button>
                </div>
              </div>
            )}

            {error && (
              <div className="rounded-lg bg-rose-500/15 border border-rose-500/40 px-3 py-2.5 text-xs text-rose-200 flex items-center gap-2">
                <AlertCircle className="w-4 h-4 shrink-0 text-rose-400" />
                <span>{error}</span>
              </div>
            )}

            <form onSubmit={handleSubmit} className="space-y-4">
              {mode === 'register' && (
                <>
                  <div>
                    <label className="block text-xs font-medium text-slate-300 mb-1">Organization / Company Name</label>
                    <input
                      type="text"
                      required
                      value={orgName}
                      onChange={(e) => setOrgName(e.target.value)}
                      placeholder="Acme Financial Labs"
                      className="w-full rounded-lg bg-slate-950 border border-slate-700 px-3.5 py-2.5 text-sm text-white focus:outline-none focus:border-cyan-400"
                    />
                  </div>
                  <div className="grid grid-cols-2 gap-3">
                    <div>
                      <label className="block text-xs font-medium text-slate-300 mb-1">Your Full Name</label>
                      <input
                        type="text"
                        required
                        value={fullName}
                        onChange={(e) => setFullName(e.target.value)}
                        placeholder="Priya Sharma"
                        className="w-full rounded-lg bg-slate-950 border border-slate-700 px-3.5 py-2.5 text-sm text-white focus:outline-none focus:border-cyan-400"
                      />
                    </div>
                    <div>
                      <label className="block text-xs font-medium text-slate-300 mb-1">Initial Licenses ($2 ea)</label>
                      <input
                        type="number"
                        min={1}
                        required
                        value={initialLicenses}
                        onChange={(e) => setInitialLicenses(e.target.value)}
                        className="w-full rounded-lg bg-slate-950 border border-slate-700 px-3.5 py-2.5 text-sm font-mono text-white focus:outline-none focus:border-cyan-400"
                      />
                    </div>
                  </div>
                </>
              )}

              {mode === 'invite' && (
                <>
                  {invitePreview && (
                    <div className="rounded-xl bg-emerald-500/10 border border-emerald-500/35 p-3 text-xs text-emerald-200 space-y-0.5">
                      <div className="font-bold">Invited to {invitePreview.organizationName}</div>
                      <div className="font-mono text-[11px]">{invitePreview.email} • Assigned Role: {invitePreview.role}</div>
                    </div>
                  )}
                  <div>
                    <label className="block text-xs font-medium text-slate-300 mb-1">Invite Token (from your Admin link)</label>
                    <input
                      type="text"
                      required
                      value={inviteToken}
                      onChange={(e) => setInviteToken(e.target.value)}
                      placeholder="sxinv_..."
                      className="w-full rounded-lg bg-slate-950 border border-slate-700 px-3.5 py-2.5 text-xs font-mono text-white focus:outline-none focus:border-cyan-400"
                    />
                  </div>
                  <div>
                    <label className="block text-xs font-medium text-slate-300 mb-1">Confirm Your Full Name</label>
                    <input
                      type="text"
                      value={fullName}
                      onChange={(e) => setFullName(e.target.value)}
                      placeholder="Your Name"
                      className="w-full rounded-lg bg-slate-950 border border-slate-700 px-3.5 py-2.5 text-sm text-white focus:outline-none focus:border-cyan-400"
                    />
                  </div>
                </>
              )}

              {mode !== 'invite' && (
                <div>
                  <label className="block text-xs font-medium text-slate-300 mb-1">Work Email</label>
                  <input
                    type="email"
                    required
                    value={email}
                    onChange={(e) => setEmail(e.target.value)}
                    placeholder="you@company.com"
                    className="w-full rounded-lg bg-slate-950 border border-slate-700 px-3.5 py-2.5 text-sm text-white focus:outline-none focus:border-cyan-400"
                  />
                </div>
              )}

              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1">
                  {mode === 'invite' ? 'Set Your Strong Personal Password' : 'Password'}
                </label>
                <input
                  type="password"
                  required
                  minLength={mode === 'login' ? 1 : 10}
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder={mode === 'login' ? '••••••••••••' : 'Min 10 characters (scrypt hardened)'}
                  className="w-full rounded-lg bg-slate-950 border border-slate-700 px-3.5 py-2.5 text-sm text-white focus:outline-none focus:border-cyan-400"
                />
              </div>

              {mfaRequired && (
                <div>
                  <label className="block text-xs font-medium text-cyan-300 mb-1 flex items-center gap-1.5">
                    <KeyRound className="w-3.5 h-3.5" /> 6-Digit Authenticator TOTP Code
                  </label>
                  <input
                    type="text"
                    required
                    maxLength={6}
                    value={totpCode}
                    onChange={(e) => setTotpCode(e.target.value)}
                    placeholder="123456"
                    className="w-full rounded-lg bg-slate-950 border border-cyan-500/60 px-3.5 py-2.5 text-sm font-mono tracking-widest text-white focus:outline-none"
                  />
                </div>
              )}

              <button
                type="submit"
                disabled={submitting}
                className="w-full py-3 rounded-xl bg-gradient-to-r from-cyan-500 to-blue-600 hover:from-cyan-400 hover:to-blue-500 text-slate-950 font-bold text-sm flex items-center justify-center gap-2 transition cursor-pointer disabled:opacity-60"
              >
                {submitting ? 'Authenticating...' : mode === 'login' ? 'Launch Security Command Center' : mode === 'invite' ? 'Activate Licensed Account' : 'Provision Tenant & Launch'}
                <ArrowRight className="w-4 h-4" />
              </button>
            </form>

            <div className="pt-3 border-t border-slate-800 space-y-1.5 text-[11px] text-slate-400">
              <div className="flex items-center gap-1.5">
                <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" />
                Zero-Trust Local Redaction: Passwords & OTPs never leave your device
              </div>
              <div className="flex items-center gap-1.5">
                <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" />
                Installable PWA + Native iOS & Android (Capacitor) + Chrome MV3 Extension
              </div>
            </div>
          </div>
        </div>
      </main>
    </div>
  );
}
