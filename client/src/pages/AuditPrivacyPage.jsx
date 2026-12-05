import React, { useEffect, useState } from 'react';
import {
  FileCheck2,
  Lock,
  ShieldCheck,
  Download,
  KeyRound,
  Smartphone,
  CheckCircle2,
  RefreshCw,
} from 'lucide-react';
import { apiFetch } from '../lib/api.js';
import { useAuth } from '../context/AuthContext.jsx';

export default function AuditPrivacyPage() {
  const { user, refreshProfile } = useAuth();
  const [auditData, setAuditData] = useState(null);
  const [cryptoInv, setCryptoInv] = useState(null);
  const [mfaSetup, setMfaSetup] = useState(null);
  const [mfaCode, setMfaCode] = useState('');
  const [mfaMsg, setMfaMsg] = useState('');
  const [privacyMsg, setPrivacyMsg] = useState('');

  const isStaff = ['SUPER_ADMIN', 'OWNER', 'SECURITY_ADMIN', 'ANALYST'].includes(user?.role);

  const load = async () => {
    if (!isStaff) return;
    const [a, c] = await Promise.all([
      apiFetch('/api/audit'),
      apiFetch('/api/nextstage/crypto-inventory'),
    ]);
    setAuditData(a);
    setCryptoInv(c);
  };

  useEffect(() => {
    load();
  }, [isStaff]);

  const verifyChain = async () => {
    const res = await apiFetch('/api/audit/verify');
    setAuditData((prev) => ({ ...prev, integrity: res }));
  };

  const startMfa = async () => {
    const res = await apiFetch('/api/auth/mfa/setup', { method: 'POST' });
    setMfaSetup(res);
    setMfaMsg('');
  };

  const confirmMfa = async (e) => {
    e.preventDefault();
    try {
      await apiFetch('/api/auth/mfa/verify', { method: 'POST', body: JSON.stringify({ code: mfaCode }) });
      setMfaMsg('TOTP MFA successfully activated on your account!');
      setMfaSetup(null);
      await refreshProfile();
    } catch (err) {
      setMfaMsg(err.message);
    }
  };

  const toggleProfile = async (mode) => {
    await apiFetch('/api/auth/privacy', {
      method: 'PATCH',
      body: JSON.stringify({ profileMode: mode, privacyConsent: user?.privacyConsent }),
    });
    await refreshProfile();
    setPrivacyMsg(`Switched active privacy boundary to ${mode} profile.`);
  };

  const toggleConsentKey = async (key) => {
    const updated = { ...(user?.privacyConsent || {}), [key]: !user?.privacyConsent?.[key] };
    await apiFetch('/api/auth/privacy', {
      method: 'PATCH',
      body: JSON.stringify({ profileMode: user?.profileMode || 'WORK', privacyConsent: updated }),
    });
    await refreshProfile();
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-extrabold text-white">
          {isStaff ? 'Tamper-Evident Audit Ledger, Privacy & Cryptography' : 'My Privacy Controls & Multi-Factor Authentication'}
        </h1>
        <p className="text-xs sm:text-sm text-slate-400 mt-0.5">
          {isStaff
            ? 'SHA-256 hash-chained audit trail, AES-256-GCM vault posture, TOTP MFA, Work/Personal privacy boundaries & mobile transparency.'
            : 'Control your Work/Personal privacy boundaries, explicit Assistant "X" consents, and TOTP authenticator MFA.'}
        </p>
      </div>

      {/* Cryptographic Posture + Privacy / MFA */}
      <div className="grid lg:grid-cols-12 gap-6">
        {isStaff && (
          <div className="lg:col-span-6 sx-card-glow rounded-2xl p-5 space-y-4">
            <h2 className="text-sm font-bold text-white flex items-center gap-2">
              <Lock className="w-4 h-4 text-cyan-400" />
              Active Cryptographic & Encryption Inventory
            </h2>
            <div className="space-y-2">
              {cryptoInv?.algorithms?.map((alg) => (
                <div key={alg.layer} className="rounded-xl bg-slate-950 border border-slate-800 p-3 flex items-center justify-between gap-2 text-xs">
                  <div>
                    <div className="font-semibold text-white">{alg.layer}</div>
                    <div className="font-mono text-[11px] text-slate-400 mt-0.5">{alg.algorithm}</div>
                  </div>
                  <span className="shrink-0 font-mono text-[10px] font-bold px-2 py-0.5 rounded-full bg-emerald-500/15 text-emerald-300">
                    {alg.status}
                  </span>
                </div>
              ))}
            </div>
          </div>
        )}

        {/* Privacy & Trust Controls + TOTP MFA */}
        <div className={`${isStaff ? 'lg:col-span-6' : 'lg:col-span-12'} space-y-5`}>
          <div className="sx-card rounded-2xl p-5 space-y-3">
            <div className="flex items-center justify-between">
              <h2 className="text-sm font-bold text-white flex items-center gap-2">
                <ShieldCheck className="w-4 h-4 text-emerald-400" />
                Privacy & Trust Controls (Zero Surveillance Guarantee)
              </h2>
              <div className="flex rounded-lg bg-slate-950 p-1 border border-slate-800 text-[11px]">
                {['WORK', 'PERSONAL'].map((m) => (
                  <button
                    key={m}
                    onClick={() => toggleProfile(m)}
                    className={`px-2.5 py-1 rounded font-bold cursor-pointer ${
                      user?.profileMode === m ? 'bg-cyan-500 text-slate-950' : 'text-slate-400'
                    }`}
                  >
                    {m}
                  </button>
                ))}
              </div>
            </div>
            {privacyMsg && <div className="text-xs text-cyan-300">{privacyMsg}</div>}
            <div className="space-y-2 text-xs">
              {[
                { key: 'localRedactionOnly', label: 'Local-Only PII & Secret Redaction Before Any Cloud Check' },
                { key: 'separatePersonalProfile', label: 'Strictly Isolate Personal Profile from Employer Telemetry' },
                { key: 'breachMonitoringConsent', label: 'Authorized Breach Exposure Monitoring (Explicit Opt-In)' },
                { key: 'mobileShareSheetEnabled', label: 'iOS & Android User-Initiated Share Sheet Inspection' },
              ].map((item) => (
                <label key={item.key} className="flex items-center justify-between rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 cursor-pointer">
                  <span className="text-slate-200">{item.label}</span>
                  <input
                    type="checkbox"
                    checked={Boolean(user?.privacyConsent?.[item.key])}
                    onChange={() => toggleConsentKey(item.key)}
                    className="accent-cyan-400 w-4 h-4"
                  />
                </label>
              ))}
              <div className="rounded-lg bg-emerald-500/10 border border-emerald-500/25 p-2.5 text-[11px] text-emerald-200 flex items-start gap-2">
                <Smartphone className="w-4 h-4 shrink-0 mt-0.5 text-emerald-400" />
                <span>
                  <strong>Platform Transparency:</strong> Passwords and OTPs are NEVER collected for cloud analysis. On iOS/Android, OS sandboxing restricts background cross-app inspection — encrypted messages are analyzed only via user-initiated Share Sheet or authorized integrations.
                </span>
              </div>
            </div>
          </div>

          <div className="sx-card rounded-2xl p-5 space-y-3">
            <div className="flex items-center justify-between">
              <h2 className="text-sm font-bold text-white flex items-center gap-2">
                <KeyRound className="w-4 h-4 text-amber-400" />
                RFC 6238 TOTP Multi-Factor Authentication
              </h2>
              <span className={`text-[10px] font-mono px-2 py-0.5 rounded-full ${
                user?.mfaEnabled ? 'bg-emerald-500/20 text-emerald-300' : 'bg-amber-500/20 text-amber-300'
              }`}>
                {user?.mfaEnabled ? 'MFA ACTIVE' : 'RECOMMENDED'}
              </span>
            </div>
            {!mfaSetup ? (
              <button
                onClick={startMfa}
                className="px-3.5 py-2 rounded-lg bg-amber-500/20 hover:bg-amber-500/30 text-amber-200 border border-amber-500/35 text-xs font-bold cursor-pointer"
              >
                {user?.mfaEnabled ? 'Rotate TOTP Secret' : 'Enable Authenticator App MFA'}
              </button>
            ) : (
              <form onSubmit={confirmMfa} className="space-y-2.5 text-xs">
                <div className="rounded-lg bg-slate-950 border border-slate-800 p-3 font-mono text-cyan-300 break-all">
                  Base32 Secret: {mfaSetup.secret}
                </div>
                <div className="flex gap-2">
                  <input
                    required
                    maxLength={6}
                    value={mfaCode}
                    onChange={(e) => setMfaCode(e.target.value)}
                    placeholder="Enter 6-digit code"
                    className="flex-1 rounded-lg bg-slate-950 border border-slate-700 px-3 py-2 font-mono text-white"
                  />
                  <button type="submit" className="px-4 py-2 rounded-lg bg-emerald-500 text-slate-950 font-bold cursor-pointer">
                    Verify & Activate
                  </button>
                </div>
              </form>
            )}
            {mfaMsg && <div className="text-xs text-emerald-300">{mfaMsg}</div>}
          </div>
        </div>
      </div>

      {/* Tamper-Evident Hash-Chained Audit Ledger (Admin/Analyst only) */}
      {isStaff && (
      <div className="sx-card rounded-2xl p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-sm font-bold text-white flex items-center gap-2">
              <FileCheck2 className="w-4 h-4 text-emerald-400" />
              Tamper-Evident SHA-256 Hash-Chained Audit Trail
            </h2>
            <p className="text-[11px] text-slate-400 mt-0.5">
              Every mediated action, policy change, passport event & Razorpay billing record is cryptographically linked to the prior entry without storing private user content.
            </p>
          </div>
          <div className="flex items-center gap-2">
            <button
              onClick={verifyChain}
              className="px-3 py-1.5 rounded-lg bg-emerald-500/20 hover:bg-emerald-500/30 text-emerald-300 border border-emerald-500/40 text-xs font-bold flex items-center gap-1.5 cursor-pointer"
            >
              <RefreshCw className="w-3.5 h-3.5" /> Verify Hash Chain
            </button>
            <a
              href="/api/audit/export.csv"
              className="px-3 py-1.5 rounded-lg bg-slate-900 border border-slate-700 text-slate-200 hover:text-white text-xs font-semibold flex items-center gap-1.5"
            >
              <Download className="w-3.5 h-3.5" /> Export CSV
            </a>
          </div>
        </div>

        {auditData?.integrity && (
          <div className={`rounded-xl p-3 text-xs flex flex-wrap items-center justify-between gap-2 border ${
            auditData.integrity.intact
              ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-200'
              : 'bg-rose-500/15 border-rose-500/40 text-rose-200'
          }`}>
            <span className="font-bold flex items-center gap-1.5">
              <CheckCircle2 className="w-4 h-4" />
              Chain Integrity: {auditData.integrity.intact ? 'CRYPTOGRAPHICALLY VERIFIED INTACT' : 'TAMPER DETECTED'} ({auditData.integrity.verifiedCount}/{auditData.integrity.totalEntries} blocks)
            </span>
            <span className="font-mono text-[11px]">Head: {auditData.integrity.headHash?.slice(0, 28)}...</span>
          </div>
        )}

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-slate-800 text-slate-400">
                <th className="py-2 pr-3">#</th>
                <th className="py-2 pr-3">Actor</th>
                <th className="py-2 pr-3">Category / Action</th>
                <th className="py-2 pr-3">Target</th>
                <th className="py-2 pr-3">Outcome</th>
                <th className="py-2">SHA-256 Block Hash</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {auditData?.logs?.map((log) => (
                <tr key={log.id}>
                  <td className="py-2.5 pr-3 font-mono text-slate-500">{log.seq}</td>
                  <td className="py-2.5 pr-3">
                    <span className="text-white font-medium">{log.actor_id}</span>
                    <span className="block text-[10px] font-mono text-slate-500">{log.actor_type}</span>
                  </td>
                  <td className="py-2.5 pr-3">
                    <span className="font-mono text-cyan-300">{log.action}</span>
                    <span className="block text-[10px] text-slate-500">{log.category}</span>
                  </td>
                  <td className="py-2.5 pr-3 text-slate-300 max-w-xs truncate">{log.target}</td>
                  <td className="py-2.5 pr-3 font-mono text-[11px] text-emerald-300">{log.outcome}</td>
                  <td className="py-2.5 font-mono text-[10px] text-slate-500">{log.entry_hash.slice(0, 20)}...</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
      )}
    </div>
  );
}
