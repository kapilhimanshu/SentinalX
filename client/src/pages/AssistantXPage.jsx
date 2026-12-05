import React, { useState, useEffect, useMemo } from 'react';
import {
  Sparkles,
  ShieldAlert,
  ShieldCheck,
  Lock,
  Send,
  Play,
  EyeOff,
  AlertTriangle,
  Copy,
  Check,
  Info,
} from 'lucide-react';
import { apiFetch } from '../lib/api.js';
import { scanAndRedactLocally } from '../lib/localPrivacy.js';

const CHANNELS = [
  { id: 'EMAIL', label: 'Email / Phishing' },
  { id: 'OAUTH', label: 'OAuth / App Permissions' },
  { id: 'AI_TOOL', label: 'Shadow AI / Upload' },
  { id: 'BROWSER', label: 'Browser / Login URL' },
  { id: 'SOCIAL_SHARE', label: 'Social / Boarding Pass' },
  { id: 'MESSAGING', label: 'SMS / WhatsApp / OTP' },
  { id: 'AI_AGENT', label: 'AI Agent Request' },
  { id: 'EXPOSURE', label: 'Breach Exposure' },
];

export default function AssistantXPage() {
  const [scenarios, setScenarios] = useState([]);
  const [channel, setChannel] = useState('EMAIL');
  const [sender, setSender] = useState('');
  const [destinationUrl, setDestinationUrl] = useState('');
  const [appName, setAppName] = useState('');
  const [content, setContent] = useState('');
  const [result, setResult] = useState(null);
  const [loading, setLoading] = useState(false);
  const [copied, setCopied] = useState(false);

  // Zero-friction on-demand SX-VERIFY (only opened for high-risk wires/impersonation/deepfake checks)
  const [showVerifyDrawer, setShowVerifyDrawer] = useState(false);
  const [verifyList, setVerifyList] = useState([]);
  const [verifyForm, setVerifyForm] = useState({ targetEmail: 'founder@sentinalx.io', actionSummary: 'Urgent Wire Transfer Request', amountOrScope: '$48,500' });
  const [codeCheckInput, setCodeCheckInput] = useState('');
  const [codeCheckResult, setCodeCheckResult] = useState(null);
  const [verifyFeedback, setVerifyFeedback] = useState('');

  // Multi-Feed Threat Intelligence Inspector (VirusTotal, AbuseIPDB, MISP, AlienVault OTX, URLhaus)
  const [showIntelDrawer, setShowIntelDrawer] = useState(false);
  const [intelStatus, setIntelStatus] = useState(null);
  const [intelQuery, setIntelQuery] = useState({ url: '', ip: '', domain: '', fileHash: '' });
  const [intelLookupRes, setIntelLookupRes] = useState(null);

  const loadVerifications = async () => {
    try {
      const res = await apiFetch('/api/verify');
      setVerifyList(res.verifications || []);
    } catch {
      // ignore
    }
  };

  // Receive mobile Share Sheet payload (?shared_text=...&shared_url=...)
  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    const sharedText = params.get('shared_text') || params.get('shared_title');
    const sharedUrl = params.get('shared_url');
    if (sharedText || sharedUrl) {
      setChannel(sharedUrl ? 'BROWSER' : 'MESSAGING');
      if (sharedText) setContent(sharedText);
      if (sharedUrl) setDestinationUrl(sharedUrl);
    }
    apiFetch('/api/assistant/scenarios')
      .then((res) => setScenarios(res.scenarios || []))
      .catch(() => {});
    apiFetch('/api/assistant/intel-status')
      .then(setIntelStatus)
      .catch(() => {});
    loadVerifications();
  }, []);

  // Live Zero-Trust Local Privacy Redaction BEFORE anything leaves the browser/mobile handset
  const localScan = useMemo(() => scanAndRedactLocally(content), [content]);

  const handleAnalyze = async (e) => {
    e.preventDefault();
    setLoading(true);
    try {
      // Strictly strip passwords/OTPs/API keys locally BEFORE sending to server!
      const payload = {
        channel,
        sender,
        destinationUrl,
        appName,
        content: localScan.transportSafeText,
      };
      const res = await apiFetch('/api/assistant/analyze', {
        method: 'POST',
        body: JSON.stringify(payload),
      });
      setResult(res);
    } finally {
      setLoading(false);
    }
  };

  const runScenario = async (scenario) => {
    setChannel(scenario.payload.channel || 'EMAIL');
    setSender(scenario.payload.sender || '');
    setDestinationUrl(scenario.payload.destinationUrl || '');
    setAppName(scenario.payload.appName || '');
    setContent(scenario.payload.content || '');
    setLoading(true);
    try {
      const res = await apiFetch(`/api/assistant/scenarios/${scenario.id}/run`, { method: 'POST' });
      setResult(res);
    } finally {
      setLoading(false);
    }
  };

  const copyRedacted = () => {
    navigator.clipboard?.writeText(localScan.redactedAll || result?.analysis?.redactedSafeText || '');
    setCopied(true);
    setTimeout(() => setCopied(false), 1800);
  };

  const requestSxVerify = async (e) => {
    e.preventDefault();
    setVerifyFeedback('');
    try {
      const res = await apiFetch('/api/verify/request', {
        method: 'POST',
        body: JSON.stringify(verifyForm),
      });
      setVerifyFeedback(res.note);
      await loadVerifications();
    } catch (err) {
      setVerifyFeedback(err.message);
    }
  };

  const respondSxVerify = async (id, decision) => {
    const res = await apiFetch(`/api/verify/${id}/respond`, {
      method: 'POST',
      body: JSON.stringify({ decision }),
    });
    setVerifyFeedback(
      res.status === 'VERIFIED'
        ? `Signed Ed25519 Trust Code: ${res.shortCode} (Valid 5 min)`
        : 'Flagged IMPERSONATION / DEEPFAKE! Employee halted & Super Admin alerted.'
    );
    await loadVerifications();
  };

  const checkSxCode = async (e) => {
    e.preventDefault();
    const res = await apiFetch('/api/verify/check', {
      method: 'POST',
      body: JSON.stringify({ shortCode: codeCheckInput }),
    });
    setCodeCheckResult(res);
  };

  const runIntelLookup = async (e) => {
    e.preventDefault();
    const res = await apiFetch('/api/assistant/intel-lookup', {
      method: 'POST',
      body: JSON.stringify(intelQuery),
    });
    setIntelLookupRes(res);
  };

  const analysis = result?.analysis;
  const threatIntel = result?.threatIntel;
  const policy = result?.policyEnforcement;
  const suggestSxVerify = Boolean(
    analysis?.findings?.some((f) =>
      ['SENDER_DOMAIN_SPOOF', 'PAYMENT_DIVERSION_PRESSURE', 'SYNTHETIC_MEDIA_CAUTION', 'OTP_SCAM_INDICATOR'].includes(f.type)
    )
  );

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-extrabold text-white flex items-center gap-2">
            <Sparkles className="w-6 h-6 text-cyan-400" />
            Assistant "X" — Personal AI Security Copilot
          </h1>
          <p className="text-xs sm:text-sm text-slate-400 mt-0.5">
            Real-time decision guidance for emails, OAuth permissions, Shadow AI uploads, social sharing, OTP scams & breach exposure.
          </p>
        </div>
        <div className="flex items-center gap-2 text-xs px-3 py-1.5 rounded-full bg-emerald-500/10 border border-emerald-500/30 text-emerald-300">
          <Lock className="w-3.5 h-3.5" /> On-Device Local Redaction Active (Zero Password/OTP Collection)
        </div>
      </div>

      {/* 7 Founding-Doc Everyday Scenarios Bar */}
      <div className="sx-card rounded-2xl p-4 space-y-3">
        <div className="flex items-center justify-between">
          <h2 className="text-xs font-bold uppercase tracking-wider text-cyan-300">
            Common Threat Scenarios (Click to Inspect)
          </h2>
        </div>
        <div className="grid sm:grid-cols-2 lg:grid-cols-4 gap-2.5">
          {scenarios.map((sc) => (
            <button
              key={sc.id}
              type="button"
              onClick={() => runScenario(sc)}
              className="text-left rounded-xl bg-slate-950/80 hover:bg-slate-900 border border-slate-800 hover:border-cyan-500/40 p-3 transition cursor-pointer group"
            >
              <div className="flex items-center justify-between gap-1">
                <span className="text-[10px] font-mono text-cyan-400">{sc.channel}</span>
                <Play className="w-3 h-3 text-slate-500 group-hover:text-cyan-400" />
              </div>
              <div className="text-xs font-semibold text-white mt-1 line-clamp-1">{sc.title}</div>
              <div className="text-[11px] text-slate-400 mt-0.5 line-clamp-2">{sc.summary}</div>
            </button>
          ))}
        </div>
      </div>

      <div className="grid lg:grid-cols-12 gap-6 items-start">
        {/* Left Input & Local Redactor */}
        <form onSubmit={handleAnalyze} className="lg:col-span-6 sx-card rounded-2xl p-5 space-y-4">
          <div className="flex flex-wrap gap-1.5">
            {CHANNELS.map((c) => (
              <button
                key={c.id}
                type="button"
                onClick={() => setChannel(c.id)}
                className={`px-2.5 py-1.5 rounded-lg text-xs font-medium transition cursor-pointer ${
                  channel === c.id
                    ? 'bg-cyan-500 text-slate-950 font-bold'
                    : 'bg-slate-900 text-slate-400 hover:text-white border border-slate-800'
                }`}
              >
                {c.label}
              </button>
            ))}
          </div>

          <div className="grid sm:grid-cols-2 gap-3">
            {(channel === 'EMAIL' || channel === 'MESSAGING') && (
              <div>
                <label className="block text-xs text-slate-400 mb-1">Sender Email / Phone / Profile</label>
                <input
                  value={sender}
                  onChange={(e) => setSender(e.target.value)}
                  placeholder="ceo@sentina1x-exec.co"
                  className="w-full rounded-lg bg-slate-950 border border-slate-700 px-3 py-2 text-xs text-white focus:border-cyan-400 focus:outline-none"
                />
              </div>
            )}
            {(channel === 'AI_TOOL' || channel === 'BROWSER') && (
              <div>
                <label className="block text-xs text-slate-400 mb-1">Destination URL / AI Tool</label>
                <input
                  value={destinationUrl}
                  onChange={(e) => setDestinationUrl(e.target.value)}
                  placeholder="https://unapproved-free-ai-chat.io"
                  className="w-full rounded-lg bg-slate-950 border border-slate-700 px-3 py-2 text-xs text-white focus:border-cyan-400 focus:outline-none"
                />
              </div>
            )}
            {channel === 'OAUTH' && (
              <div>
                <label className="block text-xs text-slate-400 mb-1">App Name Requesting Access</label>
                <input
                  value={appName}
                  onChange={(e) => setAppName(e.target.value)}
                  placeholder="QuickPDF-FreeConverter"
                  className="w-full rounded-lg bg-slate-950 border border-slate-700 px-3 py-2 text-xs text-white focus:border-cyan-400 focus:outline-none"
                />
              </div>
            )}
          </div>

          <div>
            <label className="block text-xs text-slate-300 font-medium mb-1">
              Ask Assistant "X" — Paste suspicious email, message, OAuth screen, prompt, or post to inspect
            </label>
            <textarea
              rows={5}
              required
              value={content}
              onChange={(e) => setContent(e.target.value)}
              placeholder='Example: "Is this email safe?" or paste text with OTPs, boarding pass PNR, customer emails, or prompt-injection attempts...'
              className="w-full rounded-xl bg-slate-950 border border-slate-700 p-3 text-xs sm:text-sm text-white focus:border-cyan-400 focus:outline-none"
            />
          </div>

          {/* Real-Time On-Device Local Redaction Box */}
          {localScan.hasSensitiveData && (
            <div className="rounded-xl bg-amber-500/10 border border-amber-500/35 p-3.5 space-y-2">
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-bold text-amber-300 flex items-center gap-1.5">
                  <EyeOff className="w-4 h-4" />
                  On-Device Local Privacy Shield Detected {localScan.matches.length} Sensitive Type(s)
                </span>
                <button
                  type="button"
                  onClick={copyRedacted}
                  className="text-[11px] px-2.5 py-1 rounded-md bg-amber-400/20 text-amber-200 hover:bg-amber-400/30 flex items-center gap-1 cursor-pointer"
                >
                  {copied ? <Check className="w-3 h-3" /> : <Copy className="w-3 h-3" />}
                  {copied ? 'Copied Safe Text' : 'Copy Redacted Safe Text'}
                </button>
              </div>
              <div className="flex flex-wrap gap-1.5">
                {localScan.matches.map((m) => (
                  <span key={m.id} className="text-[10px] font-mono px-2 py-0.5 rounded bg-slate-950 text-amber-200 border border-amber-500/30">
                    {m.label} ({m.count}) {m.neverTransmit ? '• Stripped Before Send' : ''}
                  </span>
                ))}
              </div>
              <pre className="text-[11px] font-mono bg-slate-950/90 rounded-lg p-2.5 text-slate-300 whitespace-pre-wrap break-words border border-slate-800">
                {localScan.redactedAll}
              </pre>
            </div>
          )}

          <button
            type="submit"
            disabled={loading}
            className="w-full py-2.5 rounded-xl bg-gradient-to-r from-cyan-500 to-blue-600 hover:from-cyan-400 hover:to-blue-500 text-slate-950 font-bold text-sm flex items-center justify-center gap-2 cursor-pointer disabled:opacity-60"
          >
            <Send className="w-4 h-4" />
            {loading ? 'Analyzing with Assistant "X"...' : 'Inspect with Assistant "X"'}
          </button>
        </form>

        {/* Right Result Panel */}
        <div className="lg:col-span-6 sx-card-glow rounded-2xl p-5 space-y-4 min-h-[380px]">
          {!analysis ? (
            <div className="h-full flex flex-col items-center justify-center text-center py-12 space-y-3">
              <div className="w-14 h-14 rounded-2xl bg-cyan-500/10 border border-cyan-500/30 flex items-center justify-center">
                <Sparkles className="w-7 h-7 text-cyan-400" />
              </div>
              <h3 className="text-base font-bold text-white">Assistant "X" Standing By</h3>
              <p className="text-xs text-slate-400 max-w-sm">
                Pick a sample scenario above or paste an email, URL, or OAuth prompt to run local PII redaction and deterministic policy checks.
              </p>
            </div>
          ) : (
            <>
              <div className="flex flex-wrap items-center justify-between gap-2 pb-3 border-b border-slate-800">
                <div className="flex items-center gap-2.5">
                  {analysis.classification === 'VERIFIED_POLICY_VIOLATION' ? (
                    <ShieldAlert className="w-6 h-6 text-rose-400" />
                  ) : analysis.classification === 'SUSPICIOUS_WARNING' ? (
                    <AlertTriangle className="w-6 h-6 text-amber-400" />
                  ) : (
                    <ShieldCheck className="w-6 h-6 text-emerald-400" />
                  )}
                  <div>
                    <div className="text-sm font-extrabold text-white">
                      {analysis.classification.replace(/_/g, ' ')}
                    </div>
                    <div className="text-[11px] text-slate-400">
                      Risk Score: <span className="font-mono font-bold text-white">{analysis.riskScore}/100</span> • Channel: {analysis.channel}
                    </div>
                  </div>
                </div>

                {policy && (
                  <span className={`text-xs font-mono font-bold px-3 py-1 rounded-full border ${
                    policy.decision === 'DENY'
                      ? 'bg-rose-500/20 text-rose-300 border-rose-500/40'
                      : policy.decision === 'RESTRICT'
                      ? 'bg-orange-500/20 text-orange-300 border-orange-500/40'
                      : 'bg-amber-500/20 text-amber-300 border-amber-500/40'
                  }`}>
                    Policy Engine: {policy.decision} ({policy.latencyMs}ms)
                  </span>
                )}
              </div>

              {/* Transparent Uncertainty Notice */}
              <div className="rounded-xl bg-slate-950/90 border border-slate-800 p-3 text-xs text-slate-300 flex gap-2">
                <Info className="w-4 h-4 text-cyan-400 shrink-0 mt-0.5" />
                <span>{analysis.uncertaintyNotice}</span>
              </div>

              {/* Findings */}
              <div className="space-y-2.5">
                <div className="text-xs font-bold uppercase tracking-wider text-slate-400">Plain-Language Explanation</div>
                {analysis.findings.length === 0 ? (
                  <div className="text-xs text-emerald-300 bg-emerald-500/10 border border-emerald-500/25 rounded-xl p-3">
                    No high-risk signatures triggered. Remain vigilant for unexpected payment or credential requests.
                  </div>
                ) : (
                  analysis.findings.map((f, i) => (
                    <div key={i} className="rounded-xl bg-slate-950 border border-slate-800 p-3">
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-xs font-bold text-white">{f.title}</span>
                        <span className={`text-[10px] font-bold px-2 py-0.5 rounded-full ${
                          f.severity === 'CRITICAL' ? 'bg-rose-500/20 text-rose-300' : 'bg-amber-500/20 text-amber-300'
                        }`}>
                          {f.severity}
                        </span>
                      </div>
                      <p className="text-xs text-slate-400 mt-1 leading-relaxed">{f.detail}</p>
                    </div>
                  ))
                )}
              </div>

              {/* Recommended Next Steps */}
              <div className="space-y-2">
                <div className="text-xs font-bold uppercase tracking-wider text-emerald-400">Safer Next Steps</div>
                <ul className="space-y-1.5">
                  {analysis.recommendedNextSteps.map((step, i) => (
                    <li key={i} className="text-xs text-slate-200 flex items-start gap-2">
                      <span className="w-4 h-4 rounded-full bg-emerald-500/20 text-emerald-300 flex items-center justify-center text-[10px] font-bold shrink-0 mt-0.5">
                        {i + 1}
                      </span>
                      <span>{step}</span>
                    </li>
                  ))}
                </ul>
              </div>

              {policy && (
                <div className="rounded-xl bg-cyan-500/10 border border-cyan-500/25 p-3 text-xs text-cyan-200">
                  <strong>Action Engine Enforcement:</strong> {policy.advisorySummary}
                </div>
              )}

              {threatIntel && (
                <div className="rounded-xl bg-slate-950 border border-slate-800 p-3 text-xs space-y-1">
                  <div className="flex items-center justify-between">
                    <span className="font-bold text-cyan-300">Live Threat Intelligence ({threatIntel.providersChecked.join(' • ')})</span>
                    <span className={`font-mono text-[10px] font-bold px-2 py-0.5 rounded-full ${
                      threatIntel.verdict === 'MALICIOUS_HIGH_RISK' ? 'bg-rose-500/20 text-rose-300' : threatIntel.verdict === 'SUSPICIOUS' ? 'bg-amber-500/20 text-amber-300' : 'bg-emerald-500/15 text-emerald-300'
                    }`}>
                      {threatIntel.verdict}
                    </span>
                  </div>
                  <div className="text-[11px] text-slate-400">{threatIntel.uncertaintyNote}</div>
                </div>
              )}

              {/* Contextual 1-Tap SX-VERIFY Prompt — Appears ONLY when impersonation/wire/deepfake risk detected */}
              {suggestSxVerify && (
                <div className="rounded-xl bg-violet-500/15 border border-violet-500/40 p-3.5 flex flex-wrap items-center justify-between gap-2 text-xs">
                  <div>
                    <div className="font-bold text-violet-200">Defeat Spoofing & Deepfakes in 2 Seconds (SX-VERIFY)</div>
                    <div className="text-[11px] text-slate-300">Send a 1-tap Ed25519 challenge directly to the real executive&apos;s SentinalX app — never shown on routine work.</div>
                  </div>
                  <button
                    type="button"
                    onClick={() => setShowVerifyDrawer(true)}
                    className="px-3 py-1.5 rounded-lg bg-violet-400 hover:bg-violet-300 text-slate-950 font-extrabold cursor-pointer"
                  >
                    1-Tap SX-VERIFY
                  </button>
                </div>
              )}
            </>
          )}
        </div>
      </div>

      {/* Collapsible On-Demand SX-VERIFY Cryptographic Trust Code Panel (Zero Friction on Routine Work) */}
      <div className="sx-card rounded-2xl p-4 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-xs font-bold uppercase tracking-wider text-violet-300 flex items-center gap-2">
              <ShieldCheck className="w-4 h-4 text-violet-400" />
              SX-VERIFY™ — 1-Tap Cryptographic Anti-Deepfake & Wire Verification (Optional, High-Risk Only)
            </h2>
            <p className="text-[11px] text-slate-400 mt-0.5">
              Zero interruption on normal work. Use only for urgent wires, bank changes, or suspicious voice/video calls to get a 5-minute Ed25519 signed Trust Code.
            </p>
          </div>
          <button
            type="button"
            onClick={() => setShowVerifyDrawer((v) => !v)}
            className="px-3 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700 text-xs font-semibold text-violet-200 cursor-pointer"
          >
            {showVerifyDrawer ? 'Hide SX-VERIFY' : `Open SX-VERIFY (${verifyList.filter((v) => v.status === 'PENDING').length} Pending)`}
          </button>
        </div>

        {showVerifyDrawer && (
          <div className="grid lg:grid-cols-12 gap-4 pt-2 border-t border-slate-800">
            <form onSubmit={requestSxVerify} className="lg:col-span-5 rounded-xl bg-slate-950 border border-slate-800 p-4 space-y-2.5">
              <div className="text-xs font-bold text-white">1. Request 1-Tap Executive Verification</div>
              <input
                type="email"
                required
                value={verifyForm.targetEmail}
                onChange={(e) => setVerifyForm({ ...verifyForm, targetEmail: e.target.value })}
                placeholder="Executive corporate email (e.g. founder@sentinalx.io)"
                className="w-full rounded-lg bg-slate-900 border border-slate-700 px-3 py-2 text-xs text-white"
              />
              <div className="grid grid-cols-2 gap-2">
                <input
                  required
                  value={verifyForm.actionSummary}
                  onChange={(e) => setVerifyForm({ ...verifyForm, actionSummary: e.target.value })}
                  placeholder="Action (e.g. Wire transfer)"
                  className="rounded-lg bg-slate-900 border border-slate-700 px-3 py-2 text-xs text-white"
                />
                <input
                  required
                  value={verifyForm.amountOrScope}
                  onChange={(e) => setVerifyForm({ ...verifyForm, amountOrScope: e.target.value })}
                  placeholder="Amount/Scope ($48,500)"
                  className="rounded-lg bg-slate-900 border border-slate-700 px-3 py-2 text-xs font-mono text-white"
                />
              </div>
              <button type="submit" className="w-full py-2 rounded-lg bg-violet-500 hover:bg-violet-400 text-slate-950 font-extrabold text-xs cursor-pointer">
                Send 1-Tap SX-VERIFY Ping
              </button>
              {verifyFeedback && <div className="text-[11px] text-cyan-300">{verifyFeedback}</div>}
            </form>

            <div className="lg:col-span-4 rounded-xl bg-slate-950 border border-slate-800 p-4 space-y-2.5">
              <div className="text-xs font-bold text-white">2. Verify Spoken / Shared Code</div>
              <form onSubmit={checkSxCode} className="flex gap-2">
                <input
                  required
                  value={codeCheckInput}
                  onChange={(e) => setCodeCheckInput(e.target.value)}
                  placeholder="SX-7K9-M2P"
                  className="flex-1 rounded-lg bg-slate-900 border border-slate-700 px-3 py-2 text-xs font-mono uppercase text-white"
                />
                <button type="submit" className="px-3 py-2 rounded-lg bg-emerald-500 text-slate-950 font-bold text-xs cursor-pointer">
                  Verify
                </button>
              </form>
              {codeCheckResult && (
                <div className={`rounded-lg p-2.5 text-[11px] border ${
                  codeCheckResult.valid ? 'bg-emerald-500/15 border-emerald-500/40 text-emerald-200' : 'bg-rose-500/15 border-rose-500/40 text-rose-200'
                }`}>
                  {codeCheckResult.valid ? (
                    <>
                      <strong>ED25519 CRYPTOGRAPHICALLY VALID</strong>
                      <div>Signer: {codeCheckResult.verifiedSigner}</div>
                      <div>Bound to: {codeCheckResult.actionSummary} ({codeCheckResult.amountOrScope})</div>
                    </>
                  ) : (
                    <span>Invalid: {codeCheckResult.reason}</span>
                  )}
                </div>
              )}
            </div>

            <div className="lg:col-span-3 rounded-xl bg-slate-950 border border-slate-800 p-4 space-y-2 max-h-56 overflow-y-auto">
              <div className="text-xs font-bold text-white">Recent SX-VERIFY Log</div>
              {verifyList.length === 0 ? (
                <div className="text-[11px] text-slate-500">No high-risk verifications yet.</div>
              ) : (
                verifyList.slice(0, 5).map((v) => (
                  <div key={v.id} className="rounded-lg bg-slate-900 border border-slate-800 p-2 text-[11px] space-y-1">
                    <div className="flex justify-between">
                      <span className="font-semibold text-white truncate">{v.amountOrScope}</span>
                      <span className={`font-mono text-[10px] ${
                        v.status === 'VERIFIED' ? 'text-emerald-400' : v.status === 'REJECTED_IMPERSONATION' ? 'text-rose-400' : 'text-amber-300'
                      }`}>{v.status}</span>
                    </div>
                    <div className="text-[10px] text-slate-400 truncate">{v.targetEmail}</div>
                    {v.shortCode && <div className="font-mono font-bold text-cyan-300">{v.shortCode}</div>}
                    {v.status === 'PENDING' && (
                      <div className="flex gap-1 pt-1">
                        <button onClick={() => respondSxVerify(v.id, 'APPROVE')} className="flex-1 py-1 rounded bg-emerald-500/20 text-emerald-300 font-bold text-[10px] cursor-pointer">Sign</button>
                        <button onClick={() => respondSxVerify(v.id, 'REJECT_IMPERSONATION')} className="flex-1 py-1 rounded bg-rose-500/20 text-rose-300 font-bold text-[10px] cursor-pointer">Fake!</button>
                      </div>
                    )}
                  </div>
                ))
              )}
            </div>
          </div>
        )}
      </div>
      {/* Collapsible Multi-Feed Threat Intelligence Inspector (VirusTotal • AbuseIPDB • MISP • AlienVault OTX • URLhaus) */}
      <div className="sx-card rounded-2xl p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-xs font-bold uppercase tracking-wider text-cyan-300">
              Global Threat Intelligence Feeds (VirusTotal v3 • AbuseIPDB v2 • AlienVault OTX • MISP • URLhaus)
            </h2>
            <p className="text-[11px] text-slate-400 mt-0.5">
              Inspect any suspicious URL, domain, IPv4 address, or SHA-256 file hash across connected feeds + local IOC engine.
            </p>
          </div>
          <button
            type="button"
            onClick={() => setShowIntelDrawer((v) => !v)}
            className="px-3 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700 text-xs font-semibold text-cyan-200 cursor-pointer"
          >
            {showIntelDrawer ? 'Hide Threat Intel' : 'Open IOC Lookup'}
          </button>
        </div>

        {intelStatus && (
          <div className="flex flex-wrap gap-1.5">
            {intelStatus.feeds.map((f) => (
              <span
                key={f.id}
                className={`text-[10px] font-mono px-2 py-0.5 rounded-full border ${
                  f.active
                    ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/35'
                    : 'bg-slate-900 text-slate-400 border-slate-800'
                }`}
              >
                {f.name}: {f.active ? 'LIVE' : 'ENV KEY READY'}
              </span>
            ))}
          </div>
        )}

        {showIntelDrawer && (
          <form onSubmit={runIntelLookup} className="grid sm:grid-cols-2 lg:grid-cols-5 gap-2.5 pt-2 border-t border-slate-800 items-end">
            <div>
              <label className="text-[10px] text-slate-400 block mb-1">Suspicious URL</label>
              <input
                value={intelQuery.url}
                onChange={(e) => setIntelQuery({ ...intelQuery, url: e.target.value })}
                placeholder="http://198.51.100.77/drop.exe"
                className="w-full rounded-lg bg-slate-950 border border-slate-700 px-2.5 py-2 text-xs font-mono text-white"
              />
            </div>
            <div>
              <label className="text-[10px] text-slate-400 block mb-1">IPv4 (AbuseIPDB / OTX / VT)</label>
              <input
                value={intelQuery.ip}
                onChange={(e) => setIntelQuery({ ...intelQuery, ip: e.target.value })}
                placeholder="198.51.100.77"
                className="w-full rounded-lg bg-slate-950 border border-slate-700 px-2.5 py-2 text-xs font-mono text-white"
              />
            </div>
            <div>
              <label className="text-[10px] text-slate-400 block mb-1">Domain (MISP / OTX / VT)</label>
              <input
                value={intelQuery.domain}
                onChange={(e) => setIntelQuery({ ...intelQuery, domain: e.target.value })}
                placeholder="xn--sentnelx-auth.xyz"
                className="w-full rounded-lg bg-slate-950 border border-slate-700 px-2.5 py-2 text-xs font-mono text-white"
              />
            </div>
            <div>
              <label className="text-[10px] text-slate-400 block mb-1">File SHA-256 / MD5</label>
              <input
                value={intelQuery.fileHash}
                onChange={(e) => setIntelQuery({ ...intelQuery, fileHash: e.target.value })}
                placeholder="275a021bbfb6..."
                className="w-full rounded-lg bg-slate-950 border border-slate-700 px-2.5 py-2 text-xs font-mono text-white"
              />
            </div>
            <button type="submit" className="py-2 px-3 rounded-lg bg-cyan-500 text-slate-950 font-extrabold text-xs cursor-pointer">
              Query All Feeds
            </button>

            {intelLookupRes && (
              <div className="sm:col-span-2 lg:col-span-5 rounded-xl bg-slate-950 border border-slate-800 p-3 text-xs space-y-1.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-bold text-white">
                    Verdict: <span className={intelLookupRes.verdict === 'MALICIOUS_HIGH_RISK' ? 'text-rose-400' : 'text-emerald-400'}>{intelLookupRes.verdict}</span> (Risk {intelLookupRes.riskScore}/100)
                  </span>
                  <span className="text-[11px] font-mono text-cyan-300">Checked: {intelLookupRes.providersChecked.join(' • ')}</span>
                </div>
                {intelLookupRes.findings.map((f, i) => (
                  <div key={i} className="text-[11px] text-slate-300">• <strong>[{f.provider}]</strong> {f.detail}</div>
                ))}
              </div>
            )}
          </form>
        )}
      </div>
    </div>
  );
}
