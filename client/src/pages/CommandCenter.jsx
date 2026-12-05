import React, { useEffect, useState } from 'react';
import {
  Shield,
  Laptop,
  Bot,
  Sparkles,
  Activity,
  CheckCircle2,
  AlertTriangle,
  Lock,
  ArrowUpRight,
  RefreshCw,
} from 'lucide-react';
import { apiFetch } from '../lib/api.js';

export default function CommandCenter({ onNavigate }) {
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);

  const load = async () => {
    setLoading(true);
    try {
      const res = await apiFetch('/api/dashboard/overview');
      setData(res);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, []);

  if (loading && !data) {
    return <div className="p-8 text-slate-400 text-sm">Loading SentinalX Unified Security Telemetry...</div>;
  }

  if (!data) return null;

  const { pillars, engineeringTargets, recentActions, threats, auditIntegrity, organization } = data;

  return (
    <div className="space-y-6">
      {/* Header Banner */}
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-extrabold text-white tracking-tight">Unified Command Center</h1>
          <p className="text-xs sm:text-sm text-slate-400 mt-0.5">
            Four protection pillars mediated by one deterministic zero-trust policy & response engine.
          </p>
        </div>
        <div className="flex items-center gap-2.5">
          <button
            onClick={() => onNavigate('assistant')}
            className="px-3.5 py-2 rounded-xl bg-gradient-to-r from-cyan-500 to-blue-600 text-slate-950 font-bold text-xs flex items-center gap-1.5 cursor-pointer hover:opacity-95"
          >
            <Sparkles className="w-3.5 h-3.5" /> Ask Assistant "X"
          </button>
          <button
            onClick={load}
            className="p-2 rounded-xl bg-slate-900 border border-slate-800 text-slate-300 hover:text-white cursor-pointer"
            title="Refresh telemetry"
          >
            <RefreshCw className={`w-4 h-4 ${loading ? 'animate-spin' : ''}`} />
          </button>
        </div>
      </div>

      {/* 4 Unified Pillars KPI Cards */}
      <div className="grid sm:grid-cols-2 xl:grid-cols-4 gap-4">
        <button onClick={() => onNavigate('devices')} className="sx-card rounded-2xl p-5 text-left hover:border-cyan-500/40 transition cursor-pointer group">
          <div className="flex items-center justify-between">
            <span className="text-xs font-semibold text-cyan-400 uppercase tracking-wider">Pillar 1 • Devices</span>
            <Laptop className="w-4 h-4 text-slate-400 group-hover:text-cyan-400" />
          </div>
          <div className="mt-3 flex items-baseline gap-2">
            <span className="text-3xl font-extrabold text-white font-mono">
              {pillars.deviceProtection.protectedDevices}/{pillars.deviceProtection.totalDevices}
            </span>
            <span className="text-xs text-emerald-400">Protected</span>
          </div>
          <div className="mt-2 text-xs text-slate-400 flex justify-between">
            <span>Avg Trust: {pillars.deviceProtection.avgTrustScore}/100</span>
            <span>Idle CPU: {pillars.deviceProtection.avgIdleCpuPct}%</span>
          </div>
        </button>

        <button onClick={() => onNavigate('assistant')} className="sx-card-glow rounded-2xl p-5 text-left hover:border-cyan-400/60 transition cursor-pointer group">
          <div className="flex items-center justify-between">
            <span className="text-xs font-semibold text-emerald-400 uppercase tracking-wider">Pillar 2 • Assistant "X"</span>
            <Sparkles className="w-4 h-4 text-emerald-400" />
          </div>
          <div className="mt-3 flex items-baseline gap-2">
            <span className="text-2xl font-extrabold text-white">ACTIVE</span>
            <span className="text-xs text-cyan-300 font-mono">Local-First Privacy</span>
          </div>
          <div className="mt-2 text-xs text-slate-400 flex justify-between">
            <span>5 Channels Ready</span>
            <span>Shadow AI Blocks: {pillars.userProtection.shadowAiPrevented}</span>
          </div>
        </button>

        <button onClick={() => onNavigate('agents')} className="sx-card rounded-2xl p-5 text-left hover:border-cyan-500/40 transition cursor-pointer group">
          <div className="flex items-center justify-between">
            <span className="text-xs font-semibold text-violet-400 uppercase tracking-wider">Pillar 3 • AI Agents</span>
            <Bot className="w-4 h-4 text-slate-400 group-hover:text-violet-400" />
          </div>
          <div className="mt-3 flex items-baseline gap-2">
            <span className="text-3xl font-extrabold text-white font-mono">{pillars.aiAgentProtection.totalAgents}</span>
            <span className="text-xs text-amber-400">{pillars.aiAgentProtection.shadowAgents} Shadow AI</span>
          </div>
          <div className="mt-2 text-xs text-slate-400 flex justify-between">
            <span>Ed25519 Passports: {pillars.aiAgentProtection.activePassports}</span>
            <span>Sandboxed: {pillars.aiAgentProtection.sandboxedAgents}</span>
          </div>
        </button>

        <button onClick={() => onNavigate('actions')} className="sx-card rounded-2xl p-5 text-left hover:border-cyan-500/40 transition cursor-pointer group">
          <div className="flex items-center justify-between">
            <span className="text-xs font-semibold text-amber-400 uppercase tracking-wider">Pillar 4 • Actions</span>
            <Shield className="w-4 h-4 text-slate-400 group-hover:text-amber-400" />
          </div>
          <div className="mt-3 flex items-baseline gap-2">
            <span className="text-3xl font-extrabold text-white font-mono">{pillars.actionProtection.avgPolicyLatencyMs}ms</span>
            <span className="text-xs text-emerald-400">Policy Check</span>
          </div>
          <div className="mt-2 text-xs text-slate-400 flex justify-between">
            <span>Blocked: {pillars.actionProtection.blockedOrRestricted}</span>
            <span className="text-amber-300 font-medium">Pending Approvals: {pillars.actionProtection.pendingApprovals}</span>
          </div>
        </button>
      </div>

      {/* Main Split: Recent Mediated Actions + Correlated XDR Threats */}
      <div className="grid lg:grid-cols-12 gap-6">
        <div className="lg:col-span-7 sx-card rounded-2xl p-5 space-y-4">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-bold text-white flex items-center gap-2">
              <Activity className="w-4 h-4 text-cyan-400" />
              Live Unified Action Security Stream (Humans + AI Agents)
            </h2>
            <button onClick={() => onNavigate('actions')} className="text-xs text-cyan-400 hover:underline flex items-center gap-1 cursor-pointer">
              Open Firewall <ArrowUpRight className="w-3.5 h-3.5" />
            </button>
          </div>
          <div className="space-y-2.5">
            {recentActions.map((ev) => (
              <div key={ev.id} className="rounded-xl bg-slate-950/80 border border-slate-800/80 p-3.5 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                <div className="min-w-0">
                  <div className="flex items-center gap-2 flex-wrap">
                    <span className={`text-[10px] font-bold px-2 py-0.5 rounded-full ${
                      ev.actor_type === 'AI_AGENT' ? 'bg-violet-500/20 text-violet-300' : 'bg-blue-500/20 text-blue-300'
                    }`}>
                      {ev.actor_type}
                    </span>
                    <span className="text-xs font-semibold text-white truncate">{ev.actor_name}</span>
                    <span className="text-[11px] font-mono text-slate-400">{ev.action_type}</span>
                  </div>
                  <p className="text-xs text-slate-400 mt-1 line-clamp-2">{ev.advisory_summary}</p>
                </div>
                <div className="flex sm:flex-col items-end gap-1 shrink-0">
                  <span className={`text-[11px] font-bold px-2.5 py-0.5 rounded-full font-mono ${
                    ev.decision === 'DENY'
                      ? 'bg-rose-500/20 text-rose-300 border border-rose-500/30'
                      : ev.decision === 'REQUIRE_APPROVAL'
                      ? 'bg-amber-500/20 text-amber-300 border border-amber-500/30'
                      : ev.decision === 'RESTRICT'
                      ? 'bg-orange-500/20 text-orange-300 border border-orange-500/30'
                      : 'bg-emerald-500/20 text-emerald-300 border border-emerald-500/30'
                  }`}>
                    {ev.decision}
                  </span>
                  <span className="text-[10px] font-mono text-slate-500">{ev.latency_ms} ms • {ev.channel}</span>
                </div>
              </div>
            ))}
          </div>
        </div>

        {/* Right Column: Engineering SLA Targets & XDR Threats */}
        <div className="lg:col-span-5 space-y-6">
          <div className="sx-card rounded-2xl p-5 space-y-3">
            <div className="flex items-center justify-between">
              <h2 className="text-sm font-bold text-white flex items-center gap-2">
                <Lock className="w-4 h-4 text-emerald-400" />
                Operational SLAs & Ledger Integrity
              </h2>
              <span className="text-[10px] font-mono px-2 py-0.5 rounded-full bg-emerald-500/15 text-emerald-300">
                {auditIntegrity.intact ? 'SHA-256 INTACT' : 'ALERT'}
              </span>
            </div>
            <div className="space-y-2">
              {engineeringTargets.map((t) => (
                <div key={t.metric} className="flex items-center justify-between text-xs py-1.5 border-b border-slate-800/70 last:border-0">
                  <span className="text-slate-300">{t.metric}</span>
                  <div className="flex items-center gap-2 font-mono">
                    <span className="text-slate-500">{t.target}</span>
                    <span className="text-emerald-400 font-semibold flex items-center gap-1">
                      <CheckCircle2 className="w-3.5 h-3.5" /> {t.current}
                    </span>
                  </div>
                </div>
              ))}
            </div>
          </div>

          <div className="sx-card rounded-2xl p-5 space-y-3">
            <h2 className="text-sm font-bold text-white flex items-center gap-2">
              <AlertTriangle className="w-4 h-4 text-amber-400" />
              Correlated XDR Detections
            </h2>
            <div className="space-y-2.5">
              {threats.map((th) => (
                <div key={th.id} className="rounded-xl bg-slate-950/80 border border-slate-800 p-3">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-xs font-semibold text-white">{th.title}</span>
                    <span className={`text-[10px] font-bold px-2 py-0.5 rounded-full ${
                      th.severity === 'CRITICAL' ? 'bg-rose-500/20 text-rose-300' : th.severity === 'HIGH' ? 'bg-amber-500/20 text-amber-300' : 'bg-blue-500/20 text-blue-300'
                    }`}>
                      {th.severity}
                    </span>
                  </div>
                  <p className="text-[11px] text-slate-400 mt-1">{th.summary}</p>
                  <div className="text-[10px] font-mono text-slate-500 mt-1.5 flex justify-between">
                    <span>{th.xdr_correlation_id} • {th.mitre_tactic}</span>
                    <span className="text-emerald-400">{th.status}</span>
                  </div>
                </div>
              ))}
            </div>
          </div>

          {/* License Status Quick Bar — STRICTLY visible to Billing Admins only */}
          {data.canViewBilling && (
            <div className="sx-card rounded-2xl p-4 flex items-center justify-between gap-3">
              <div>
                <div className="text-xs font-semibold text-white">
                  Licenses: {organization?.used_licenses} / {organization?.purchased_licenses} Seats Active
                </div>
                <div className="text-[11px] text-slate-400">Flat $2.00 USD/license • Scale anytime via Razorpay</div>
              </div>
              <button
                onClick={() => onNavigate('billing')}
                className="px-3 py-1.5 rounded-lg bg-emerald-500/15 hover:bg-emerald-500/25 text-emerald-300 border border-emerald-500/30 text-xs font-semibold cursor-pointer"
              >
                Manage Licenses
              </button>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
