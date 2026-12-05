import React, { useEffect, useState } from 'react';
import {
  Shield,
  Zap,
  Check,
  X,
  Play,
  Sliders,
  Key,
} from 'lucide-react';
import { apiFetch } from '../lib/api.js';

export default function ActionFirewallPage() {
  const [events, setEvents] = useState([]);
  const [policies, setPolicies] = useState([]);
  const [evalResult, setEvalResult] = useState(null);
  const [testForm, setTestForm] = useState({
    actorType: 'AI_AGENT',
    actorId: 'agt_fin_summarizer',
    channel: 'MCP_PROXY',
    actionType: 'upload_external',
    resource: 'Q4_Board_Financials.pdf',
    destination: 'https://unknown-paste-bin.xyz/upload',
    dataSensitivity: 'RESTRICTED',
    businessImpact: 'CRITICAL',
    deviceTrust: 95,
  });

  const load = async () => {
    const [evRes, polRes] = await Promise.all([
      apiFetch('/api/actions/events'),
      apiFetch('/api/actions/policies'),
    ]);
    setEvents(evRes.events || []);
    setPolicies(polRes.policies || []);
  };

  useEffect(() => {
    load();
  }, []);

  const runEvaluation = async (e) => {
    e.preventDefault();
    const res = await apiFetch('/api/actions/evaluate', {
      method: 'POST',
      body: JSON.stringify(testForm),
    });
    setEvalResult(res);
    await load();
  };

  const resolveApproval = async (id, resolution) => {
    await apiFetch(`/api/actions/events/${id}/resolve`, {
      method: 'POST',
      body: JSON.stringify({ resolution }),
    });
    await load();
  };

  const togglePolicy = async (id) => {
    await apiFetch(`/api/actions/policies/${id}/toggle`, { method: 'PATCH' });
    await load();
  };

  const pendingApprovals = events.filter((e) => e.approval_status === 'PENDING');

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-extrabold text-white">Pillar 4: Unified Action Security Engine & MCP Firewall</h1>
        <p className="text-xs sm:text-sm text-slate-400 mt-0.5">
          Sub-100ms deterministic policy engine mediating AI agents, human users, scripts & apps before sensitive actions execute.
        </p>
      </div>

      {/* Live Action & MCP Proxy Simulator */}
      <div className="grid lg:grid-cols-12 gap-6">
        <form onSubmit={runEvaluation} className="lg:col-span-7 sx-card-glow rounded-2xl p-5 space-y-4">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-bold text-white flex items-center gap-2">
              <Zap className="w-4 h-4 text-cyan-400" />
              Live Action & MCP Proxy Evaluator
            </h2>
            <div className="flex gap-1.5">
              <button
                type="button"
                onClick={() =>
                  setTestForm({
                    actorType: 'AI_AGENT',
                    actorId: 'agt_fin_summarizer',
                    channel: 'MCP_PROXY',
                    actionType: 'upload_external',
                    resource: 'Q4_Board_Financials.pdf',
                    destination: 'https://unknown-paste-bin.xyz/upload',
                    dataSensitivity: 'RESTRICTED',
                    businessImpact: 'CRITICAL',
                    deviceTrust: 95,
                  })
                }
                className="text-[11px] px-2.5 py-1 rounded-md bg-rose-500/15 text-rose-300 border border-rose-500/30 cursor-pointer"
              >
                Preset: Agent Exfil
              </button>
              <button
                type="button"
                onClick={() =>
                  setTestForm({
                    actorType: 'AI_AGENT',
                    actorId: 'agt_fin_summarizer',
                    channel: 'MCP_PROXY',
                    actionType: 'llm:summarize',
                    resource: 'Q4_Board_Financials.pdf',
                    destination: 'internal://finance-summary',
                    dataSensitivity: 'RESTRICTED',
                    businessImpact: 'LOW',
                    deviceTrust: 96,
                  })
                }
                className="text-[11px] px-2.5 py-1 rounded-md bg-emerald-500/15 text-emerald-300 border border-emerald-500/30 cursor-pointer"
              >
                Preset: Safe Allow + JIT
              </button>
              <button
                type="button"
                onClick={() =>
                  setTestForm({
                    actorType: 'HUMAN',
                    actorId: 'priya.sharma@sentinalx.io',
                    channel: 'API_GATEWAY',
                    actionType: 'initiate_payment',
                    resource: 'Vendor_Wire_$35000',
                    destination: 'swift://external-vendor',
                    dataSensitivity: 'RESTRICTED',
                    businessImpact: 'CRITICAL',
                    deviceTrust: 92,
                  })
                }
                className="text-[11px] px-2.5 py-1 rounded-md bg-amber-500/15 text-amber-300 border border-amber-500/30 cursor-pointer"
              >
                Preset: Human Wire
              </button>
            </div>
          </div>

          <div className="grid sm:grid-cols-3 gap-3">
            <div>
              <label className="text-[11px] text-slate-400 block mb-1">Actor Type</label>
              <select
                value={testForm.actorType}
                onChange={(e) => setTestForm({ ...testForm, actorType: e.target.value })}
                className="w-full rounded-lg bg-slate-950 border border-slate-700 px-3 py-2 text-xs text-white"
              >
                <option value="AI_AGENT">AI_AGENT</option>
                <option value="HUMAN">HUMAN</option>
                <option value="SCRIPT">SCRIPT</option>
                <option value="APP">APP</option>
              </select>
            </div>
            <div>
              <label className="text-[11px] text-slate-400 block mb-1">Actor ID</label>
              <input
                value={testForm.actorId}
                onChange={(e) => setTestForm({ ...testForm, actorId: e.target.value })}
                className="w-full rounded-lg bg-slate-950 border border-slate-700 px-3 py-2 text-xs font-mono text-white"
              />
            </div>
            <div>
              <label className="text-[11px] text-slate-400 block mb-1">Action Type</label>
              <input
                value={testForm.actionType}
                onChange={(e) => setTestForm({ ...testForm, actionType: e.target.value })}
                className="w-full rounded-lg bg-slate-950 border border-slate-700 px-3 py-2 text-xs font-mono text-white"
              />
            </div>
            <div>
              <label className="text-[11px] text-slate-400 block mb-1">Resource</label>
              <input
                value={testForm.resource}
                onChange={(e) => setTestForm({ ...testForm, resource: e.target.value })}
                className="w-full rounded-lg bg-slate-950 border border-slate-700 px-3 py-2 text-xs text-white"
              />
            </div>
            <div>
              <label className="text-[11px] text-slate-400 block mb-1">Destination</label>
              <input
                value={testForm.destination}
                onChange={(e) => setTestForm({ ...testForm, destination: e.target.value })}
                className="w-full rounded-lg bg-slate-950 border border-slate-700 px-3 py-2 text-xs font-mono text-white"
              />
            </div>
            <div>
              <label className="text-[11px] text-slate-400 block mb-1">Data Sensitivity</label>
              <select
                value={testForm.dataSensitivity}
                onChange={(e) => setTestForm({ ...testForm, dataSensitivity: e.target.value })}
                className="w-full rounded-lg bg-slate-950 border border-slate-700 px-3 py-2 text-xs text-white"
              >
                <option>PUBLIC</option>
                <option>INTERNAL</option>
                <option>CONFIDENTIAL</option>
                <option>RESTRICTED</option>
              </select>
            </div>
          </div>

          <button
            type="submit"
            className="w-full py-2.5 rounded-xl bg-gradient-to-r from-cyan-500 to-blue-600 text-slate-950 font-bold text-xs flex items-center justify-center gap-1.5 cursor-pointer"
          >
            <Play className="w-3.5 h-3.5" /> Evaluate Through Deterministic Action Engine
          </button>

          {evalResult && (
            <div className="rounded-xl bg-slate-950 border border-slate-800 p-4 space-y-2">
              <div className="flex items-center justify-between">
                <span className={`text-sm font-extrabold font-mono px-3 py-0.5 rounded-full ${
                  evalResult.decision === 'ALLOW'
                    ? 'bg-emerald-500/20 text-emerald-300'
                    : evalResult.decision === 'DENY'
                    ? 'bg-rose-500/20 text-rose-300'
                    : 'bg-amber-500/20 text-amber-300'
                }`}>
                  DECISION: {evalResult.decision}
                </span>
                <span className="text-xs font-mono text-cyan-400">{evalResult.latencyMs} ms (Target &lt;100ms ✓)</span>
              </div>
              <p className="text-xs text-slate-300">{evalResult.advisorySummary}</p>
              {evalResult.jitCredential && (
                <div className="rounded-lg bg-emerald-500/10 border border-emerald-500/30 p-2.5 text-[11px] font-mono text-emerald-200 break-all">
                  <div className="flex items-center gap-1.5 font-sans font-bold text-emerald-300 mb-1">
                    <Key className="w-3.5 h-3.5" /> Short-Lived Scoped JIT Credential Minted (TTL 5m)
                  </div>
                  Scope: {evalResult.jitCredential.scope} • Token: {evalResult.jitCredential.token.slice(0, 68)}...
                </div>
              )}
            </div>
          )}
        </form>

        {/* Human-in-the-Loop Approval Queue */}
        <div className="lg:col-span-5 sx-card rounded-2xl p-5 space-y-3">
          <h2 className="text-sm font-bold text-white flex items-center justify-between">
            <span className="flex items-center gap-2"><Shield className="w-4 h-4 text-amber-400" /> Human Approval Queue</span>
            <span className="text-xs font-mono px-2 py-0.5 rounded-full bg-amber-500/20 text-amber-300">{pendingApprovals.length} Pending</span>
          </h2>
          {pendingApprovals.length === 0 ? (
            <div className="text-xs text-slate-400 py-8 text-center">No actions currently awaiting human approval.</div>
          ) : (
            <div className="space-y-2.5">
              {pendingApprovals.map((ev) => (
                <div key={ev.id} className="rounded-xl bg-slate-950 border border-amber-500/30 p-3.5 space-y-2">
                  <div className="text-xs font-bold text-white">
                    {ev.actor_name} → <span className="font-mono text-amber-300">{ev.action_type}</span>
                  </div>
                  <div className="text-[11px] text-slate-400">{ev.resource} • {ev.destination}</div>
                  <div className="text-[11px] text-slate-300">{ev.advisory_summary}</div>
                  <div className="flex gap-2 pt-1">
                    <button
                      onClick={() => resolveApproval(ev.id, 'APPROVED')}
                      className="flex-1 py-1.5 rounded-lg bg-emerald-500/20 hover:bg-emerald-500/30 text-emerald-300 text-xs font-bold flex items-center justify-center gap-1 cursor-pointer"
                    >
                      <Check className="w-3.5 h-3.5" /> Approve Once
                    </button>
                    <button
                      onClick={() => resolveApproval(ev.id, 'DENIED')}
                      className="flex-1 py-1.5 rounded-lg bg-rose-500/20 hover:bg-rose-500/30 text-rose-300 text-xs font-bold flex items-center justify-center gap-1 cursor-pointer"
                    >
                      <X className="w-3.5 h-3.5" /> Deny Action
                    </button>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>

      {/* Deterministic Policy Engine Table */}
      <div className="sx-card rounded-2xl p-5 space-y-3">
        <h2 className="text-sm font-bold text-white flex items-center gap-2">
          <Sliders className="w-4 h-4 text-cyan-400" />
          Common Deterministic Policy Rules (Enforceable — Never Overridden by AI Opinion)
        </h2>
        <div className="grid md:grid-cols-2 gap-3">
          {policies.map((pol) => (
            <div key={pol.id} className="rounded-xl bg-slate-950/85 border border-slate-800 p-3.5 flex items-start justify-between gap-3">
              <div>
                <div className="flex items-center gap-2 flex-wrap">
                  <span className="text-xs font-bold text-white">{pol.name}</span>
                  <span className={`text-[10px] font-mono font-bold px-2 py-0.5 rounded-full ${
                    pol.effect === 'DENY' ? 'bg-rose-500/20 text-rose-300' : pol.effect === 'RESTRICT' ? 'bg-orange-500/20 text-orange-300' : 'bg-amber-500/20 text-amber-300'
                  }`}>
                    {pol.effect}
                  </span>
                </div>
                <p className="text-[11px] text-slate-400 mt-1">{pol.description}</p>
                <div className="text-[10px] font-mono text-slate-500 mt-1.5">
                  Pillar: {pol.pillar} • Actors: {pol.actorTypes.join(', ')} • Priority {pol.priority}
                </div>
              </div>
              <button
                onClick={() => togglePolicy(pol.id)}
                className={`shrink-0 px-2.5 py-1 rounded-lg text-[11px] font-bold cursor-pointer ${
                  pol.enabled ? 'bg-emerald-500/20 text-emerald-300 border border-emerald-500/35' : 'bg-slate-800 text-slate-400'
                }`}
              >
                {pol.enabled ? 'ENABLED' : 'PAUSED'}
              </button>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
