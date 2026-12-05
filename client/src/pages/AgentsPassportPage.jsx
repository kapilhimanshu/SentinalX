import React, { useEffect, useState } from 'react';
import {
  Bot,
  KeyRound,
  Power,
  Box,
  ShieldCheck,
  ShieldX,
  RotateCcw,
  Plus,
  Layers,
  GitBranch,
} from 'lucide-react';
import { apiFetch } from '../lib/api.js';

export default function AgentsPassportPage() {
  const [data, setData] = useState(null);
  const [selectedPassport, setSelectedPassport] = useState(null);
  const [showAdd, setShowAdd] = useState(false);
  const [form, setForm] = useState({
    name: '',
    approvedModel: 'gemini-2.5-pro',
    taskScope: 'readonly_ticket_triage',
    environment: 'Cloud SaaS / MCP',
    permissions: 'tickets:read,kb:search',
  });

  const load = async () => {
    const res = await apiFetch('/api/agents');
    setData(res);
  };

  useEffect(() => {
    load();
  }, []);

  const triggerKillSwitch = async (agent, mode) => {
    await apiFetch(`/api/agents/${agent.id}/kill-switch`, {
      method: 'POST',
      body: JSON.stringify({ mode }),
    });
    await load();
  };

  const restoreMemory = async (agentId) => {
    await apiFetch(`/api/agents/${agentId}/restore-memory`, { method: 'POST' });
    await load();
  };

  const registerAgent = async (e) => {
    e.preventDefault();
    await apiFetch('/api/agents', {
      method: 'POST',
      body: JSON.stringify({
        ...form,
        permissions: form.permissions.split(',').map((s) => s.trim()).filter(Boolean),
      }),
    });
    setShowAdd(false);
    setForm({ name: '', approvedModel: 'gemini-2.5-pro', taskScope: 'readonly_ticket_triage', environment: 'Cloud SaaS / MCP', permissions: 'tickets:read,kb:search' });
    await load();
  };

  if (!data) return <div className="p-6 text-slate-400 text-sm">Loading AI Agent Passports & AI-BOM...</div>;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-extrabold text-white">Pillar 3: AI Agent Protection & Digital Passports</h1>
          <p className="text-xs sm:text-sm text-slate-400 mt-0.5">
            Discover approved & shadow AI agents, mint Ed25519 cryptographically signed revocable Digital Passports, enforce Kill Switch, guard memory checkpoints & track AI-BOM.
          </p>
        </div>
        <button
          onClick={() => setShowAdd((v) => !v)}
          className="px-3.5 py-2 rounded-xl bg-violet-500 hover:bg-violet-400 text-slate-950 font-bold text-xs flex items-center gap-1.5 cursor-pointer"
        >
          <Plus className="w-4 h-4" /> Register AI Agent & Mint Passport
        </button>
      </div>

      {/* Trust Authority Key Banner */}
      <div className="sx-card rounded-xl p-3.5 flex flex-wrap items-center justify-between gap-2 text-xs">
        <div className="flex items-center gap-2 text-slate-300">
          <KeyRound className="w-4 h-4 text-cyan-400" />
          <span>Trust Authority: <strong className="text-white">{data.trustAuthority.issuer}</strong></span>
          <span className="font-mono text-cyan-300 px-2 py-0.5 rounded bg-cyan-500/10 border border-cyan-500/25">
            {data.trustAuthority.algorithm} • {data.trustAuthority.keyId}
          </span>
        </div>
        <span className="text-emerald-400 font-mono text-[11px]">All Passports Cryptographically Verifiable</span>
      </div>

      {showAdd && (
        <form onSubmit={registerAgent} className="sx-card-glow rounded-2xl p-5 grid sm:grid-cols-2 lg:grid-cols-5 gap-3 items-end">
          <div>
            <label className="text-xs text-slate-300 block mb-1">Agent Name</label>
            <input
              required
              value={form.name}
              onChange={(e) => setForm({ ...form, name: e.target.value })}
              placeholder="HR-Onboarding-Copilot"
              className="w-full rounded-lg bg-slate-950 border border-slate-700 px-3 py-2 text-xs text-white"
            />
          </div>
          <div>
            <label className="text-xs text-slate-300 block mb-1">Approved Model</label>
            <input
              value={form.approvedModel}
              onChange={(e) => setForm({ ...form, approvedModel: e.target.value })}
              className="w-full rounded-lg bg-slate-950 border border-slate-700 px-3 py-2 text-xs text-white"
            />
          </div>
          <div>
            <label className="text-xs text-slate-300 block mb-1">Verified Task Scope</label>
            <input
              value={form.taskScope}
              onChange={(e) => setForm({ ...form, taskScope: e.target.value })}
              className="w-full rounded-lg bg-slate-950 border border-slate-700 px-3 py-2 text-xs text-white"
            />
          </div>
          <div>
            <label className="text-xs text-slate-300 block mb-1">Permissions (comma-sep)</label>
            <input
              value={form.permissions}
              onChange={(e) => setForm({ ...form, permissions: e.target.value })}
              className="w-full rounded-lg bg-slate-950 border border-slate-700 px-3 py-2 text-xs text-white"
            />
          </div>
          <button type="submit" className="py-2 px-4 rounded-lg bg-emerald-500 text-slate-950 font-bold text-xs cursor-pointer">
            Mint Ed25519 Passport
          </button>
        </form>
      )}

      {/* Agent Cards */}
      <div className="grid lg:grid-cols-2 gap-4">
        {data.agents.map((ag) => {
          const valid = ag.passport?.verification?.valid;
          const checkpoint = data.checkpoints.find((c) => c.agent_id === ag.id);
          return (
            <div key={ag.id} className={`sx-card rounded-2xl p-5 space-y-3.5 ${!ag.approved ? 'border-rose-500/45' : ''}`}>
              <div className="flex items-start justify-between gap-3">
                <div className="flex items-center gap-3">
                  <div className={`w-10 h-10 rounded-xl flex items-center justify-center border ${
                    ag.status === 'KILLED' || !ag.approved
                      ? 'bg-rose-500/15 border-rose-500/40 text-rose-400'
                      : 'bg-violet-500/15 border-violet-500/35 text-violet-300'
                  }`}>
                    <Bot className="w-5 h-5" />
                  </div>
                  <div>
                    <div className="text-sm font-bold text-white flex items-center gap-2 flex-wrap">
                      {ag.name}
                      <span className={`text-[10px] font-mono px-2 py-0.5 rounded-full ${
                        ag.status === 'ACTIVE' ? 'bg-emerald-500/20 text-emerald-300' : ag.status === 'SANDBOXED' ? 'bg-amber-500/20 text-amber-300' : 'bg-rose-500/20 text-rose-300'
                      }`}>
                        {ag.status}
                      </span>
                      {!ag.approved && (
                        <span className="text-[10px] font-bold px-2 py-0.5 rounded-full bg-rose-500/25 text-rose-200">
                          SHADOW AI
                        </span>
                      )}
                    </div>
                    <div className="text-xs text-slate-400 mt-0.5">
                      Owner: {ag.owner_email} • {ag.runtime} • Model: <span className="font-mono text-slate-300">{ag.approved_model}</span>
                    </div>
                  </div>
                </div>
                <div className="text-right">
                  <div className="text-[10px] text-slate-400">Risk</div>
                  <div className={`text-base font-extrabold font-mono ${ag.risk_score > 60 ? 'text-rose-400' : 'text-emerald-400'}`}>
                    {ag.risk_score}/100
                  </div>
                </div>
              </div>

              <div className="grid sm:grid-cols-2 gap-2 text-xs">
                <div className="rounded-lg bg-slate-950/90 border border-slate-800 p-2.5">
                  <div className="text-[10px] text-slate-500 uppercase">Verified Task Scope</div>
                  <div className="font-mono text-cyan-300 mt-0.5 truncate">{ag.task_scope}</div>
                </div>
                <div className="rounded-lg bg-slate-950/90 border border-slate-800 p-2.5">
                  <div className="text-[10px] text-slate-500 uppercase">Ed25519 Digital Passport</div>
                  <div className={`font-mono mt-0.5 flex items-center gap-1 ${valid ? 'text-emerald-400' : 'text-rose-400'}`}>
                    {valid ? <ShieldCheck className="w-3.5 h-3.5" /> : <ShieldX className="w-3.5 h-3.5" />}
                    {valid ? 'SIGNATURE VALID' : ag.passport_revoked ? 'REVOKED' : 'INVALID'}
                  </div>
                </div>
              </div>

              {ag.parent_agent_id && (
                <div className="text-[11px] text-violet-300 flex items-center gap-1.5 bg-violet-500/10 border border-violet-500/25 rounded-lg px-2.5 py-1.5">
                  <GitBranch className="w-3.5 h-3.5" />
                  Delegated Sub-Agent spawned by parent: <span className="font-mono">{ag.parent_agent_id}</span>
                </div>
              )}

              {checkpoint && (
                <div className={`rounded-lg p-2.5 text-[11px] border flex items-center justify-between gap-2 ${
                  checkpoint.status === 'VERIFIED'
                    ? 'bg-slate-950/80 border-slate-800 text-slate-300'
                    : 'bg-rose-500/10 border-rose-500/35 text-rose-200'
                }`}>
                  <div className="min-w-0">
                    <span className="font-semibold">Memory Checkpoint:</span> {checkpoint.status} • <span className="font-mono text-slate-400">{checkpoint.content_hash.slice(0, 14)}...</span>
                    <div className="text-[10px] text-slate-400 truncate">{checkpoint.notes}</div>
                  </div>
                  {checkpoint.status !== 'VERIFIED' && (
                    <button
                      onClick={() => restoreMemory(ag.id)}
                      className="shrink-0 px-2.5 py-1 rounded-md bg-emerald-500 text-slate-950 font-bold text-[11px] flex items-center gap-1 cursor-pointer"
                    >
                      <RotateCcw className="w-3 h-3" /> Restore Clean
                    </button>
                  )}
                </div>
              )}

              <div className="flex flex-wrap gap-2 pt-2 border-t border-slate-800">
                <button
                  onClick={() => setSelectedPassport(ag)}
                  className="px-3 py-1.5 rounded-lg text-xs font-semibold bg-cyan-500/15 text-cyan-300 border border-cyan-500/30 hover:bg-cyan-500/25 flex items-center gap-1.5 cursor-pointer"
                >
                  <KeyRound className="w-3.5 h-3.5" /> Inspect Passport
                </button>

                <button
                  onClick={() => triggerKillSwitch(ag, 'SANDBOX')}
                  className="px-3 py-1.5 rounded-lg text-xs font-semibold bg-amber-500/15 text-amber-300 border border-amber-500/30 hover:bg-amber-500/25 flex items-center gap-1.5 cursor-pointer"
                >
                  <Box className="w-3.5 h-3.5" /> {ag.sandboxed ? 'Release Sandbox' : 'Sandbox'}
                </button>

                <button
                  onClick={() => triggerKillSwitch(ag, ag.status === 'KILLED' || ag.passport_revoked ? 'REACTIVATE' : 'KILL')}
                  className={`px-3 py-1.5 rounded-lg text-xs font-bold flex items-center gap-1.5 cursor-pointer ${
                    ag.status === 'KILLED' || ag.passport_revoked
                      ? 'bg-emerald-500/20 text-emerald-300 border border-emerald-500/40'
                      : 'bg-rose-500/20 text-rose-300 border border-rose-500/40'
                  }`}
                >
                  <Power className="w-3.5 h-3.5" />
                  {ag.status === 'KILLED' || ag.passport_revoked ? 'Re-Mint & Reactivate' : 'Kill Switch & Revoke'}
                </button>
              </div>
            </div>
          );
        })}
      </div>

      {/* Passport Cryptographic Inspector Modal */}
      {selectedPassport && (
        <div className="fixed inset-0 z-50 bg-black/75 backdrop-blur-sm flex items-center justify-center p-4" onClick={() => setSelectedPassport(null)}>
          <div className="sx-card-glow rounded-2xl max-w-2xl w-full p-6 space-y-4 max-h-[85vh] overflow-y-auto" onClick={(e) => e.stopPropagation()}>
            <div className="flex items-center justify-between">
              <h3 className="text-base font-bold text-white flex items-center gap-2">
                <KeyRound className="w-4 h-4 text-cyan-400" />
                Ed25519 Signed Digital Passport — {selectedPassport.name}
              </h3>
              <button onClick={() => setSelectedPassport(null)} className="text-xs text-slate-400 hover:text-white cursor-pointer">Close</button>
            </div>
            <pre className="text-[11px] font-mono bg-slate-950 border border-slate-800 rounded-xl p-4 text-cyan-200 overflow-x-auto">
              {JSON.stringify(selectedPassport.passport, null, 2)}
            </pre>
          </div>
        </div>
      )}

      {/* AI Bill of Materials (AI-BOM) */}
      <div className="sx-card rounded-2xl p-5 space-y-3">
        <h2 className="text-sm font-bold text-white flex items-center gap-2">
          <Layers className="w-4 h-4 text-cyan-400" />
          AI Bill of Materials (AI-BOM) — Models, MCP Servers, Prompts, Plugins & Datasets
        </h2>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-slate-800 text-slate-400">
                <th className="py-2 pr-3">Type</th>
                <th className="py-2 pr-3">Component</th>
                <th className="py-2 pr-3">Version</th>
                <th className="py-2 pr-3">Provider</th>
                <th className="py-2 pr-3">Status</th>
                <th className="py-2">SHA-256 Integrity</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {data.aiBom.map((item) => (
                <tr key={item.id}>
                  <td className="py-2.5 pr-3 font-mono text-[11px] text-cyan-300">{item.component_type}</td>
                  <td className="py-2.5 pr-3 font-semibold text-white">{item.name}</td>
                  <td className="py-2.5 pr-3 font-mono text-slate-400">{item.version}</td>
                  <td className="py-2.5 pr-3 text-slate-300">{item.provider}</td>
                  <td className="py-2.5 pr-3">
                    <span className={`text-[10px] font-bold px-2 py-0.5 rounded-full ${
                      item.approved ? 'bg-emerald-500/15 text-emerald-300' : 'bg-rose-500/20 text-rose-300'
                    }`}>
                      {item.approved ? 'APPROVED' : 'UNAPPROVED'}
                    </span>
                  </td>
                  <td className="py-2.5 font-mono text-[11px] text-slate-500">{item.integrity_hash.slice(0, 18)}...</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
