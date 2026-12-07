import React, { useEffect, useState } from 'react';
import {
  Network,
  FlaskConical,
  Cpu,
  Radar,
  Webhook,
  Play,
  AlertTriangle,
  CheckCircle2,
  Plus,
} from 'lucide-react';
import { apiFetch } from '../lib/api.js';
import EnterpriseLaunchPanel from '../components/EnterpriseLaunchPanel.jsx';

export default function FutureLabPage() {
  const [graph, setGraph] = useState(null);
  const [twinResult, setTwinResult] = useState(null);
  const [socLog, setSocLog] = useState(null);
  const [tokens, setTokens] = useState([]);
  const [webhooks, setWebhooks] = useState([]);
  const [enterprise, setEnterprise] = useState(null);
  const [soc2Report, setSoc2Report] = useState(null);
  const [entMsg, setEntMsg] = useState('');
  const [newTokenLabel, setNewTokenLabel] = useState('');
  const [busy, setBusy] = useState('');

  const load = async () => {
    const [g, d, w, ent] = await Promise.all([
      apiFetch('/api/nextstage/attack-paths'),
      apiFetch('/api/nextstage/deception'),
      apiFetch('/api/nextstage/siem-webhooks'),
      apiFetch('/api/enterprise/status').catch(() => null),
    ]);
    setGraph(g);
    setTokens(d.tokens || []);
    setWebhooks(w.webhooks || []);
    setEnterprise(ent);
  };

  useEffect(() => {
    load();
  }, []);

  const runDigitalTwin = async () => {
    setBusy('twin');
    try {
      const res = await apiFetch('/api/nextstage/digital-twin/simulate', { method: 'POST', body: JSON.stringify({}) });
      setTwinResult(res);
    } finally {
      setBusy('');
    }
  };

  const runPlaybook = async (playbookId) => {
    setBusy(playbookId);
    try {
      const res = await apiFetch('/api/nextstage/autonomous-soc/run', {
        method: 'POST',
        body: JSON.stringify({ playbookId }),
      });
      setSocLog(res);
      await load();
    } finally {
      setBusy('');
    }
  };

  const addHoneytoken = async (e) => {
    e.preventDefault();
    if (!newTokenLabel.trim()) return;
    await apiFetch('/api/nextstage/deception', {
      method: 'POST',
      body: JSON.stringify({ label: newTokenLabel.trim(), tokenType: 'MCP_HONEY_TOOL', deployedLocation: 'Production MCP Proxy' }),
    });
    setNewTokenLabel('');
    await load();
  };

  const promoteRing = async (ringId) => {
    setEntMsg('');
    try {
      const res = await apiFetch(`/api/enterprise/rings/${ringId}/promote`, { method: 'POST' });
      setEntMsg(`Promoted ${res.version} to ${res.targetRing.name} (Ed25519 Signed: ${res.signedBundle.signaturePrefix}...)`);
      await load();
    } catch (err) {
      setEntMsg(err.message);
    }
  };

  const rollbackRing = async (ringId) => {
    setEntMsg('');
    try {
      const res = await apiFetch(`/api/enterprise/rings/${ringId}/rollback`, { method: 'POST' });
      setEntMsg(`Emergency Rollback executed: ${res.fromVersion} -> ${res.restoredVersion} (Channel Halted & Super Admin Alerted)`);
      await load();
    } catch (err) {
      setEntMsg(err.message);
    }
  };

  const rotateKmsDek = async () => {
    setEntMsg('');
    try {
      const res = await apiFetch('/api/enterprise/kms/rotate-dek', { method: 'POST' });
      setEntMsg(`Envelope DEK Rotated under ${res.provider}: Version v${res.dekVersion} (Fingerprint ${res.dekFingerprint})`);
      await load();
    } catch (err) {
      setEntMsg(err.message);
    }
  };

  const generateSoc2Bundle = async () => {
    setEntMsg('');
    const report = await apiFetch('/api/enterprise/compliance/soc2-evidence');
    setSoc2Report(report);
  };

  const downloadSoc2Json = () => {
    if (!soc2Report) return;
    const blob = new Blob([JSON.stringify(soc2Report, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `sentinalx-soc2-mitre-signed-evidence-${new Date().toISOString().slice(0, 10)}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-extrabold text-white">Next-Stage Security Lab (Present & Future Capabilities)</h1>
        <p className="text-xs sm:text-sm text-slate-400 mt-0.5">
          Predictive Attack-Path Analysis, Security Digital Twin Simulator, Bounded Autonomous SOC & Self-Healing, Deception Honeytokens, and SIEM/SOAR Integrations.
        </p>
      </div>

      {/* 1. Predictive Attack-Path Analysis */}
      <div className="sx-card-glow rounded-2xl p-5 space-y-4">
        <div className="flex items-center justify-between">
          <h2 className="text-sm font-bold text-white flex items-center gap-2">
            <Network className="w-4 h-4 text-cyan-400" />
            Predictive Attack-Path Analysis (Devices → AI Agents → Sensitive Data)
          </h2>
          <span className="text-xs font-mono text-slate-400">
            {graph ? `${graph.nodes.length} Entities • ${graph.edges.length} Trust Edges` : '...'}
          </span>
        </div>

        {graph && (
          <div className="grid lg:grid-cols-12 gap-4">
            {/* Visual Column Graph */}
            <div className="lg:col-span-7 grid grid-cols-3 gap-3 bg-slate-950/90 border border-slate-800 rounded-xl p-4">
              {['DEVICE', 'AI_AGENT', 'DATA_ASSET'].map((colType) => (
                <div key={colType} className="space-y-2">
                  <div className="text-[10px] font-mono uppercase text-cyan-400 font-bold tracking-wider">
                    {colType.replace('_', ' ')}S
                  </div>
                  {graph.nodes
                    .filter((n) => n.type === colType)
                    .map((node) => (
                      <div
                        key={node.id}
                        className={`rounded-lg p-2.5 border text-[11px] ${
                          node.risk > 65
                            ? 'bg-rose-500/10 border-rose-500/40 text-rose-100'
                            : 'bg-slate-900 border-slate-800 text-slate-200'
                        }`}
                      >
                        <div className="font-semibold truncate">{node.label}</div>
                        <div className="text-[10px] text-slate-400 mt-0.5 truncate">{node.meta}</div>
                      </div>
                    ))}
                </div>
              ))}
            </div>

            {/* High-Risk Toxic Paths */}
            <div className="lg:col-span-5 space-y-2.5">
              <div className="text-xs font-bold text-amber-300 uppercase tracking-wider">Detected Toxic Permission Paths</div>
              {graph.criticalPaths.length === 0 ? (
                <div className="rounded-xl bg-emerald-500/10 border border-emerald-500/30 p-4 text-xs text-emerald-300">
                  No critical attack paths detected. All endpoints and AI agents meet Zero-Trust posture.
                </div>
              ) : (
                graph.criticalPaths.map((p) => (
                  <div key={p.id} className="rounded-xl bg-slate-950 border border-rose-500/35 p-3.5 space-y-1.5">
                    <div className="flex items-center justify-between">
                      <span className="text-[10px] font-bold px-2 py-0.5 rounded-full bg-rose-500/20 text-rose-300 flex items-center gap-1">
                        <AlertTriangle className="w-3 h-3" /> {p.severity}
                      </span>
                      <span className="text-[11px] font-mono text-rose-300">Blast Radius: {p.blastRadiusScore}/100</span>
                    </div>
                    <div className="text-xs font-mono text-white">{p.chain.join('  →  ')}</div>
                    <div className="text-[11px] text-slate-400">{p.mitigation}</div>
                  </div>
                ))
              )}
            </div>
          </div>
        )}
      </div>

      {/* 2. Security Digital Twin & Bounded Autonomous SOC */}
      <div className="grid lg:grid-cols-12 gap-6">
        <div className="lg:col-span-6 sx-card rounded-2xl p-5 space-y-4">
          <div className="flex items-center justify-between gap-2">
            <h2 className="text-sm font-bold text-white flex items-center gap-2">
              <FlaskConical className="w-4 h-4 text-violet-400" />
              Security Digital Twin (Dry-Run Policy Simulator)
            </h2>
            <button
              onClick={runDigitalTwin}
              disabled={busy === 'twin'}
              className="px-3 py-1.5 rounded-lg bg-violet-500 hover:bg-violet-400 text-slate-950 font-bold text-xs flex items-center gap-1.5 cursor-pointer"
            >
              <Play className="w-3.5 h-3.5" /> {busy === 'twin' ? 'Simulating...' : 'Run Dry-Run Simulation'}
            </button>
          </div>
          <p className="text-xs text-slate-400">
            Test risky permission combinations and policy changes against synthetic AI agent, human, and script attacks before deploying to production.
          </p>

          {twinResult && (
            <div className="space-y-2.5">
              <div className="rounded-xl bg-violet-500/10 border border-violet-500/30 p-3 flex items-center justify-between text-xs">
                <span className="text-violet-200 font-semibold">
                  Blocked/Escalated: {twinResult.blockedOrEscalated} / {twinResult.totalScenarios} Scenarios
                </span>
                <span className="font-mono font-bold text-emerald-400">Resilience: {twinResult.resilienceScore}%</span>
              </div>
              {twinResult.results.map((r, i) => (
                <div key={i} className="rounded-xl bg-slate-950 border border-slate-800 p-3 flex items-center justify-between gap-2 text-xs">
                  <div>
                    <div className="font-semibold text-white">{r.label}</div>
                    <div className="text-[11px] text-slate-400">{r.policyName} • {r.latencyMs}ms</div>
                  </div>
                  <span className={`font-mono text-[10px] font-bold px-2.5 py-0.5 rounded-full ${
                    r.decision === 'ALLOW' ? 'bg-emerald-500/20 text-emerald-300' : 'bg-rose-500/20 text-rose-300'
                  }`}>
                    {r.decision}
                  </span>
                </div>
              ))}
            </div>
          )}
        </div>

        {/* Bounded Autonomous SOC & Self-Healing */}
        <div className="lg:col-span-6 sx-card rounded-2xl p-5 space-y-4">
          <h2 className="text-sm font-bold text-white flex items-center gap-2">
            <Cpu className="w-4 h-4 text-emerald-400" />
            Bounded Autonomous SOC & Self-Healing Playbooks
          </h2>
          <p className="text-xs text-slate-400">
            Pre-approved autonomous containment & verified state recovery (transparently excludes irreversible actions like already-exfiltrated external data).
          </p>

          <div className="space-y-2.5">
            {[
              { id: 'CONTAIN_SHADOW_AI', title: 'Contain & Revoke All Shadow AI Agents', desc: 'Suspends unapproved agents, revokes Ed25519 passports & activates sandbox.' },
              { id: 'SELF_HEAL_AGENT_MEMORY', title: 'Self-Heal Poisoned Agent Memory Checkpoints', desc: 'Purges untrusted retrieval cache and restores signed provenance baselines.' },
              { id: 'HARDEN_LOW_TRUST_ENDPOINTS', title: 'Autonomous Patch & Trust Remediation', desc: 'Deploys pending security patches to non-isolated endpoints and restores Zero-Trust score.' },
            ].map((pb) => (
              <div key={pb.id} className="rounded-xl bg-slate-950 border border-slate-800 p-3.5 flex items-center justify-between gap-3">
                <div>
                  <div className="text-xs font-bold text-white">{pb.title}</div>
                  <div className="text-[11px] text-slate-400 mt-0.5">{pb.desc}</div>
                </div>
                <button
                  onClick={() => runPlaybook(pb.id)}
                  disabled={busy === pb.id}
                  className="shrink-0 px-3 py-1.5 rounded-lg bg-emerald-500/20 hover:bg-emerald-500/30 text-emerald-300 border border-emerald-500/40 text-xs font-bold cursor-pointer"
                >
                  {busy === pb.id ? 'Running...' : 'Execute'}
                </button>
              </div>
            ))}
          </div>

          {socLog && (
            <div className="rounded-xl bg-emerald-500/10 border border-emerald-500/30 p-3.5 space-y-1.5 text-xs">
              <div className="font-bold text-emerald-300 flex items-center gap-1.5">
                <CheckCircle2 className="w-4 h-4" /> Playbook {socLog.playbookId} Completed
              </div>
              {socLog.steps.map((s, idx) => (
                <div key={idx} className="text-slate-200 text-[11px]">• {s}</div>
              ))}
            </div>
          )}
        </div>
      </div>

      {/* 3. Deception Honeytokens & SIEM/SOAR */}
      <div className="grid lg:grid-cols-12 gap-6">
        <div className="lg:col-span-6 sx-card rounded-2xl p-5 space-y-3">
          <h2 className="text-sm font-bold text-white flex items-center gap-2">
            <Radar className="w-4 h-4 text-amber-400" />
            Deception & Canary Honeytokens
          </h2>
          <form onSubmit={addHoneytoken} className="flex gap-2">
            <input
              value={newTokenLabel}
              onChange={(e) => setNewTokenLabel(e.target.value)}
              placeholder="Deploy new decoy MCP tool or canary key..."
              className="flex-1 rounded-lg bg-slate-950 border border-slate-700 px-3 py-2 text-xs text-white"
            />
            <button type="submit" className="px-3 py-2 rounded-lg bg-amber-500 text-slate-950 font-bold text-xs flex items-center gap-1 cursor-pointer">
              <Plus className="w-3.5 h-3.5" /> Arm Decoy
            </button>
          </form>
          <div className="space-y-2">
            {tokens.map((tk) => (
              <div key={tk.id} className="rounded-xl bg-slate-950 border border-slate-800 p-3 flex items-center justify-between text-xs">
                <div>
                  <div className="font-semibold text-white">{tk.label}</div>
                  <div className="text-[11px] text-slate-400">{tk.token_type} • {tk.deployed_location}</div>
                </div>
                <span className={`font-mono text-[10px] font-bold px-2 py-0.5 rounded-full ${
                  tk.status === 'TRIGGERED' ? 'bg-rose-500/20 text-rose-300' : 'bg-emerald-500/15 text-emerald-300'
                }`}>
                  {tk.status} ({tk.triggered_count})
                </span>
              </div>
            ))}
          </div>
        </div>

        <div className="lg:col-span-6 sx-card rounded-2xl p-5 space-y-3">
          <h2 className="text-sm font-bold text-white flex items-center gap-2">
            <Webhook className="w-4 h-4 text-cyan-400" />
            Enterprise SIEM / SOAR Signed Webhooks (AES-256-GCM Vaulted)
          </h2>
          <div className="space-y-2">
            {webhooks.map((wh) => (
              <div key={wh.id} className="rounded-xl bg-slate-950 border border-slate-800 p-3.5 text-xs space-y-1">
                <div className="flex items-center justify-between">
                  <span className="font-bold text-white">{wh.name}</span>
                  <span className="font-mono text-[10px] px-2 py-0.5 rounded-full bg-cyan-500/15 text-cyan-300">{wh.last_status}</span>
                </div>
                <div className="font-mono text-[11px] text-slate-400 truncate">{wh.target_url}</div>
                <div className="flex flex-wrap gap-1 pt-1">
                  {wh.events.map((ev) => (
                    <span key={ev} className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-slate-900 text-slate-300 border border-slate-800">{ev}</span>
                  ))}
                </div>
              </div>
            ))}
          </div>
        </div>
      </div>
      {/* 4. Staged Ring Rollouts & Scale Infrastructure */}
      {enterprise && (
        <div className="grid lg:grid-cols-12 gap-6">
          <div className="lg:col-span-7 sx-card-glow rounded-2xl p-5 space-y-4">
            <div>
              <h2 className="text-sm font-bold text-white">
                Staged Release Rings (Kernel Driver & Policy Rollouts)
              </h2>
              <p className="text-[11px] text-slate-400 mt-0.5">
                Signed driver, YARA-X rule, and policy updates roll out gradually across canary, pilot, and GA rings with automatic 0.1% crash halting and instant rollback.
              </p>
            </div>
            {entMsg && (
              <div className="rounded-xl bg-cyan-500/15 border border-cyan-500/35 p-3 text-xs text-cyan-200">{entMsg}</div>
            )}
            <div className="space-y-2.5">
              {enterprise.phase3.rings.map((r) => (
                <div key={r.id} className="rounded-xl bg-slate-950 border border-slate-800 p-3.5 flex flex-wrap items-center justify-between gap-3 text-xs">
                  <div>
                    <div className="font-bold text-white flex items-center gap-2">
                      {r.name}
                      <span className="text-[10px] font-mono px-2 py-0.5 rounded-full bg-slate-900 text-cyan-300 border border-slate-700">
                        {r.fleet_pct}% Fleet
                      </span>
                      <span className={`text-[10px] font-mono px-2 py-0.5 rounded-full ${
                        r.status.includes('ROLLED_BACK') ? 'bg-rose-500/20 text-rose-300' : r.status === 'SOAKING' ? 'bg-amber-500/20 text-amber-300' : 'bg-emerald-500/20 text-emerald-300'
                      }`}>
                        {r.status}
                      </span>
                    </div>
                    <div className="text-[11px] font-mono text-slate-400 mt-1">
                      Active: <strong className="text-white">{r.active_version}</strong> • Previous: {r.previous_version} • Crash Rate: {r.crash_rate_pct}%
                    </div>
                  </div>
                  <div className="flex gap-1.5">
                    {r.ring_order < 2 && (
                      <button
                        onClick={() => promoteRing(r.id)}
                        className="px-2.5 py-1.5 rounded-lg bg-emerald-500/20 hover:bg-emerald-500/30 text-emerald-300 border border-emerald-500/35 text-[11px] font-bold cursor-pointer"
                      >
                        Promote Next Ring
                      </button>
                    )}
                    <button
                      onClick={() => rollbackRing(r.id)}
                      className="px-2.5 py-1.5 rounded-lg bg-rose-500/20 hover:bg-rose-500/30 text-rose-300 border border-rose-500/35 text-[11px] font-bold cursor-pointer"
                    >
                      Halt & Rollback
                    </button>
                  </div>
                </div>
              ))}
            </div>
          </div>

          <div className="lg:col-span-5 sx-card rounded-2xl p-5 space-y-3">
            <div className="flex items-center justify-between">
              <h2 className="text-sm font-bold text-white">Scale Infrastructure & Key Management</h2>
              <button
                onClick={rotateKmsDek}
                className="px-2.5 py-1.5 rounded-lg bg-violet-500/20 hover:bg-violet-500/30 text-violet-200 border border-violet-500/35 text-[11px] font-bold cursor-pointer"
              >
                Rotate Envelope DEK
              </button>
            </div>
            <div className="space-y-2 text-xs">
              <div className="rounded-xl bg-slate-950 border border-slate-800 p-3">
                <div className="text-[10px] text-slate-400 uppercase">Transactional DB (Multi-Tenant RLS)</div>
                <div className="font-mono text-cyan-300 font-bold mt-0.5">{enterprise.phase4.transactionalDb.activeEngine}</div>
                <div className="text-[10px] text-slate-500 mt-0.5">{enterprise.phase4.transactionalDb.migrationFile}</div>
              </div>
              <div className="rounded-xl bg-slate-950 border border-slate-800 p-3">
                <div className="text-[10px] text-slate-400 uppercase">Columnar Telemetry Sink (ClickHouse)</div>
                <div className="font-mono text-emerald-300 font-bold mt-0.5">{enterprise.phase4.telemetryAnalytics.activeEngine}</div>
                <div className="text-[10px] text-slate-500 mt-0.5">{enterprise.phase4.telemetryAnalytics.schemaFile}</div>
              </div>
              <div className="rounded-xl bg-slate-950 border border-slate-800 p-3">
                <div className="text-[10px] text-slate-400 uppercase">Distributed Event Bus (Redis 7)</div>
                <div className="font-mono text-amber-300 font-bold mt-0.5">{enterprise.phase4.distributedCache.activeEngine}</div>
              </div>
              <div className="rounded-xl bg-slate-950 border border-slate-800 p-3">
                <div className="text-[10px] text-slate-400 uppercase">Cloud KMS / HSM Envelope Key</div>
                <div className="font-mono text-violet-300 font-bold mt-0.5">
                  {enterprise.phase4.kmsEncryption.provider} • DEK v{enterprise.phase4.kmsEncryption.dekVersion}
                </div>
                <div className="text-[10px] font-mono text-slate-500 mt-0.5">Fingerprint: {enterprise.phase4.kmsEncryption.dekFingerprint}</div>
              </div>
              <button
                onClick={generateSoc2Bundle}
                className="w-full py-2 rounded-xl bg-cyan-500/20 hover:bg-cyan-500/30 text-cyan-200 border border-cyan-500/35 text-xs font-bold cursor-pointer"
              >
                Generate Signed SOC 2 Type II & MITRE ATT&CK Evidence
              </button>
            </div>
          </div>
        </div>
      )}

      {/* SOC 2 Type II & MITRE ATT&CK / AV-TEST Live Auditor Evidence Panel */}
      {soc2Report && (
        <div className="sx-card-glow rounded-2xl p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h2 className="text-sm font-bold text-white">
                SOC 2 Type II Evidence & MITRE ATT&CK / AV-TEST Readiness — Score: {soc2Report.overallComplianceScore}%
              </h2>
              <div className="text-[11px] font-mono text-emerald-300">
                Ed25519 Auditor Signature: {soc2Report.auditorSignature.signature.slice(0, 32)}... (Key {soc2Report.auditorSignature.keyId})
              </div>
            </div>
            <button
              onClick={downloadSoc2Json}
              className="px-3 py-1.5 rounded-lg bg-emerald-500 text-slate-950 font-bold text-xs cursor-pointer"
            >
              Download Signed Evidence (.json)
            </button>
          </div>
          <div className="grid md:grid-cols-2 gap-3 text-xs">
            <div className="space-y-2">
              <div className="text-[11px] font-bold uppercase text-cyan-300">SOC 2 Trust Services Criteria</div>
              {soc2Report.soc2Controls.map((c) => (
                <div key={c.criteria} className="rounded-xl bg-slate-950 border border-slate-800 p-3">
                  <div className="flex items-center justify-between">
                    <span className="font-bold text-white">{c.criteria} — {c.title}</span>
                    <span className={`font-mono text-[10px] font-bold px-2 py-0.5 rounded-full ${c.status === 'PASS' ? 'bg-emerald-500/20 text-emerald-300' : 'bg-amber-500/20 text-amber-300'}`}>{c.status}</span>
                  </div>
                  <div className="text-[11px] text-slate-400 mt-1">{c.evidence}</div>
                </div>
              ))}
            </div>
            <div className="space-y-2">
              <div className="text-[11px] font-bold uppercase text-violet-300">MITRE ATT&CK & MITRE ATLAS Coverage</div>
              {soc2Report.mitreCoverage.map((m) => (
                <div key={m.technique} className="rounded-xl bg-slate-950 border border-slate-800 p-3">
                  <div className="flex items-center justify-between">
                    <span className="font-bold text-white">{m.tactic}</span>
                    <span className="font-mono text-[10px] px-2 py-0.5 rounded-full bg-emerald-500/15 text-emerald-300">{m.status}</span>
                  </div>
                  <div className="text-[11px] font-mono text-cyan-300 mt-0.5">{m.technique}</div>
                  <div className="text-[11px] text-slate-400 mt-0.5">{m.control}</div>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}

      {/* Enterprise Scale, Deployment Maturity & 12-Point Launch Readiness Scorecard */}
      <EnterpriseLaunchPanel />
    </div>
  );
}
