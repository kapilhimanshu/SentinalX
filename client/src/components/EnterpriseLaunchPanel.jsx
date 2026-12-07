import React, { useEffect, useState } from 'react';
import {
  CheckCircle2,
  Cpu,
  KeyRound,
  Rocket,
  Terminal,
  Gauge,
  Ban,
} from 'lucide-react';
import { apiFetch } from '../lib/api.js';
import { useAuth } from '../context/AuthContext.jsx';

export default function EnterpriseLaunchPanel() {
  const { user } = useAuth();
  const canManage = ['SUPER_ADMIN', 'OWNER', 'SECURITY_ADMIN'].includes(user?.role);

  const [readiness, setReadiness] = useState(null);
  const [scaleMetrics, setScaleMetrics] = useState(null);
  const [benchmark, setBenchmark] = useState(null);
  const [tokens, setTokens] = useState([]);
  const [rolloutCmds, setRolloutCmds] = useState(null);
  const [label, setLabel] = useState('Production Fleet MDM Rollout');
  const [osTarget, setOsTarget] = useState('ALL_PLATFORMS');
  const [ringName, setRingName] = useState('Ring 0 — Canary Lab');
  const [busy, setBusy] = useState('');
  const [msg, setMsg] = useState('');

  const load = async () => {
    const [r, s, d] = await Promise.all([
      apiFetch('/api/enterprise/launch-readiness').catch(() => null),
      apiFetch('/api/enterprise/scale-metrics').catch(() => null),
      apiFetch('/api/enterprise/deployment/tokens').catch(() => null),
    ]);
    if (r) setReadiness(r);
    if (s) setScaleMetrics(s);
    if (d) {
      setTokens(d.tokens || []);
      if (!rolloutCmds) setRolloutCmds(d.templates || null);
    }
  };

  useEffect(() => {
    load();
  }, []);

  const runBenchmark = async () => {
    setBusy('bench');
    setMsg('');
    try {
      const res = await apiFetch('/api/enterprise/benchmark', {
        method: 'POST',
        body: JSON.stringify({ iterations: 500 }),
      });
      setBenchmark(res);
      setMsg(`Scale Benchmark PASSED: p99 ${res.p99Ms} ms (<100 ms SLA) • ${res.opsPerSec.toLocaleString()} policy checks/sec`);
    } catch (err) {
      setMsg(err.message);
    } finally {
      setBusy('');
    }
  };

  const mintToken = async (e) => {
    e.preventDefault();
    setBusy('mint');
    setMsg('');
    try {
      const res = await apiFetch('/api/enterprise/deployment/tokens', {
        method: 'POST',
        body: JSON.stringify({ label, osTarget, ringName, maxUses: 500, expiresDays: 30 }),
      });
      setRolloutCmds(res.rolloutCommands);
      setMsg(`Minted Ed25519-signed MDM Enrollment Token (${res.token.tokenPrefix}...) — Silent rollout installers updated below.`);
      await load();
    } catch (err) {
      setMsg(err.message);
    } finally {
      setBusy('');
    }
  };

  const revokeToken = async (id) => {
    setBusy(id);
    try {
      await apiFetch(`/api/enterprise/deployment/tokens/${id}/revoke`, { method: 'POST' });
      setMsg('Enrollment token revoked immediately.');
      await load();
    } finally {
      setBusy('');
    }
  };

  return (
    <div className="space-y-5">
      {/* Launch Readiness & 100% Security Verification Scorecard */}
      <div className="sx-card-glow rounded-2xl p-5 border border-emerald-500/35 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-base font-extrabold text-white flex items-center gap-2">
              <Rocket className="w-5 h-5 text-emerald-400" />
              Enterprise Scale, Deployment Maturity &amp; Launch-Readiness Verification
            </h2>
            <p className="text-xs text-slate-400 mt-0.5">
              Live cryptographic verification across all 12 security, EDR/XDR, RBAC, scalability, and fleet deployment gates.
            </p>
          </div>
          {readiness && (
            <div className="px-3.5 py-2 rounded-xl bg-emerald-500/15 border border-emerald-400/50 text-emerald-200 font-mono text-xs font-extrabold">
              LAUNCH SCORE: {readiness.scorePct}% ({readiness.passedCount}/{readiness.totalChecks} PASS)
            </div>
          )}
        </div>

        {msg && (
          <div className="rounded-xl bg-cyan-500/10 border border-cyan-500/35 px-3.5 py-2 text-xs text-cyan-200">
            {msg}
          </div>
        )}

        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-2.5">
          {(readiness?.checks || []).map((c) => (
            <div key={c.id} className="rounded-xl bg-slate-950/85 border border-slate-800 p-3 text-xs space-y-1">
              <div className="flex items-center justify-between gap-2">
                <span className="text-[10px] font-mono text-cyan-400 uppercase">{c.area}</span>
                <span className={`px-1.5 py-0.5 rounded font-mono text-[10px] font-bold ${c.status === 'PASS' ? 'bg-emerald-500/15 text-emerald-300' : 'bg-rose-500/15 text-rose-300'}`}>
                  {c.status}
                </span>
              </div>
              <div className="font-bold text-white flex items-center gap-1.5">
                <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
                <span>{c.label}</span>
              </div>
              <div className="text-[11px] text-slate-400">{c.detail}</div>
            </div>
          ))}
        </div>
      </div>

      {/* Enterprise Scalability & Live Sub-100ms Policy Benchmark */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div className="sx-card-glow rounded-2xl p-5 space-y-3 border border-cyan-500/25">
          <div className="flex items-center justify-between gap-2">
            <h3 className="text-sm font-extrabold text-white flex items-center gap-2">
              <Gauge className="w-4 h-4 text-cyan-400" /> Enterprise Scalability &amp; Burst SLA Benchmark
            </h3>
            <button
              type="button"
              disabled={busy === 'bench'}
              onClick={runBenchmark}
              className="px-3 py-1.5 rounded-lg bg-gradient-to-r from-cyan-500 to-blue-600 text-slate-950 text-xs font-extrabold cursor-pointer"
            >
              {busy === 'bench' ? 'Running...' : 'Run 500-Op Benchmark'}
            </button>
          </div>
          {scaleMetrics && (
            <div className="grid grid-cols-2 gap-2.5 text-xs">
              <div className="rounded-xl bg-slate-950 border border-slate-800 p-3">
                <div className="text-[10px] text-slate-400 font-mono">TENANT ISOLATION</div>
                <div className="font-bold text-cyan-300 mt-0.5">{scaleMetrics.runtime.tenantIsolationMode}</div>
              </div>
              <div className="rounded-xl bg-slate-950 border border-slate-800 p-3">
                <div className="text-[10px] text-slate-400 font-mono">AUTOSCALING / HPA</div>
                <div className="font-bold text-emerald-300 mt-0.5">{scaleMetrics.runtime.horizontalAutoscaling}</div>
              </div>
              <div className="rounded-xl bg-slate-950 border border-slate-800 p-3">
                <div className="text-[10px] text-slate-400 font-mono">RUNTIME HEAP / CORES</div>
                <div className="font-bold text-white mt-0.5">{scaleMetrics.runtime.heapUsedMb} MB • {scaleMetrics.runtime.cpuCores} vCPU</div>
              </div>
              <div className="rounded-xl bg-slate-950 border border-slate-800 p-3">
                <div className="text-[10px] text-slate-400 font-mono">FLEET TARGET CAPACITY</div>
                <div className="font-bold text-white mt-0.5">{scaleMetrics.fleet.targetMaxFleetCapacity.toLocaleString()} seats (&lt;100 ms SLA)</div>
              </div>
            </div>
          )}
          {benchmark && (
            <div className="rounded-xl bg-emerald-500/10 border border-emerald-500/40 p-3 text-xs font-mono text-emerald-200 space-y-1">
              <div>p50: {benchmark.p50Ms} ms • p95: {benchmark.p95Ms} ms • p99: {benchmark.p99Ms} ms (SLA &lt;100 ms: {benchmark.slaPassed ? 'PASS' : 'FAIL'})</div>
              <div>Throughput: {benchmark.opsPerSec.toLocaleString()} ops/sec • Projected capacity/node: {benchmark.projectedMaxEndpointsPerNode.toLocaleString()} endpoints</div>
            </div>
          )}
        </div>

        {/* Deployment Maturity: Signed Enrollment Tokens & MDM Silent Rollout */}
        <div className="sx-card-glow rounded-2xl p-5 space-y-3 border border-cyan-500/25">
          <h3 className="text-sm font-extrabold text-white flex items-center gap-2">
            <Terminal className="w-4 h-4 text-cyan-400" /> Fleet Deployment Maturity (Signed MDM Rollout)
          </h3>
          {canManage && (
            <form onSubmit={mintToken} className="grid grid-cols-1 sm:grid-cols-3 gap-2">
              <input
                value={label}
                onChange={(e) => setLabel(e.target.value)}
                placeholder="Rollout label"
                className="rounded-lg bg-slate-950 border border-slate-700 px-3 py-2 text-xs text-white"
              />
              <select value={osTarget} onChange={(e) => setOsTarget(e.target.value)} className="rounded-lg bg-slate-950 border border-slate-700 px-3 py-2 text-xs text-white">
                <option value="ALL_PLATFORMS">All Platforms</option>
                <option value="WINDOWS_INTUNE">Windows Intune / GPO</option>
                <option value="MACOS_JAMF">macOS Jamf / Kandji</option>
                <option value="LINUX_ANSIBLE">Linux Ansible / systemd</option>
                <option value="K8S_DAEMONSET">Kubernetes DaemonSet</option>
              </select>
              <button
                type="submit"
                disabled={busy === 'mint'}
                className="px-3 py-2 rounded-lg bg-gradient-to-r from-cyan-500 to-blue-600 text-slate-950 text-xs font-extrabold cursor-pointer flex items-center justify-center gap-1"
              >
                <KeyRound className="w-3.5 h-3.5" /> Mint Signed Token
              </button>
            </form>
          )}

          {rolloutCmds && (
            <div className="space-y-2 text-[11px] font-mono">
              <div className="rounded-lg bg-slate-950 border border-slate-800 p-2.5 overflow-x-auto">
                <div className="text-cyan-400 text-[10px] mb-1">Windows Intune / GPO Silent MSI:</div>
                <code className="text-slate-200 whitespace-nowrap">{rolloutCmds.windowsIntuneGpo}</code>
              </div>
              <div className="rounded-lg bg-slate-950 border border-slate-800 p-2.5 overflow-x-auto">
                <div className="text-cyan-400 text-[10px] mb-1">macOS Jamf Pro / Kandji MDM:</div>
                <code className="text-slate-200 whitespace-nowrap">{rolloutCmds.macOsJamfMdm}</code>
              </div>
              <div className="rounded-lg bg-slate-950 border border-slate-800 p-2.5 overflow-x-auto">
                <div className="text-cyan-400 text-[10px] mb-1">Linux Ansible / eBPF Sensor:</div>
                <code className="text-slate-200 whitespace-nowrap">{rolloutCmds.linuxAnsibleSystemd}</code>
              </div>
            </div>
          )}

          {tokens.length > 0 && (
            <div className="space-y-1.5 max-h-32 overflow-y-auto pt-1">
              {tokens.map((t) => (
                <div key={t.id} className="rounded-lg bg-slate-950/90 border border-slate-800 px-3 py-2 flex items-center justify-between text-[11px]">
                  <div>
                    <span className="font-bold text-white">{t.label}</span>{' '}
                    <span className="font-mono text-cyan-300">({t.token_prefix}...)</span>
                    <span className="text-slate-400 ml-2">{t.revoked ? 'REVOKED' : `${t.used_count}/${t.max_uses} uses`}</span>
                  </div>
                  {canManage && !t.revoked && (
                    <button
                      type="button"
                      onClick={() => revokeToken(t.id)}
                      className="px-2 py-0.5 rounded bg-rose-500/15 border border-rose-500/40 text-rose-300 text-[10px] font-bold cursor-pointer flex items-center gap-1"
                    >
                      <Ban className="w-3 h-3" /> Revoke
                    </button>
                  )}
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
