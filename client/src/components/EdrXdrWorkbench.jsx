import React, { useEffect, useState } from 'react';
import {
  ShieldAlert,
  ShieldCheck,
  Bug,
  Activity,
  Lock,
  Search,
  Network,
  RotateCcw,
  Trash2,
  Zap,
  CheckCircle2,
  AlertTriangle,
} from 'lucide-react';
import { apiFetch } from '../lib/api.js';
import { useAuth } from '../context/AuthContext.jsx';

export default function EdrXdrWorkbench({ onDevicesChanged }) {
  const { user } = useAuth();
  const isStaff = ['SUPER_ADMIN', 'OWNER', 'SECURITY_ADMIN', 'ANALYST'].includes(user?.role);
  const canContain = ['SUPER_ADMIN', 'OWNER', 'SECURITY_ADMIN'].includes(user?.role);

  const [tab, setTab] = useState('malware');
  const [data, setData] = useState(null);
  const [msg, setMsg] = useState('');
  const [busy, setBusy] = useState('');

  // Malware scan form
  const [scanForm, setScanForm] = useState({
    hostname: 'FIN-WS-042',
    fileName: 'vendor_update.ps1',
    filePath: 'C:\\Users\\Finance\\Downloads\\vendor_update.ps1',
    content: 'powershell.exe -EncodedCommand AmsiScanBuffer Invoke-Expression FromBase64String',
    signatureStatus: 'UNSIGNED',
  });
  const [scanResult, setScanResult] = useState(null);

  // Behavioral analysis form
  const [behForm, setBehForm] = useState({
    hostname: 'FIN-WS-042',
    parentProcess: 'excel.exe',
    processName: 'procdump.exe',
    commandLine: 'procdump.exe -ma lsass.exe C:\\Temp\\lsass.dmp',
    memoryFlags: ['LSASS_READ_VM'],
  });
  const [behResult, setBehResult] = useState(null);

  // Ransomware test
  const [rwResult, setRwResult] = useState(null);

  // Isolation form
  const [isoMode, setIsoMode] = useState('SELECTIVE_CONTAINMENT');
  const [isoCidr, setIsoCidr] = useState('10.255.0.0/24');
  const [isoMins, setIsoMins] = useState(120);

  // Threat hunting
  const [huntQuery, setHuntQuery] = useState('');
  const [huntMitre, setHuntMitre] = useState('');
  const [huntRes, setHuntRes] = useState(null);
  const [iocText, setIocText] = useState('9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08\n185.220.101.42\npowershell.exe');
  const [iocRes, setIocRes] = useState(null);

  const load = async () => {
    if (!isStaff) return;
    const res = await apiFetch('/api/xdr/overview').catch(() => null);
    if (res) setData(res);
  };

  useEffect(() => {
    load();
  }, [isStaff]);

  if (!isStaff) return null;

  const runMalwareScan = async (e) => {
    e.preventDefault();
    setBusy('scan');
    setMsg('');
    try {
      const res = await apiFetch('/api/xdr/malware/scan', {
        method: 'POST',
        body: JSON.stringify(scanForm),
      });
      setScanResult(res);
      setMsg(`Scan verdict: ${res.verdict} (${res.threatFamily} • Entropy ${res.entropy} bits/byte)`);
      await load();
      onDevicesChanged?.();
    } catch (err) {
      setMsg(err.message);
    } finally {
      setBusy('');
    }
  };

  const handleQuarantineAction = async (id, action) => {
    setBusy(id);
    setMsg('');
    try {
      await apiFetch(`/api/xdr/quarantine/${id}/action`, {
        method: 'POST',
        body: JSON.stringify({ action }),
      });
      setMsg(`Quarantine item ${action === 'PURGE' ? 'permanently purged' : 'restored with audit trail'}.`);
      await load();
    } catch (err) {
      setMsg(err.message);
    } finally {
      setBusy('');
    }
  };

  const runBehavior = async (preset = null) => {
    setBusy('beh');
    setMsg('');
    const payload = preset || behForm;
    if (preset) setBehForm(preset);
    try {
      const res = await apiFetch('/api/xdr/behavior/analyze', {
        method: 'POST',
        body: JSON.stringify(payload),
      });
      setBehResult(res);
      setMsg(`Behavioral Engine: Risk ${res.riskScore}/100 (${res.severity}) • Response: ${res.responseAction}`);
      await load();
      onDevicesChanged?.();
    } catch (err) {
      setMsg(err.message);
    } finally {
      setBusy('');
    }
  };

  const simulateRansomwareBurst = async () => {
    setBusy('rw');
    setMsg('');
    try {
      const res = await apiFetch('/api/xdr/ransomware/evaluate', {
        method: 'POST',
        body: JSON.stringify({
          hostname: data?.devices?.[0]?.hostname || 'FIN-WS-042',
          processName: 'akira_enc.exe',
          pid: 9314,
          canaryTouched: true,
          vssTamperAttempted: true,
          entropyScore: 7.93,
          filesModifiedPerSec: 18,
          affectedFiles: [
            'C:\\Finance\\Q4_Board_Ledger.xlsx.akira',
            'C:\\Finance\\Payroll_Master_2026.csv.akira',
            'C:\\Finance\\Treasury_Mandates.pdf.akira',
          ],
        }),
      });
      setRwResult(res);
      setMsg(`Ransomware Guard contained PID 9314 in <1s — Pre-write snapshot preserved for one-click rollback!`);
      await load();
      onDevicesChanged?.();
    } catch (err) {
      setMsg(err.message);
    } finally {
      setBusy('');
    }
  };

  const executeRollback = async (snapshotId) => {
    setBusy(snapshotId);
    setMsg('');
    try {
      const res = await apiFetch(`/api/xdr/ransomware/rollback/${snapshotId}`, { method: 'POST' });
      setMsg(`Safe Rollback Verified: Restored ${res.restoredFiles.length} clean files (Ed25519 Sig: ${res.signedReceipt.signaturePrefix}...)`);
      await load();
    } catch (err) {
      setMsg(err.message);
    } finally {
      setBusy('');
    }
  };

  const applyIsolation = async (deviceId, modeOverride = null) => {
    setBusy(deviceId);
    setMsg('');
    const chosenMode = modeOverride || isoMode;
    try {
      const res = await apiFetch(`/api/xdr/isolation/${deviceId}`, {
        method: 'POST',
        body: JSON.stringify({
          mode: chosenMode,
          allowlistCidrs: isoCidr.split(',').map((s) => s.trim()).filter(Boolean),
          durationMinutes: Number(isoMins || 120),
          reason: `SOC Operator applied ${chosenMode}`,
        }),
      });
      setMsg(
        `Isolation ${res.mode} applied on ${res.device.hostname} via ${res.enforcementDriver} • Frozen AI Agents: ${res.frozenAgents} • Ed25519: ${res.signedCommand.signaturePrefix}...`
      );
      await load();
      onDevicesChanged?.();
    } catch (err) {
      setMsg(err.message);
    } finally {
      setBusy('');
    }
  };

  const runHunt = async (packId = null) => {
    setBusy('hunt');
    setMsg('');
    try {
      const res = await apiFetch('/api/xdr/hunt/query', {
        method: 'POST',
        body: JSON.stringify(packId ? { packId } : { query: huntQuery, mitre: huntMitre }),
      });
      setHuntRes(res);
      setMsg(`Threat Hunt complete: ${res.totalHits} matching artifact(s) across ${res.uniqueHosts.length} host(s).`);
    } catch (err) {
      setMsg(err.message);
    } finally {
      setBusy('');
    }
  };

  const runIocSweep = async () => {
    setBusy('ioc');
    setMsg('');
    try {
      const res = await apiFetch('/api/xdr/hunt/ioc-sweep', {
        method: 'POST',
        body: JSON.stringify({ iocs: iocText }),
      });
      setIocRes(res);
      setMsg(`Bulk IOC Sweep: ${res.matchedCount}/${res.sweptCount} IOCs matched across ${res.affectedHosts.length} host(s).`);
    } catch (err) {
      setMsg(err.message);
    } finally {
      setBusy('');
    }
  };

  const containIncident = async (incidentId) => {
    setBusy(incidentId);
    setMsg('');
    try {
      const res = await apiFetch(`/api/xdr/incidents/${incidentId}/contain`, { method: 'POST' });
      setMsg(
        `Coordinated XDR Containment complete: Isolated ${res.receipt.isolatedHosts.length} host(s), sandboxed ${res.receipt.suspendedAgents.length} AI agent(s) (Ed25519: ${res.receipt.signaturePrefix}...).`
      );
      await load();
      onDevicesChanged?.();
    } catch (err) {
      setMsg(err.message);
    } finally {
      setBusy('');
    }
  };

  const s = data?.summary || {};

  return (
    <div className="sx-card-glow rounded-2xl p-5 space-y-5 border border-cyan-500/30">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-base font-extrabold text-white flex items-center gap-2">
            <ShieldAlert className="w-5 h-5 text-cyan-400" />
            Deep EDR / XDR Protection &amp; Threat Hunting Suite
          </h2>
          <p className="text-xs text-slate-400 mt-0.5">
            Pre-Execution YARA Malware Prevention • MITRE Behavioral Detection • Ransomware Canary &amp; Rollback • Multi-Mode Isolation • Threat Hunting &amp; XDR Correlation
          </p>
        </div>
        <div className="flex flex-wrap gap-2 text-[11px] font-mono">
          <span className="px-2.5 py-1 rounded-lg bg-cyan-500/10 border border-cyan-500/30 text-cyan-300">
            YARA Rules: {s.yaraRulesLoaded || 6}
          </span>
          <span className="px-2.5 py-1 rounded-lg bg-amber-500/10 border border-amber-500/30 text-amber-300">
            Canaries Armed: {s.canaryFilesArmed || 0}
          </span>
          <span className="px-2.5 py-1 rounded-lg bg-rose-500/10 border border-rose-500/30 text-rose-300">
            Quarantined: {s.quarantinedCount || 0}
          </span>
          <span className="px-2.5 py-1 rounded-lg bg-purple-500/10 border border-purple-500/30 text-purple-300">
            XDR Open: {s.openXdrIncidents || 0}
          </span>
        </div>
      </div>

      {/* Sub-navigation */}
      <div className="flex flex-wrap gap-2 border-b border-slate-800 pb-3">
        {[
          { id: 'malware', label: 'Malware Prevention & Vault', icon: Bug },
          { id: 'behavior', label: 'Behavioral & Ransomware Guard', icon: Activity },
          { id: 'isolation', label: 'Granular Endpoint Isolation', icon: Lock },
          { id: 'xdr', label: 'Threat Hunting & XDR Correlation', icon: Network },
        ].map((item) => (
          <button
            key={item.id}
            type="button"
            onClick={() => setTab(item.id)}
            className={`px-3.5 py-2 rounded-xl text-xs font-bold flex items-center gap-1.5 cursor-pointer transition ${
              tab === item.id
                ? 'bg-cyan-500/20 text-cyan-300 border border-cyan-400/50'
                : 'bg-slate-900/80 text-slate-400 hover:text-white border border-slate-800'
            }`}
          >
            <item.icon className="w-3.5 h-3.5" />
            {item.label}
          </button>
        ))}
      </div>

      {msg && (
        <div className="rounded-xl bg-cyan-500/10 border border-cyan-500/35 px-3.5 py-2.5 text-xs text-cyan-200 flex items-center gap-2">
          <CheckCircle2 className="w-4 h-4 text-cyan-400 shrink-0" />
          <span>{msg}</span>
        </div>
      )}

      {/* TAB 1: Malware Prevention & Quarantine Vault */}
      {tab === 'malware' && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          <form onSubmit={runMalwareScan} className="rounded-xl bg-slate-950/80 border border-slate-800 p-4 space-y-3">
            <div className="text-xs font-bold text-white">Pre-Execution Artifact Scanner (YARA + SHA-256 + Shannon Entropy)</div>
            <div className="grid grid-cols-2 gap-2">
              <input
                value={scanForm.hostname}
                onChange={(e) => setScanForm({ ...scanForm, hostname: e.target.value })}
                placeholder="Hostname"
                className="rounded-lg bg-slate-900 border border-slate-700 px-3 py-2 text-xs text-white"
              />
              <select
                value={scanForm.signatureStatus}
                onChange={(e) => setScanForm({ ...scanForm, signatureStatus: e.target.value })}
                className="rounded-lg bg-slate-900 border border-slate-700 px-3 py-2 text-xs text-white"
              >
                <option value="UNSIGNED">UNSIGNED Binary</option>
                <option value="REVOKED_CERT">REVOKED Certificate</option>
                <option value="SIGNED_TRUSTED">SIGNED Trusted</option>
              </select>
            </div>
            <input
              value={scanForm.fileName}
              onChange={(e) => setScanForm({ ...scanForm, fileName: e.target.value })}
              placeholder="Artifact filename"
              className="w-full rounded-lg bg-slate-900 border border-slate-700 px-3 py-2 text-xs text-white"
            />
            <textarea
              rows={3}
              value={scanForm.content}
              onChange={(e) => setScanForm({ ...scanForm, content: e.target.value })}
              placeholder="Paste script/payload sample or EICAR string..."
              className="w-full rounded-lg bg-slate-900 border border-slate-700 px-3 py-2 text-xs font-mono text-cyan-200"
            />
            <div className="flex flex-wrap gap-2">
              <button
                type="submit"
                disabled={busy === 'scan'}
                className="px-4 py-2 rounded-lg bg-gradient-to-r from-cyan-500 to-blue-600 text-slate-950 text-xs font-extrabold cursor-pointer"
              >
                {busy === 'scan' ? 'Scanning...' : 'Scan & Enforce Pre-Execution'}
              </button>
              <button
                type="button"
                onClick={() =>
                  setScanForm({
                    hostname: 'FIN-WS-042',
                    fileName: 'eicar_drop.com',
                    filePath: 'C:\\Temp\\eicar_drop.com',
                    content: 'X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*',
                    signatureStatus: 'UNSIGNED',
                  })
                }
                className="px-3 py-2 rounded-lg bg-slate-900 border border-slate-700 text-[11px] text-slate-300 cursor-pointer"
              >
                Load EICAR Sample
              </button>
              <button
                type="button"
                onClick={() =>
                  setScanForm({
                    hostname: 'FIN-WS-042',
                    fileName: 'signed_updater.exe',
                    filePath: 'C:\\Program Files\\CorpApp\\signed_updater.exe',
                    content: 'Standard verified application manifest version 2.1.0',
                    signatureStatus: 'SIGNED_TRUSTED',
                  })
                }
                className="px-3 py-2 rounded-lg bg-slate-900 border border-slate-700 text-[11px] text-slate-300 cursor-pointer"
              >
                Load Clean Binary
              </button>
            </div>
            {scanResult && (
              <div className={`rounded-lg p-3 text-xs border ${scanResult.verdict === 'BLOCKED_QUARANTINED' ? 'bg-rose-500/10 border-rose-500/40 text-rose-200' : 'bg-emerald-500/10 border-emerald-500/40 text-emerald-200'}`}>
                <div className="font-bold">{scanResult.verdict} — {scanResult.threatFamily}</div>
                <div className="font-mono text-[11px] opacity-90 mt-1">
                  SHA-256: {scanResult.sha256.slice(0, 24)}... • Entropy: {scanResult.entropy} bits/byte • MITRE: {scanResult.mitreId || 'None'}
                </div>
              </div>
            )}
          </form>

          <div className="rounded-xl bg-slate-950/80 border border-slate-800 p-4 space-y-3">
            <div className="text-xs font-bold text-white">Quarantine Vault ({data?.quarantine?.length || 0} items)</div>
            <div className="space-y-2 max-h-72 overflow-y-auto pr-1">
              {(data?.quarantine || []).map((q) => (
                <div key={q.id} className="rounded-lg bg-slate-900/90 border border-slate-800 p-3 text-xs flex items-start justify-between gap-2">
                  <div className="min-w-0">
                    <div className="font-bold text-white truncate">{q.file_name} <span className="text-cyan-400 font-mono text-[10px]">({q.hostname})</span></div>
                    <div className="text-[11px] text-rose-300">{q.threat_family} • {q.mitre_id}</div>
                    <div className="text-[10px] font-mono text-slate-400 truncate">SHA256: {q.sha256} • Status: {q.status}</div>
                  </div>
                  {canContain && q.status === 'QUARANTINED' && (
                    <div className="flex gap-1.5 shrink-0">
                      <button
                        type="button"
                        disabled={busy === q.id}
                        onClick={() => handleQuarantineAction(q.id, 'RESTORE')}
                        className="px-2 py-1 rounded bg-amber-500/15 border border-amber-500/40 text-amber-300 text-[10px] font-bold cursor-pointer flex items-center gap-1"
                      >
                        <RotateCcw className="w-3 h-3" /> Restore
                      </button>
                      <button
                        type="button"
                        disabled={busy === q.id}
                        onClick={() => handleQuarantineAction(q.id, 'PURGE')}
                        className="px-2 py-1 rounded bg-rose-500/15 border border-rose-500/40 text-rose-300 text-[10px] font-bold cursor-pointer flex items-center gap-1"
                      >
                        <Trash2 className="w-3 h-3" /> Purge
                      </button>
                    </div>
                  )}
                </div>
              ))}
            </div>
          </div>
        </div>
      )}

      {/* TAB 2: Behavioral Detection & Ransomware Protection */}
      {tab === 'behavior' && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          <div className="rounded-xl bg-slate-950/80 border border-slate-800 p-4 space-y-3">
            <div className="text-xs font-bold text-white">Behavioral MITRE ATT&amp;CK Process-Tree Analyzer</div>
            <div className="flex flex-wrap gap-2">
              <button
                type="button"
                onClick={() => runBehavior({
                  hostname: 'FIN-WS-042',
                  parentProcess: 'cmd.exe',
                  processName: 'procdump.exe',
                  commandLine: 'procdump.exe -ma lsass.exe C:\\Temp\\dump.dmp',
                  memoryFlags: ['LSASS_READ_VM'],
                })}
                className="px-3 py-1.5 rounded-lg bg-rose-500/15 border border-rose-500/40 text-rose-200 text-[11px] font-bold cursor-pointer"
              >
                Test LSASS Dump (T1003.001)
              </button>
              <button
                type="button"
                onClick={() => runBehavior({
                  hostname: 'FIN-WS-042',
                  parentProcess: 'winword.exe',
                  processName: 'powershell.exe',
                  commandLine: 'powershell.exe -W Hidden -Enc SQBFAFgA',
                  memoryFlags: ['RWX_UNBACKED_SHELLCODE'],
                })}
                className="px-3 py-1.5 rounded-lg bg-amber-500/15 border border-amber-500/40 text-amber-200 text-[11px] font-bold cursor-pointer"
              >
                Test Process Hollowing (T1055)
              </button>
              <button
                type="button"
                onClick={() => runBehavior({
                  hostname: 'FIN-WS-042',
                  parentProcess: 'services.exe',
                  processName: 'wevtutil.exe',
                  commandLine: 'wevtutil cl Security && sc stop sentinalx',
                  memoryFlags: [],
                })}
                className="px-3 py-1.5 rounded-lg bg-purple-500/15 border border-purple-500/40 text-purple-200 text-[11px] font-bold cursor-pointer"
              >
                Test Defense Tamper (T1562)
              </button>
            </div>
            {behResult && (
              <div className="rounded-lg bg-slate-900 border border-slate-700 p-3 text-xs space-y-1.5">
                <div className="flex justify-between">
                  <span className="font-mono text-cyan-300">{behResult.processTree}</span>
                  <span className="font-bold text-rose-400">Risk {behResult.riskScore}/100 ({behResult.severity})</span>
                </div>
                <div className="text-[11px] text-slate-300">Automated Action: <strong className="text-emerald-400">{behResult.responseAction}</strong></div>
                <div className="flex flex-wrap gap-1.5">
                  {(behResult.matchedRules || []).map((r) => (
                    <span key={r.id} className="px-2 py-0.5 rounded bg-rose-500/15 text-rose-200 font-mono text-[10px]">
                      {r.mitreId} · {r.name}
                    </span>
                  ))}
                </div>
              </div>
            )}
          </div>

          <div className="rounded-xl bg-slate-950/80 border border-slate-800 p-4 space-y-3">
            <div className="flex items-center justify-between gap-2">
              <div className="text-xs font-bold text-white">Ransomware Canary Shield &amp; Pre-Write Rollback</div>
              <button
                type="button"
                disabled={busy === 'rw'}
                onClick={simulateRansomwareBurst}
                className="px-3 py-1.5 rounded-lg bg-gradient-to-r from-rose-500 to-amber-500 text-slate-950 text-[11px] font-extrabold cursor-pointer flex items-center gap-1"
              >
                <Zap className="w-3 h-3" /> {busy === 'rw' ? 'Containing...' : 'Simulate Ransomware + VSS Burst'}
              </button>
            </div>
            {rwResult && (
              <div className="rounded-lg bg-emerald-500/10 border border-emerald-500/40 p-2.5 text-[11px] text-emerald-200">
                Action: <strong>{rwResult.actionTaken}</strong> • Signals: {rwResult.triggeredSignals.join(', ')}
              </div>
            )}
            <div className="space-y-2 max-h-56 overflow-y-auto">
              {(data?.snapshots || []).length === 0 ? (
                <div className="text-xs text-slate-400 py-4 text-center">
                  No ransomware incidents triggered yet. {s.canaryFilesArmed || 0} hidden decoy canaries &amp; VSS shadow shields are actively armed.
                </div>
              ) : (
                (data?.snapshots || []).map((snap) => (
                  <div key={snap.id} className="rounded-lg bg-slate-900 border border-slate-800 p-3 text-xs flex items-center justify-between gap-2">
                    <div>
                      <div className="font-bold text-white">
                        {snap.incident_ref} · {snap.hostname} <span className="text-rose-400 font-mono text-[10px]">({snap.process_name})</span>
                      </div>
                      <div className="text-[11px] text-slate-400">
                        Entropy {snap.entropy_score} • {snap.files_protected?.length || 0} pre-write files • Status: <span className="text-cyan-300">{snap.status}</span>
                      </div>
                    </div>
                    {canContain && snap.status === 'CONTAINED_RECOVERABLE' && (
                      <button
                        type="button"
                        disabled={busy === snap.id}
                        onClick={() => executeRollback(snap.id)}
                        className="px-3 py-1.5 rounded-lg bg-emerald-500/20 border border-emerald-400/50 text-emerald-200 text-[11px] font-bold cursor-pointer shrink-0"
                      >
                        One-Click Rollback
                      </button>
                    )}
                  </div>
                ))
              )}
            </div>
          </div>
        </div>
      )}

      {/* TAB 3: Granular Multi-Mode Endpoint Isolation */}
      {tab === 'isolation' && (
        <div className="space-y-3">
          <div className="grid grid-cols-1 md:grid-cols-3 gap-3 rounded-xl bg-slate-950/80 border border-slate-800 p-3.5 text-xs">
            <label className="space-y-1">
              <span className="text-slate-400 text-[11px]">Containment Mode</span>
              <select value={isoMode} onChange={(e) => setIsoMode(e.target.value)} className="w-full rounded-lg bg-slate-900 border border-slate-700 px-3 py-2 text-white">
                <option value="FULL_ISOLATION">FULL_ISOLATION (mTLS Control-Plane Only)</option>
                <option value="SELECTIVE_CONTAINMENT">SELECTIVE_CONTAINMENT (Block Lateral SMB/RDP, Allow SOC)</option>
                <option value="AGENT_FREEZE_ONLY">AGENT_FREEZE_ONLY (Freeze AI Agents, Keep Human Working)</option>
              </select>
            </label>
            <label className="space-y-1">
              <span className="text-slate-400 text-[11px]">SOC Management Allowlist CIDRs</span>
              <input value={isoCidr} onChange={(e) => setIsoCidr(e.target.value)} className="w-full rounded-lg bg-slate-900 border border-slate-700 px-3 py-2 text-white font-mono" />
            </label>
            <label className="space-y-1">
              <span className="text-slate-400 text-[11px]">Auto-Release Lease (minutes)</span>
              <input type="number" min={5} max={10080} value={isoMins} onChange={(e) => setIsoMins(e.target.value)} className="w-full rounded-lg bg-slate-900 border border-slate-700 px-3 py-2 text-white font-mono" />
            </label>
          </div>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
            {(data?.devices || []).map((d) => (
              <div key={d.id} className="rounded-xl bg-slate-950/80 border border-slate-800 p-3.5 flex items-center justify-between gap-2 text-xs">
                <div>
                  <div className="font-bold text-white">{d.hostname} <span className="text-slate-400 font-normal">({d.os_type})</span></div>
                  <div className="text-[11px] font-mono text-cyan-300 mt-0.5">
                    Mode: {d.isolation_mode || (d.isolated ? 'FULL_ISOLATION' : 'NONE')} • Trust: {d.trust_score}/100
                  </div>
                </div>
                {canContain && (
                  <div className="flex gap-1.5">
                    <button
                      type="button"
                      disabled={busy === d.id}
                      onClick={() => applyIsolation(d.id)}
                      className="px-2.5 py-1.5 rounded-lg bg-rose-500/20 border border-rose-500/40 text-rose-200 text-[11px] font-bold cursor-pointer"
                    >
                      Apply Mode
                    </button>
                    {(d.isolated === 1 || (d.isolation_mode && d.isolation_mode !== 'NONE')) && (
                      <button
                        type="button"
                        disabled={busy === d.id}
                        onClick={() => applyIsolation(d.id, 'NONE')}
                        className="px-2.5 py-1.5 rounded-lg bg-emerald-500/20 border border-emerald-500/40 text-emerald-200 text-[11px] font-bold cursor-pointer"
                      >
                        Release
                      </button>
                    )}
                  </div>
                )}
              </div>
            ))}
          </div>
        </div>
      )}

      {/* TAB 4: Threat Hunting & Cross-Domain XDR Correlation */}
      {tab === 'xdr' && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          <div className="rounded-xl bg-slate-950/80 border border-slate-800 p-4 space-y-3">
            <div className="text-xs font-bold text-white flex items-center gap-1.5">
              <Search className="w-4 h-4 text-cyan-400" /> Interactive Threat Hunting &amp; Bulk IOC Sweeper
            </div>
            <div className="flex flex-wrap gap-1.5">
              {(data?.huntPacks || []).map((p) => (
                <button
                  key={p.id}
                  type="button"
                  onClick={() => runHunt(p.id)}
                  className="px-2.5 py-1 rounded-lg bg-slate-900 hover:bg-cyan-500/15 border border-slate-700 hover:border-cyan-400/50 text-[11px] text-slate-200 cursor-pointer"
                >
                  {p.name}
                </button>
              ))}
            </div>
            <div className="flex gap-2">
              <input
                value={huntQuery}
                onChange={(e) => setHuntQuery(e.target.value)}
                placeholder="Search process, hash, IP, user, host..."
                className="flex-1 rounded-lg bg-slate-900 border border-slate-700 px-3 py-2 text-xs text-white"
              />
              <input
                value={huntMitre}
                onChange={(e) => setHuntMitre(e.target.value)}
                placeholder="MITRE (e.g. T1059)"
                className="w-32 rounded-lg bg-slate-900 border border-slate-700 px-3 py-2 text-xs font-mono text-white"
              />
              <button
                type="button"
                onClick={() => runHunt(null)}
                className="px-3.5 py-2 rounded-lg bg-cyan-500 text-slate-950 text-xs font-extrabold cursor-pointer"
              >
                Hunt
              </button>
            </div>
            {huntRes && (
              <div className="space-y-1.5 max-h-44 overflow-y-auto">
                <div className="text-[11px] text-cyan-300 font-mono">
                  {huntRes.totalHits} hit(s) • Hosts: {huntRes.uniqueHosts.join(', ') || 'None'}
                </div>
                {huntRes.results.slice(0, 8).map((r) => (
                  <div key={`${r.source}-${r.id}`} className="rounded bg-slate-900/90 border border-slate-800 px-2.5 py-1.5 text-[11px]">
                    <span className="font-mono text-amber-300">[{r.source}]</span> <strong className="text-white">{r.hostname}</strong> · {r.mitreId} — <span className="text-slate-300">{r.summary}</span>
                  </div>
                ))}
              </div>
            )}
            <div className="pt-2 border-t border-slate-800 space-y-2">
              <div className="text-[11px] font-bold text-slate-300">Bulk Fleet IOC Sweeper (SHA-256, IP, Domain, Process)</div>
              <textarea
                rows={2}
                value={iocText}
                onChange={(e) => setIocText(e.target.value)}
                className="w-full rounded-lg bg-slate-900 border border-slate-700 px-2.5 py-1.5 text-[11px] font-mono text-cyan-200"
              />
              <button
                type="button"
                onClick={runIocSweep}
                className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-cyan-500/40 text-cyan-300 text-[11px] font-bold cursor-pointer"
              >
                Sweep Fleet for IOCs
              </button>
              {iocRes && (
                <div className="text-[11px] text-emerald-300 font-mono">
                  Matched {iocRes.matchedCount}/{iocRes.sweptCount} IOCs • Hit hosts: {iocRes.affectedHosts.join(', ') || 'None'}
                </div>
              )}
            </div>
          </div>

          <div className="rounded-xl bg-slate-950/80 border border-slate-800 p-4 space-y-3">
            <div className="text-xs font-bold text-white flex items-center gap-1.5">
              <AlertTriangle className="w-4 h-4 text-rose-400" /> Correlated Cross-Domain XDR Incidents
            </div>
            <div className="space-y-2.5 max-h-80 overflow-y-auto">
              {(data?.incidents || []).map((inc) => (
                <div key={inc.id} className="rounded-xl bg-slate-900/90 border border-slate-800 p-3 space-y-2 text-xs">
                  <div className="flex items-start justify-between gap-2">
                    <div>
                      <div className="font-bold text-white">{inc.title}</div>
                      <div className="text-[11px] text-slate-400 mt-0.5">{inc.summary}</div>
                    </div>
                    <span className={`px-2 py-0.5 rounded font-mono text-[10px] font-bold shrink-0 ${inc.status === 'CONTAINED' ? 'bg-emerald-500/15 text-emerald-300' : 'bg-rose-500/15 text-rose-300'}`}>
                      {inc.status} · {inc.risk_score}/100
                    </span>
                  </div>
                  <div className="flex flex-wrap gap-1.5 text-[10px] font-mono">
                    {(inc.domains || []).map((dom) => (
                      <span key={dom} className="px-2 py-0.5 rounded bg-cyan-500/10 border border-cyan-500/30 text-cyan-300">{dom}</span>
                    ))}
                    {(inc.mitreChain || []).map((m) => (
                      <span key={m} className="px-2 py-0.5 rounded bg-amber-500/10 border border-amber-500/30 text-amber-300">{m}</span>
                    ))}
                  </div>
                  {canContain && inc.status !== 'CONTAINED' && (
                    <button
                      type="button"
                      disabled={busy === inc.id}
                      onClick={() => containIncident(inc.id)}
                      className="w-full py-1.5 rounded-lg bg-gradient-to-r from-rose-500 to-orange-500 text-slate-950 font-extrabold text-[11px] cursor-pointer"
                    >
                      {busy === inc.id ? 'Executing Containment...' : 'Execute Coordinated XDR Containment (Isolate Hosts + Freeze Agents)'}
                    </button>
                  )}
                  {inc.containmentReceipt && (
                    <div className="text-[10px] font-mono text-emerald-300">
                      Contained by {inc.containmentReceipt.executedBy} • Ed25519: {inc.containmentReceipt.signaturePrefix}...
                    </div>
                  )}
                </div>
              ))}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
