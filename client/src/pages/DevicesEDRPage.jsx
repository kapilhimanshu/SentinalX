import React, { useEffect, useState } from 'react';
import {
  Laptop,
  Smartphone,
  Server,
  ShieldAlert,
  ShieldCheck,
  HardDrive,
  Usb,
  Flame,
  Wrench,
  Plus,
  CheckCircle2,
} from 'lucide-react';
import { apiFetch } from '../lib/api.js';
import EdrXdrWorkbench from '../components/EdrXdrWorkbench.jsx';

export default function DevicesEDRPage() {
  const [devices, setDevices] = useState([]);
  const [showEnroll, setShowEnroll] = useState(false);
  const [showBridge, setShowBridge] = useState(false);
  const [bridgeMsg, setBridgeMsg] = useState('');
  const [form, setForm] = useState({ hostname: '', osType: 'macOS', osVersion: '15.3', ownerEmail: '' });
  const [busyId, setBusyId] = useState(null);

  const load = async () => {
    const res = await apiFetch('/api/devices');
    setDevices(res.devices || []);
  };

  useEffect(() => {
    load();
  }, []);

  const toggleIsolate = async (dev) => {
    setBusyId(dev.id);
    try {
      await apiFetch(`/api/devices/${dev.id}/isolate`, {
        method: 'POST',
        body: JSON.stringify({ isolated: !dev.isolated }),
      });
      await load();
    } finally {
      setBusyId(null);
    }
  };

  const updateControls = async (dev, patch) => {
    setBusyId(dev.id);
    try {
      await apiFetch(`/api/devices/${dev.id}/controls`, {
        method: 'PATCH',
        body: JSON.stringify(patch),
      });
      await load();
    } finally {
      setBusyId(null);
    }
  };

  const enrollDevice = async (e) => {
    e.preventDefault();
    await apiFetch('/api/devices/enroll', {
      method: 'POST',
      body: JSON.stringify(form),
    });
    setShowEnroll(false);
    setForm({ hostname: '', osType: 'macOS', osVersion: '15.3', ownerEmail: '' });
    await load();
  };

  const simulateLiveOsTelemetry = async () => {
    setBridgeMsg('');
    const res = await apiFetch('/api/devices/telemetry', {
      method: 'POST',
      body: JSON.stringify({
        source: 'MS_DEFENDER_BRIDGE',
        hostname: 'FIN-WS-042',
        osType: 'Windows',
        osVersion: '11 Enterprise 24H2',
        avStatus: 'ACTIVE',
        avEngine: 'Microsoft Defender 4.18.2602',
        diskEncrypted: true,
        firewallEnabled: true,
        pendingPatches: 1,
        criticalCves: 1,
        threatDetections: [
          { source: 'MS_DEFENDER', title: 'TrojanDownloader:PowerShell/MalAgent.A', process: 'powershell.exe', severity: 'HIGH' },
        ],
        discoveredAiProcesses: ['Local-Ollama-LLM-Runtime'],
      }),
    });
    setBridgeMsg(
      `Ingested real-format Defender telemetry for ${res.device.hostname} (Trust ${res.trustScore}/100) • Shadow AI discovered: ${res.discoveredAgents.length} • Alerts routed to User & Super Admin!`
    );
    await load();
  };

  const simulateNativeEbpfRansomware = async () => {
    setBridgeMsg('');
    const res = await apiFetch('/api/devices/agent/event', {
      method: 'POST',
      body: JSON.stringify({
        hostname: 'PROD-MCP-GATEWAY-01',
        osType: 'Linux',
        sensorLayer: 'RUST_RANSOMWARE_GUARD',
        eventType: 'RANSOMWARE_ENTROPY_BURST',
        severity: 'CRITICAL',
        actionTaken: 'KILLED_PID',
        processName: 'cryptolock-elf',
        pid: 8421,
        targetPath: '/var/data/finance/Q4_Ledger.xlsx.locked',
        entropyScore: 7.94,
        ruleName: 'SentinalX_Shannon_Entropy_Burst',
        summary: 'Blocked 6 rapid high-entropy writes (7.94 bits/byte >= 7.20) in 2.1s and terminated PID 8421.',
      }),
    });
    setBridgeMsg(
      `Native Rust/eBPF event ingested (${res.threatId}) — PID 8421 terminated; alert with mTLS isolation queued for admins.`
    );
    await load();
  };

  const osIcon = (os) => {
    if (os === 'iOS' || os === 'Android') return Smartphone;
    if (os === 'Linux') return Server;
    return Laptop;
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-extrabold text-white">Pillar 1: Device Protection (EDR / NGAV Foundation)</h1>
          <p className="text-xs sm:text-sm text-slate-400 mt-0.5">
            Antivirus/NGAV, ransomware defense, instant device isolation, firewall, USB & app control, DLP, full-disk encryption & CVE visibility across macOS, Windows, Linux, iOS & Android.
          </p>
        </div>
        <div className="flex flex-wrap gap-2">
          <button
            onClick={() => setShowBridge((v) => !v)}
            className="px-3.5 py-2 rounded-xl bg-slate-900 hover:bg-slate-800 border border-slate-700 text-cyan-300 font-bold text-xs cursor-pointer"
          >
            OS Sensor / Defender / Wazuh Bridge
          </button>
          <button
            onClick={() => setShowEnroll((v) => !v)}
            className="px-3.5 py-2 rounded-xl bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-bold text-xs flex items-center gap-1.5 cursor-pointer"
          >
            <Plus className="w-4 h-4" /> Enroll Endpoint / Handset
          </button>
        </div>
      </div>

      {showBridge && (
        <div className="sx-card-glow rounded-2xl p-5 space-y-3 text-xs">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <div className="font-bold text-white">OS Telemetry & Native Sensor Bridge (Windows Defender / macOS ESF / Linux eBPF)</div>
              <div className="text-slate-400 mt-0.5">
                Run <code className="text-cyan-300">endpoint-agent/sensor.js --watch</code> on any Windows, macOS, or Linux host to stream real AV status, BitLocker/FileVault encryption, Firewall state, Defender detections & local Shadow AI runtimes into <code className="text-cyan-300">POST /api/devices/telemetry</code>.
              </div>
            </div>
            <div className="flex flex-wrap gap-2">
              <button
                onClick={simulateLiveOsTelemetry}
                className="px-3 py-2 rounded-xl bg-amber-500/20 hover:bg-amber-500/30 text-amber-200 border border-amber-500/40 font-bold cursor-pointer"
              >
                Simulate Defender + Shadow AI
              </button>
              <button
                onClick={simulateNativeEbpfRansomware}
                className="px-3 py-2 rounded-xl bg-rose-500/20 hover:bg-rose-500/30 text-rose-200 border border-rose-500/40 font-bold cursor-pointer"
              >
                Simulate Native Ransomware Block
              </button>
            </div>
          </div>
          <pre className="rounded-xl bg-slate-950 border border-slate-800 p-3 font-mono text-[11px] text-cyan-200 overflow-x-auto">
{`# Lightweight Node.js OS posture sensor:
SENTINALX_API_URL=${window.location.origin} SENTINALX_TOKEN=<JWT> node endpoint-agent/sensor.js --watch

# Native Rust + eBPF LSM / macOS ESF daemon (see native-agent/README.md):
SENTINALX_API_URL=${window.location.origin} SENTINALX_MTLS_IDENTITY=/etc/sentinalx/certs/identity.pem sentinalx-agent`}
          </pre>
          {bridgeMsg && <div className="text-emerald-300 font-medium">{bridgeMsg}</div>}
        </div>
      )}

      {showEnroll && (
        <form onSubmit={enrollDevice} className="sx-card-glow rounded-2xl p-5 grid sm:grid-cols-4 gap-3 items-end">
          <div>
            <label className="text-xs text-slate-300 block mb-1">Hostname / Device Name</label>
            <input
              required
              value={form.hostname}
              onChange={(e) => setForm({ ...form, hostname: e.target.value })}
              placeholder="CEO-iPhone-16-Pro"
              className="w-full rounded-lg bg-slate-950 border border-slate-700 px-3 py-2 text-xs text-white"
            />
          </div>
          <div>
            <label className="text-xs text-slate-300 block mb-1">Platform / OS</label>
            <select
              value={form.osType}
              onChange={(e) => setForm({ ...form, osType: e.target.value })}
              className="w-full rounded-lg bg-slate-950 border border-slate-700 px-3 py-2 text-xs text-white"
            >
              <option>macOS</option>
              <option>Windows</option>
              <option>Linux</option>
              <option>iOS</option>
              <option>Android</option>
            </select>
          </div>
          <div>
            <label className="text-xs text-slate-300 block mb-1">Owner Email</label>
            <input
              value={form.ownerEmail}
              onChange={(e) => setForm({ ...form, ownerEmail: e.target.value })}
              placeholder="user@company.com"
              className="w-full rounded-lg bg-slate-950 border border-slate-700 px-3 py-2 text-xs text-white"
            />
          </div>
          <button type="submit" className="py-2 px-4 rounded-lg bg-emerald-500 text-slate-950 font-bold text-xs cursor-pointer">
            Deploy Sensor & Register
          </button>
        </form>
      )}

      <div className="grid md:grid-cols-2 gap-4">
        {devices.map((dev) => {
          const Icon = osIcon(dev.os_type);
          return (
            <div key={dev.id} className={`sx-card rounded-2xl p-5 space-y-4 ${dev.isolated ? 'border-rose-500/60' : ''}`}>
              <div className="flex items-start justify-between gap-3">
                <div className="flex items-center gap-3">
                  <div className={`w-10 h-10 rounded-xl flex items-center justify-center border ${
                    dev.isolated ? 'bg-rose-500/15 border-rose-500/40 text-rose-400' : 'bg-cyan-500/10 border-cyan-500/25 text-cyan-400'
                  }`}>
                    <Icon className="w-5 h-5" />
                  </div>
                  <div>
                    <div className="text-sm font-bold text-white flex items-center gap-2">
                      {dev.hostname}
                      <span className={`text-[10px] font-mono px-2 py-0.5 rounded-full ${
                        dev.isolated
                          ? 'bg-rose-500/20 text-rose-300'
                          : dev.status === 'PROTECTED'
                          ? 'bg-emerald-500/15 text-emerald-300'
                          : 'bg-amber-500/20 text-amber-300'
                      }`}>
                        {dev.status}
                      </span>
                    </div>
                    <div className="text-xs text-slate-400">
                      {dev.os_type} {dev.os_version} • {dev.owner_email} • {dev.ip_address}
                    </div>
                  </div>
                </div>
                <div className="text-right">
                  <div className="text-xs text-slate-400">Trust Score</div>
                  <div className={`text-lg font-extrabold font-mono ${dev.trust_score >= 85 ? 'text-emerald-400' : 'text-amber-400'}`}>
                    {dev.trust_score}/100
                  </div>
                </div>
              </div>

              {/* Endpoint Security Controls Matrix */}
              <div className="grid grid-cols-2 sm:grid-cols-3 gap-2 text-[11px]">
                <div className="rounded-lg bg-slate-950/90 border border-slate-800 p-2 flex items-center gap-1.5">
                  <ShieldCheck className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
                  <span>NGAV: <strong className="text-white">{dev.av_status}</strong></span>
                </div>
                <div className="rounded-lg bg-slate-950/90 border border-slate-800 p-2 flex items-center gap-1.5">
                  <HardDrive className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
                  <span>Disk Enc: <strong className="text-white">{dev.disk_encrypted ? 'AES-256' : 'OFF'}</strong></span>
                </div>
                <div className="rounded-lg bg-slate-950/90 border border-slate-800 p-2 flex items-center gap-1.5">
                  <Flame className="w-3.5 h-3.5 text-orange-400 shrink-0" />
                  <span>Firewall: <strong className="text-white">{dev.firewall_enabled ? 'ON' : 'OFF'}</strong></span>
                </div>
                <div className="rounded-lg bg-slate-950/90 border border-slate-800 p-2 flex items-center gap-1.5">
                  <Usb className="w-3.5 h-3.5 text-violet-400 shrink-0" />
                  <span>USB: <strong className="text-white">{dev.usb_control}</strong></span>
                </div>
                <div className="rounded-lg bg-slate-950/90 border border-slate-800 p-2 flex items-center gap-1.5">
                  <Wrench className="w-3.5 h-3.5 text-amber-400 shrink-0" />
                  <span>CVEs/Patches: <strong className={dev.critical_cves > 0 ? 'text-rose-400' : 'text-emerald-400'}>{dev.critical_cves} / {dev.pending_patches}</strong></span>
                </div>
                <div className="rounded-lg bg-slate-950/90 border border-slate-800 p-2 flex items-center gap-1.5">
                  <CheckCircle2 className="w-3.5 h-3.5 text-slate-400 shrink-0" />
                  <span>CPU: <strong className="text-white">{dev.idle_cpu_pct}%</strong> • DLP: {dev.dlp_enabled ? 'ON' : 'OFF'}</span>
                </div>
              </div>

              {/* Action Buttons */}
              <div className="flex flex-wrap gap-2 pt-2 border-t border-slate-800">
                <button
                  disabled={busyId === dev.id}
                  onClick={() => toggleIsolate(dev)}
                  className={`px-3 py-1.5 rounded-lg text-xs font-bold flex items-center gap-1.5 cursor-pointer transition ${
                    dev.isolated
                      ? 'bg-emerald-500/20 text-emerald-300 border border-emerald-500/40 hover:bg-emerald-500/30'
                      : 'bg-rose-500/20 text-rose-300 border border-rose-500/40 hover:bg-rose-500/30'
                  }`}
                >
                  <ShieldAlert className="w-3.5 h-3.5" />
                  {dev.isolated ? 'Release Isolation' : 'Isolate Device (<10s)'}
                </button>

                {dev.pending_patches > 0 && (
                  <button
                    disabled={busyId === dev.id}
                    onClick={() => updateControls(dev, { remediatePatches: true })}
                    className="px-3 py-1.5 rounded-lg text-xs font-semibold bg-amber-500/20 text-amber-300 border border-amber-500/40 hover:bg-amber-500/30 cursor-pointer"
                  >
                    Deploy Patches ({dev.pending_patches})
                  </button>
                )}

                {dev.quarantined_items > 0 && (
                  <button
                    disabled={busyId === dev.id}
                    onClick={() => updateControls(dev, { clearQuarantine: true })}
                    className="px-3 py-1.5 rounded-lg text-xs font-semibold bg-cyan-500/15 text-cyan-300 border border-cyan-500/30 hover:bg-cyan-500/25 cursor-pointer"
                  >
                    Purge Quarantine ({dev.quarantined_items})
                  </button>
                )}

                <button
                  disabled={busyId === dev.id}
                  onClick={() => updateControls(dev, { dlpEnabled: !dev.dlp_enabled })}
                  className="px-3 py-1.5 rounded-lg text-xs bg-slate-900 text-slate-300 border border-slate-700 hover:text-white cursor-pointer"
                >
                  {dev.dlp_enabled ? 'DLP: Enforced' : 'Enable DLP'}
                </button>
              </div>
            </div>
          );
        })}
      </div>

      {/* Deep EDR/XDR Protection, Isolation, Threat Hunting & Correlation Suite (Staff Only; User Matrix Unchanged) */}
      <EdrXdrWorkbench onDevicesChanged={load} />
    </div>
  );
}
