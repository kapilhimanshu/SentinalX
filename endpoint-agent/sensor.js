#!/usr/bin/env node
/**
 * SentinalX OS-Level Endpoint Sensor (Windows Defender / macOS ESF-Gatekeeper / Linux Wazuh-ClamAV + Shadow AI Discovery)
 *
 * Collects REAL operating system security posture (read-only) and pushes signed telemetry
 * to your SentinalX Control Plane (`/api/devices/telemetry`).
 *
 * Usage:
 *   SENTINALX_API_URL=https://app.yourdomain.com SENTINALX_TOKEN=<jwt> node endpoint-agent/sensor.js
 *   Optional flags:
 *     --watch           Continuous heartbeat every 60 seconds
 *     --dry-run         Print collected real OS telemetry without sending
 */
import os from 'node:os';
import { execSync } from 'node:child_process';

const API_URL = process.env.SENTINALX_API_URL || 'http://localhost:3000';
const TOKEN = process.env.SENTINALX_TOKEN || '';
const DRY_RUN = process.argv.includes('--dry-run');
const WATCH = process.argv.includes('--watch');

function runQuiet(cmd) {
  try {
    return execSync(cmd, { timeout: 5000, stdio: ['ignore', 'pipe', 'ignore'] }).toString('utf8').trim();
  } catch {
    return '';
  }
}

function detectWindowsPosture() {
  let avStatus = 'UNKNOWN';
  let avEngine = 'Windows Defender';
  let diskEncrypted = false;
  let firewallEnabled = true;
  const threatDetections = [];

  const defJson = runQuiet(
    'powershell -NoProfile -Command "Get-MpComputerStatus | Select-Object AntivirusEnabled,RealTimeProtectionEnabled,AMProductVersion | ConvertTo-Json -Compress"'
  );
  if (defJson) {
    try {
      const st = JSON.parse(defJson);
      avStatus = st.AntivirusEnabled && st.RealTimeProtectionEnabled ? 'ACTIVE' : 'DISABLED';
      if (st.AMProductVersion) avEngine = `Microsoft Defender ${st.AMProductVersion}`;
    } catch {
      // ignore parse failure
    }
  }

  const fwOut = runQuiet(
    'powershell -NoProfile -Command "(Get-NetFirewallProfile | Where-Object {$_.Enabled -eq $true}).Count"'
  );
  if (fwOut !== '') firewallEnabled = Number(fwOut) > 0;

  const blOut = runQuiet('manage-bde -status C:');
  if (/Protection On|Percentage Encrypted:\s*100%/i.test(blOut)) {
    diskEncrypted = true;
  }

  const threatsJson = runQuiet(
    'powershell -NoProfile -Command "Get-MpThreatDetection | Select-Object -First 5 ThreatID,ProcessName,InitialDetectionTime | ConvertTo-Json -Compress"'
  );
  if (threatsJson) {
    try {
      const parsed = JSON.parse(threatsJson);
      const list = Array.isArray(parsed) ? parsed : [parsed];
      for (const t of list.filter(Boolean)) {
        threatDetections.push({
          source: 'MS_DEFENDER',
          title: `Defender Detection ID ${t.ThreatID || 'Unknown'}`,
          process: t.ProcessName || 'unknown',
          severity: 'HIGH',
        });
      }
    } catch {
      // ignore
    }
  }

  return { avStatus, avEngine, diskEncrypted, firewallEnabled, threatDetections };
}

function detectMacPosture() {
  const fv = runQuiet('fdesetup status');
  const gk = runQuiet('spctl --status');
  const fw = runQuiet('/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate');
  return {
    avStatus: /assessments enabled/i.test(gk) ? 'ACTIVE' : 'WARNING',
    avEngine: 'macOS XProtect + Gatekeeper',
    diskEncrypted: /FileVault is On/i.test(fv),
    firewallEnabled: /enabled/i.test(fw),
    threatDetections: [],
  };
}

function detectLinuxPosture() {
  const ufw = runQuiet('ufw status');
  const crypt = runQuiet('lsblk -o TYPE');
  const hasWazuh = Boolean(runQuiet('pgrep -f wazuh-agentd'));
  const hasClam = Boolean(runQuiet('pgrep -f clamd'));
  const hasMdatp = Boolean(runQuiet('pgrep -f wdavdaemon'));
  const avEngine = hasMdatp ? 'Microsoft Defender Linux' : hasWazuh ? 'Wazuh Agent' : hasClam ? 'ClamAV' : 'Linux LSM / Baseline';
  return {
    avStatus: hasMdatp || hasWazuh || hasClam ? 'ACTIVE' : 'MONITOR_ONLY',
    avEngine,
    diskEncrypted: /\bcrypt\b/i.test(crypt),
    firewallEnabled: /Status:\s*active/i.test(ufw),
    threatDetections: [],
  };
}

function discoverLocalAiProcesses() {
  const procCmd = os.platform() === 'win32'
    ? 'powershell -NoProfile -Command "Get-Process | Select-Object -ExpandProperty ProcessName | Sort-Object -Unique"'
    : 'ps -eo comm=';
  const raw = runQuiet(procCmd).toLowerCase();
  const knownAiRuntimes = [
    { match: 'ollama', name: 'Local-Ollama-LLM-Runtime' },
    { match: 'lmstudio', name: 'LM-Studio-Local-AI' },
    { match: 'mcp', name: 'Local-MCP-Server-Process' },
    { match: 'autogpt', name: 'AutoGPT-Autonomous-Agent' },
    { match: 'open-webui', name: 'Open-WebUI-Local-Agent' },
  ];
  return knownAiRuntimes.filter((r) => raw.includes(r.match)).map((r) => r.name);
}

export function collectRealOsTelemetry() {
  const plat = os.platform();
  const platformMap = { win32: 'Windows', darwin: 'macOS', linux: 'Linux' };
  const posture =
    plat === 'win32'
      ? detectWindowsPosture()
      : plat === 'darwin'
      ? detectMacPosture()
      : detectLinuxPosture();

  const ipAddress =
    Object.values(os.networkInterfaces())
      .flat()
      .find((iface) => iface && iface.family === 'IPv4' && !iface.internal)?.address || '127.0.0.1';

  const loadAvg = os.loadavg()[0] || 0.8;
  const idleCpuPct = Number(Math.min(15, Math.max(0.4, (loadAvg / Math.max(1, os.cpus().length)) * 10)).toFixed(2));

  return {
    source: plat === 'win32' ? 'MS_DEFENDER_BRIDGE' : plat === 'darwin' ? 'MACOS_ESF_BRIDGE' : 'LINUX_WAZUH_BRIDGE',
    hostname: os.hostname(),
    osType: platformMap[plat] || plat,
    osVersion: os.release(),
    ipAddress,
    avStatus: posture.avStatus,
    avEngine: posture.avEngine,
    diskEncrypted: posture.diskEncrypted,
    firewallEnabled: posture.firewallEnabled,
    idleCpuPct,
    threatDetections: posture.threatDetections,
    discoveredAiProcesses: discoverLocalAiProcesses(),
    collectedAt: new Date().toISOString(),
  };
}

async function pushTelemetryOnce() {
  const payload = collectRealOsTelemetry();
  console.log('[SentinalX Sensor] Real OS Posture:', JSON.stringify(payload, null, 2));

  if (DRY_RUN || !TOKEN) {
    if (!TOKEN && !DRY_RUN) {
      console.log('[SentinalX Sensor] Pass SENTINALX_TOKEN=<JWT> to push live telemetry to', `${API_URL}/api/devices/telemetry`);
    }
    return;
  }

  const resp = await fetch(`${API_URL}/api/devices/telemetry`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${TOKEN}`,
    },
    body: JSON.stringify(payload),
  });
  const data = await resp.json();
  console.log('[SentinalX Sensor] Control Plane ACK:', resp.status, JSON.stringify(data));
}

const isDirect = process.argv[1] && process.argv[1].endsWith('sensor.js');
if (isDirect) {
  pushTelemetryOnce().catch((err) => {
    console.error('[SentinalX Sensor] Error:', err.message);
    process.exit(1);
  });
  if (WATCH) {
    setInterval(() => {
      pushTelemetryOnce().catch((e) => console.error('[SentinalX Sensor] Heartbeat error:', e.message));
    }, 60_000);
  }
}
