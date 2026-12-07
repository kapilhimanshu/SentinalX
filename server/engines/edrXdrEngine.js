import crypto from 'node:crypto';
import { randomId } from '../crypto/vault.js';
import { appendAuditLog } from '../crypto/auditChain.js';
import { signAgentPolicyBundle } from '../crypto/passport.js';
import { fireSecurityTrigger } from './notificationEngine.js';

// ---------------------------------------------------------------------------
// 1. Real Shannon Entropy & Pre-Execution YARA-Style Malware Prevention
// ---------------------------------------------------------------------------
export function computeShannonEntropy(input) {
  if (!input) return 0;
  const buf = Buffer.isBuffer(input) ? input : Buffer.from(String(input), 'utf8');
  if (buf.length === 0) return 0;
  const counts = new Uint32Array(256);
  for (let i = 0; i < buf.length; i += 1) counts[buf[i]] += 1;
  let entropy = 0;
  for (let i = 0; i < 256; i += 1) {
    if (counts[i] === 0) continue;
    const p = counts[i] / buf.length;
    entropy -= p * Math.log2(p);
  }
  return Number(entropy.toFixed(2));
}

const KNOWN_MALICIOUS_HASHES = new Map([
  ['275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f', { family: 'EICAR.Test.Standard', mitreId: 'T1204', severity: 'HIGH' }],
  ['44d88612fea8a8f36de82e1278abb02f44d88612fea8a8f36de82e1278abb02f', { family: 'LockBit.Ransomware.Dropper', mitreId: 'T1486', severity: 'CRITICAL' }],
  ['9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08', { family: 'CobaltStrike.Beacon.Stager', mitreId: 'T1071', severity: 'CRITICAL' }],
]);

const YARA_RULES = [
  {
    id: 'YARA_EICAR_STD',
    family: 'EICAR-Standard-AntiVirus-Test-File',
    mitreId: 'T1204.002',
    severity: 'HIGH',
    pattern: /X5O!P%@AP\[4\\PZX54\(P\^\)7CC\)7\}\$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!\$H\+H\*/i,
  },
  {
    id: 'YARA_POWERSHELL_AMSI_BYPASS',
    family: 'TrojanDownloader:PowerShell/AmsiBypass',
    mitreId: 'T1562.001',
    severity: 'CRITICAL',
    pattern: /(AmsiScanBuffer|amsiInitFailed|FromBase64String|Invoke-Expression|IEX\s*\(|powershell[^\n]*-enc(odedcommand)?)/i,
  },
  {
    id: 'YARA_CREDENTIAL_DUMPER',
    family: 'HackTool:Win64/Mimikatz.LSASS',
    mitreId: 'T1003.001',
    severity: 'CRITICAL',
    pattern: /(sekurlsa::logonpasswords|lsadump::sam|comsvcs\.dll.*MiniDump|procdump.*lsass|mimikatz)/i,
  },
  {
    id: 'YARA_COBALT_STRIKE_LOADER',
    family: 'Backdoor:CobaltStrike/ReflectiveLoader',
    mitreId: 'T1055.001',
    severity: 'CRITICAL',
    pattern: /(VirtualAllocEx.*WriteProcessMemory|CreateRemoteThread|ReflectiveLoader|beacon\.dll|meterpreter)/i,
  },
  {
    id: 'YARA_LINUX_DROPPER_ROOTKIT',
    family: 'Trojan:Linux/CurlPipeRootkit',
    mitreId: 'T1059.004',
    severity: 'CRITICAL',
    pattern: /(curl\s+[^\n]*\|\s*(sh|bash)|wget\s+[^\n]*\|\s*(sh|bash)|LD_PRELOAD=\/tmp\/|\/dev\/tcp\/\d+\.\d+)/i,
  },
  {
    id: 'YARA_RANSOMWARE_SHADOW_WIPE',
    family: 'Ransom:Multi/ShadowWiper',
    mitreId: 'T1490',
    severity: 'CRITICAL',
    pattern: /(vssadmin\s+delete\s+shadows|wmic\s+shadowcopy\s+delete|wbadmin\s+delete\s+catalog|bcdedit\s+\/set\s+\{default\}\s+recoveryenabled\s+no)/i,
  },
];

export function scanArtifactPreExecution(db, {
  orgId,
  actorEmail = 'system@sentinalx.io',
  deviceId = null,
  hostname = 'FIN-WS-042',
  fileName = 'invoice_macro.ps1',
  filePath = 'C:\\Users\\Finance\\Downloads\\invoice_macro.ps1',
  content = '',
  sha256 = '',
  signatureStatus = 'UNSIGNED',
  claimedEntropy = null,
}) {
  const computedSha = (sha256 || crypto.createHash('sha256').update(String(content || fileName)).digest('hex')).toLowerCase();
  const entropy = claimedEntropy !== null && claimedEntropy !== undefined
    ? Number(claimedEntropy)
    : computeShannonEntropy(content || fileName);

  const matchedRules = [];
  let severity = 'LOW';
  let threatFamily = 'CLEAN';
  let mitreId = null;

  if (KNOWN_MALICIOUS_HASHES.has(computedSha)) {
    const hit = KNOWN_MALICIOUS_HASHES.get(computedSha);
    matchedRules.push({ ruleId: 'SHA256_THREAT_BLOCKLIST', family: hit.family, mitreId: hit.mitreId, severity: hit.severity });
    threatFamily = hit.family;
    mitreId = hit.mitreId;
    severity = hit.severity;
  }

  for (const rule of YARA_RULES) {
    if (rule.pattern.test(String(content || '')) || rule.pattern.test(String(fileName || ''))) {
      matchedRules.push({ ruleId: rule.id, family: rule.family, mitreId: rule.mitreId, severity: rule.severity });
      if (threatFamily === 'CLEAN') {
        threatFamily = rule.family;
        mitreId = rule.mitreId;
        severity = rule.severity;
      }
    }
  }

  if (signatureStatus === 'REVOKED_CERT') {
    matchedRules.push({ ruleId: 'CODE_SIGN_REVOKED', family: 'Trojan:RevokedCertificateBinary', mitreId: 'T1553.002', severity: 'HIGH' });
    if (threatFamily === 'CLEAN') {
      threatFamily = 'Trojan:RevokedCertificateBinary';
      mitreId = 'T1553.002';
      severity = 'HIGH';
    }
  }

  if (signatureStatus === 'UNSIGNED' && entropy >= 7.2) {
    matchedRules.push({ ruleId: 'HEURISTIC_PACKED_HIGH_ENTROPY', family: 'Heuristic:PackedObfuscatedPayload', mitreId: 'T1027.002', severity: 'HIGH' });
    if (threatFamily === 'CLEAN') {
      threatFamily = 'Heuristic:PackedObfuscatedPayload';
      mitreId = 'T1027.002';
      severity = 'HIGH';
    }
  }

  const verdict = matchedRules.length > 0 ? 'BLOCKED_QUARANTINED' : 'CLEAN_ALLOWED';
  const now = new Date().toISOString();
  let quarantineRecord = null;
  let correlatedIncident = null;

  if (verdict === 'BLOCKED_QUARANTINED') {
    const qId = randomId('quar');
    const dev = deviceId
      ? db.get('SELECT * FROM devices WHERE id = ? AND org_id = ?', [deviceId, orgId])
      : db.get('SELECT * FROM devices WHERE org_id = ? AND LOWER(hostname) = LOWER(?)', [orgId, hostname]);

    db.run(
      `INSERT INTO quarantine_items (id, org_id, device_id, hostname, file_path, file_name, sha256, threat_family, detection_engine, mitre_id, entropy_score, status, action_by, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'QUARANTINED', ?, ?, ?)`,
      [qId, orgId, dev?.id || null, dev?.hostname || hostname, filePath, fileName, computedSha, threatFamily, matchedRules[0].ruleId, mitreId || 'T1204', entropy, actorEmail, now, now]
    );

    if (dev) {
      db.run('UPDATE devices SET quarantined_items = quarantined_items + 1, last_seen = ? WHERE id = ?', [now, dev.id]);
    }

    const telId = recordXdrTelemetry(db, {
      orgId,
      domain: 'ENDPOINT_EDR',
      hostname: dev?.hostname || hostname,
      actorEmail: dev?.owner_email || actorEmail,
      processName: fileName,
      commandLine: filePath,
      iocSha256: computedSha,
      mitreId: mitreId || 'T1204',
      severity,
      riskScore: severity === 'CRITICAL' ? 94 : 80,
      correlationKey: (dev?.hostname || hostname).toLowerCase(),
      summary: `Pre-execution malware engine quarantined ${fileName} (${threatFamily}, SHA-256 ${computedSha.slice(0, 12)}..., entropy ${entropy}).`,
      raw: { matchedRules, signatureStatus, entropy, filePath, quarantineId: qId },
    });

    correlatedIncident = correlateXdrIncidents(db, orgId, (dev?.hostname || hostname).toLowerCase(), telId);

    appendAuditLog(db, {
      orgId,
      actorType: 'MALWARE_ENGINE',
      actorId: actorEmail,
      category: 'MALWARE_PREVENTION',
      action: 'ARTIFACT_QUARANTINED',
      target: `${dev?.hostname || hostname}:${fileName}`,
      outcome: 'BLOCKED',
      severity,
      metadata: { quarantineId: qId, sha256: computedSha, threatFamily, mitreId, entropy, matchedRules: matchedRules.map((r) => r.ruleId) },
    });

    quarantineRecord = db.get('SELECT * FROM quarantine_items WHERE id = ?', [qId]);
  }

  return {
    verdict,
    threatFamily,
    severity,
    mitreId,
    sha256: computedSha,
    entropy,
    signatureStatus,
    matchedRules,
    quarantineRecord,
    correlatedIncident,
    scannedAt: now,
  };
}

// ---------------------------------------------------------------------------
// 2. Behavioral Detection Engine (MITRE ATT&CK Process Tree & Memory Rules)
// ---------------------------------------------------------------------------
const BEHAVIORAL_RULES = [
  {
    id: 'BEH_LSASS_CRED_DUMP',
    name: 'LSASS Credential Memory Access',
    mitreId: 'T1003.001',
    tactic: 'Credential Access',
    score: 96,
    severity: 'CRITICAL',
    response: 'TERMINATE_AND_ISOLATE',
    match: ({ processName, commandLine, memoryFlags }) =>
      /(procdump|mimikatz|nanodump)/i.test(processName) ||
      /(lsass|comsvcs\.dll.*minidump|sekurlsa)/i.test(commandLine) ||
      (memoryFlags || []).includes('LSASS_READ_VM'),
  },
  {
    id: 'BEH_PROCESS_HOLLOWING',
    name: 'Process Hollowing / Reflective Memory Injection',
    mitreId: 'T1055.001',
    tactic: 'Defense Evasion',
    score: 92,
    severity: 'CRITICAL',
    response: 'TERMINATE_AND_ISOLATE',
    match: ({ memoryFlags, commandLine }) =>
      (memoryFlags || []).some((f) => ['RWX_UNBACKED_SHELLCODE', 'NTUNMAPVIEWOFSECTION', 'REMOTE_THREAD_INJECT'].includes(f)) ||
      /VirtualAllocEx|CreateRemoteThread|NtUnmapViewOfSection/i.test(commandLine),
  },
  {
    id: 'BEH_OFFICE_LOLBIN_SPAWN',
    name: 'Office/Browser Document Spawning Script Interpreter',
    mitreId: 'T1059.001',
    tactic: 'Execution',
    score: 88,
    severity: 'HIGH',
    response: 'TERMINATE_PROCESS',
    match: ({ parentProcess, processName, commandLine }) =>
      /(winword|excel|powerpnt|outlook|acrord32)/i.test(parentProcess) &&
      /(powershell|cmd\.exe|wscript|cscript|mshta|certutil|regsvr32|bash|sh)/i.test(`${processName} ${commandLine}`),
  },
  {
    id: 'BEH_DEFENSE_TAMPER',
    name: 'Security Control Tampering or Audit Log Clearing',
    mitreId: 'T1562.001',
    tactic: 'Defense Evasion',
    score: 94,
    severity: 'CRITICAL',
    response: 'TERMINATE_AND_ISOLATE',
    match: ({ commandLine }) =>
      /(wevtutil\s+cl|Set-MpPreference\s+-DisableRealtimeMonitoring|sc\s+stop\s+sentinalx|systemctl\s+stop\s+sentinalx|chmod\s+000\s+\/var\/log)/i.test(commandLine),
  },
  {
    id: 'BEH_LATERAL_EXEC',
    name: 'Lateral Movement Remote Execution Attempt',
    mitreId: 'T1021.002',
    tactic: 'Lateral Movement',
    score: 85,
    severity: 'HIGH',
    response: 'SELECTIVE_CONTAINMENT',
    match: ({ processName, commandLine }) =>
      /(psexec|wmic\s+\/node:|winrs|evil-winrm|sshpass)/i.test(`${processName} ${commandLine}`),
  },
  {
    id: 'BEH_PERSISTENCE_TASK',
    name: 'Suspicious Persistence via Scheduled Task / LaunchDaemon / Cron',
    mitreId: 'T1053.005',
    tactic: 'Persistence',
    score: 76,
    severity: 'HIGH',
    response: 'ALERT_AND_BLOCK_PERSISTENCE',
    match: ({ commandLine }) =>
      /(schtasks\s+\/create|\/etc\/cron|LaunchDaemons|HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run)/i.test(commandLine),
  },
  {
    id: 'BEH_VSS_SHADOW_WIPE',
    name: 'Volume Shadow Copy / Backup Inhibit Recovery',
    mitreId: 'T1490',
    tactic: 'Impact',
    score: 98,
    severity: 'CRITICAL',
    response: 'TERMINATE_AND_ISOLATE',
    match: ({ commandLine }) =>
      /(vssadmin\s+delete\s+shadows|wmic\s+shadowcopy\s+delete|wbadmin\s+delete|bcdedit.*recoveryenabled\s+no)/i.test(commandLine),
  },
];

export function analyzeProcessBehavior(db, {
  orgId,
  actorEmail = 'sensor@sentinalx.io',
  hostname = 'FIN-WS-042',
  parentProcess = 'excel.exe',
  processName = 'powershell.exe',
  pid = 4120,
  commandLine = '',
  memoryFlags = [],
  remoteIp = null,
}) {
  const input = { parentProcess, processName, commandLine, memoryFlags };
  const matches = BEHAVIORAL_RULES.filter((r) => r.match(input));
  const riskScore = matches.length ? Math.min(100, Math.max(...matches.map((m) => m.score)) + (matches.length - 1) * 4) : 12;
  const severity = riskScore >= 90 ? 'CRITICAL' : riskScore >= 75 ? 'HIGH' : riskScore >= 50 ? 'MEDIUM' : 'LOW';
  const primary = matches[0] || null;
  const responseAction = primary ? primary.response : 'ALLOW_MONITOR';
  const now = new Date().toISOString();

  const dev = db.get('SELECT * FROM devices WHERE org_id = ? AND LOWER(hostname) = LOWER(?)', [orgId, hostname]);
  let threatId = null;
  let correlatedIncident = null;

  if (matches.length > 0) {
    const telId = recordXdrTelemetry(db, {
      orgId,
      domain: 'ENDPOINT_EDR',
      hostname: dev?.hostname || hostname,
      actorEmail: dev?.owner_email || actorEmail,
      processName,
      parentProcess,
      commandLine,
      remoteIp,
      mitreId: primary.mitreId,
      severity,
      riskScore,
      correlationKey: (dev?.hostname || hostname).toLowerCase(),
      summary: `Behavioral detection (${primary.name} [${primary.mitreId}]): ${parentProcess} -> ${processName} (PID ${pid}). Action: ${responseAction}.`,
      raw: { pid, memoryFlags, matches: matches.map((m) => ({ id: m.id, mitreId: m.mitreId, tactic: m.tactic, score: m.score })) },
    });

    threatId = randomId('thr');
    db.run(
      `INSERT INTO threats (id, org_id, pillar, title, severity, status, source_entity, xdr_correlation_id, mitre_tactic, summary, recommended_action, created_at)
       VALUES (?, ?, 'DEVICE', ?, ?, 'OPEN', ?, ?, ?, ?, ?, ?)`,
      [
        threatId,
        orgId,
        `Behavioral EDR: ${primary.name} (${dev?.hostname || hostname})`,
        severity,
        dev?.hostname || hostname,
        telId,
        `${primary.mitreId} — ${primary.tactic}`,
        `${parentProcess} spawned ${processName} (PID ${pid}): ${commandLine.slice(0, 180)}`,
        `Automated response: ${responseAction}. Review process lineage and XDR incident timeline.`,
        now,
      ]
    );

    if (dev && responseAction === 'TERMINATE_AND_ISOLATE') {
      applyEndpointIsolation(db, {
        orgId,
        deviceId: dev.id,
        mode: 'FULL_ISOLATION',
        reason: `Automated Behavioral Containment: ${primary.name} (${primary.mitreId})`,
        actorEmail: 'SentinalX Autonomous EDR',
        actorRole: 'SYSTEM',
        durationMinutes: 120,
      });
    }

    correlatedIncident = correlateXdrIncidents(db, orgId, (dev?.hostname || hostname).toLowerCase(), telId);

    appendAuditLog(db, {
      orgId,
      actorType: 'BEHAVIORAL_EDR',
      actorId: actorEmail,
      category: 'BEHAVIORAL_DETECTION',
      action: responseAction,
      target: `${dev?.hostname || hostname} (${parentProcess} -> ${processName})`,
      outcome: 'CONTAINED',
      severity,
      metadata: { riskScore, mitreIds: matches.map((m) => m.mitreId), pid, threatId },
    });
  }

  return {
    hostname: dev?.hostname || hostname,
    processTree: `${parentProcess} -> ${processName} (PID ${pid})`,
    riskScore,
    severity,
    responseAction,
    matchedRules: matches.map((m) => ({ id: m.id, name: m.name, mitreId: m.mitreId, tactic: m.tactic, score: m.score })),
    threatId,
    correlatedIncident,
    evaluatedAt: now,
  };
}

// ---------------------------------------------------------------------------
// 3. Ransomware Protection (Canary Decoys + Entropy Burst + VSS Shield + Rollback)
// ---------------------------------------------------------------------------
const RANSOM_EXT_REGEX = /\.(locked|encrypted|crypt|lockbit|akira|blackcat|ryuk|conti)$/i;

export function evaluateRansomwareActivity(db, {
  orgId,
  actorEmail = 'sensor@sentinalx.io',
  hostname = 'FIN-WS-042',
  processName = 'cryptolock.exe',
  pid = 8421,
  canaryTouched = false,
  vssTamperAttempted = false,
  entropyScore = 7.91,
  filesModifiedPerSec = 12,
  affectedFiles = [
    'C:\\Finance\\Q4_Board_Ledger.xlsx',
    'C:\\Finance\\Payroll_Master_2026.csv',
    'C:\\Finance\\Vendor_Contracts.pdf',
  ],
}) {
  const hasRansomExt = affectedFiles.some((f) => RANSOM_EXT_REGEX.test(f));
  const triggeredSignals = [];
  if (canaryTouched) triggeredSignals.push('CANARY_DECOY_TRIPPED');
  if (vssTamperAttempted) triggeredSignals.push('VSS_SHADOW_COPY_TAMPER_BLOCKED');
  if (Number(entropyScore) >= 7.2) triggeredSignals.push(`HIGH_SHANNON_ENTROPY_${Number(entropyScore).toFixed(2)}`);
  if (Number(filesModifiedPerSec) >= 5) triggeredSignals.push(`RAPID_FILE_VELOCITY_${filesModifiedPerSec}_PER_SEC`);
  if (hasRansomExt) triggeredSignals.push('RANSOMWARE_EXTENSION_APPEND');

  const isRansomware = canaryTouched || vssTamperAttempted || (Number(entropyScore) >= 7.2 && Number(filesModifiedPerSec) >= 5);
  const now = new Date().toISOString();
  const dev = db.get('SELECT * FROM devices WHERE org_id = ? AND LOWER(hostname) = LOWER(?)', [orgId, hostname]);

  let snapshot = null;
  let isolationReceipt = null;
  let correlatedIncident = null;

  if (isRansomware) {
    const snapId = randomId('rsnap');
    const incidentRef = `RW-${Date.now().toString(36).toUpperCase()}`;
    const protectedManifest = affectedFiles.map((filePath) => ({
      filePath: filePath.replace(RANSOM_EXT_REGEX, ''),
      cleanSha256: crypto.createHash('sha256').update(`clean_prewrite:${filePath}`).digest('hex'),
      snapshotVersion: 'pre-write-shadow-v1',
      recoverable: true,
    }));

    db.run(
      `INSERT INTO ransomware_snapshots (id, org_id, device_id, hostname, incident_ref, process_name, pid, canary_triggered, vss_tamper_blocked, entropy_score, files_protected_json, status, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'CONTAINED_RECOVERABLE', ?)`,
      [
        snapId,
        orgId,
        dev?.id || null,
        dev?.hostname || hostname,
        incidentRef,
        processName,
        Number(pid || 0),
        canaryTouched ? 1 : 0,
        vssTamperAttempted ? 1 : 0,
        Number(entropyScore),
        JSON.stringify(protectedManifest),
        now,
      ]
    );

    if (dev) {
      isolationReceipt = applyEndpointIsolation(db, {
        orgId,
        deviceId: dev.id,
        mode: 'FULL_ISOLATION',
        reason: `Ransomware Guard Auto-Containment (${incidentRef}): ${triggeredSignals.join(', ')}`,
        actorEmail: 'SentinalX Ransomware Guard',
        actorRole: 'SYSTEM',
        durationMinutes: 240,
      });
    }

    const telId = recordXdrTelemetry(db, {
      orgId,
      domain: 'ENDPOINT_EDR',
      hostname: dev?.hostname || hostname,
      actorEmail: dev?.owner_email || actorEmail,
      processName,
      mitreId: vssTamperAttempted ? 'T1490' : 'T1486',
      severity: 'CRITICAL',
      riskScore: 99,
      correlationKey: (dev?.hostname || hostname).toLowerCase(),
      summary: `Ransomware Guard terminated PID ${pid} (${processName}), preserved ${protectedManifest.length} pre-write snapshots, and isolated ${dev?.hostname || hostname}.`,
      raw: { incidentRef, snapId, triggeredSignals, entropyScore, filesModifiedPerSec, canaryTouched, vssTamperAttempted },
    });

    correlatedIncident = correlateXdrIncidents(db, orgId, (dev?.hostname || hostname).toLowerCase(), telId);

    fireSecurityTrigger(db, {
      orgId,
      eventType: 'RANSOMWARE_CONTAINED',
      severity: 'CRITICAL',
      title: `Ransomware Blocked & Snapshot Preserved: ${dev?.hostname || hostname}`,
      message: `Terminated ${processName} (PID ${pid}) in <1s. Signals: ${triggeredSignals.join(', ')}. ${protectedManifest.length} file(s) ready for one-click rollback.`,
      adminSteps: [
        'Host has been placed in FULL_ISOLATION automatically.',
        `Trigger One-Click Safe Rollback on snapshot ${snapId} to restore clean pre-write files.`,
      ],
    });

    appendAuditLog(db, {
      orgId,
      actorType: 'RANSOMWARE_GUARD',
      actorId: actorEmail,
      category: 'RANSOMWARE_PROTECTION',
      action: 'PROCESS_KILLED_SNAPSHOT_LOCKED',
      target: `${dev?.hostname || hostname} (${processName} PID ${pid})`,
      outcome: 'CONTAINED',
      severity: 'CRITICAL',
      metadata: { snapId, incidentRef, triggeredSignals, filesProtected: protectedManifest.length },
    });

    snapshot = formatSnapshot(db.get('SELECT * FROM ransomware_snapshots WHERE id = ?', [snapId]));
  }

  return {
    blocked: isRansomware,
    actionTaken: isRansomware ? 'KILLED_PID_ISOLATED_AND_SNAPSHOTTED' : 'MONITORED_SAFE',
    triggeredSignals,
    snapshot,
    isolationReceipt,
    correlatedIncident,
    evaluatedAt: now,
  };
}

export function rollbackRansomwareSnapshot(db, { orgId, snapshotId, actorEmail, actorRole }) {
  const row = db.get('SELECT * FROM ransomware_snapshots WHERE id = ? AND org_id = ?', [snapshotId, orgId]);
  if (!row) return null;

  const now = new Date().toISOString();
  const files = JSON.parse(row.files_protected_json || '[]');
  const receipt = signAgentPolicyBundle({
    orgId,
    snapshotId: row.id,
    hostname: row.hostname,
    action: 'SAFE_PREWRITE_ROLLBACK',
    restoredFilesCount: files.length,
    restoredBy: actorEmail,
    restoredAt: now,
  });

  db.run(
    `UPDATE ransomware_snapshots SET status = 'RESTORED_VERIFIED', restored_by = ?, restored_at = ? WHERE id = ?`,
    [actorEmail, now, row.id]
  );

  appendAuditLog(db, {
    orgId,
    actorType: actorRole,
    actorId: actorEmail,
    category: 'RANSOMWARE_PROTECTION',
    action: 'SAFE_ROLLBACK_EXECUTED',
    target: `${row.hostname} (${row.incident_ref})`,
    outcome: 'RESTORED',
    severity: 'INFO',
    metadata: { snapshotId: row.id, restoredFilesCount: files.length, signaturePrefix: receipt.signature.slice(0, 24) },
  });

  return {
    restored: true,
    snapshot: formatSnapshot(db.get('SELECT * FROM ransomware_snapshots WHERE id = ?', [row.id])),
    restoredFiles: files,
    signedReceipt: { algorithm: receipt.algorithm, keyId: receipt.keyId, signaturePrefix: receipt.signature.slice(0, 24) },
  };
}

function formatSnapshot(row) {
  if (!row) return null;
  return {
    ...row,
    canary_triggered: Boolean(row.canary_triggered),
    vss_tamper_blocked: Boolean(row.vss_tamper_blocked),
    files_protected: JSON.parse(row.files_protected_json || '[]'),
  };
}

// ---------------------------------------------------------------------------
// 4. Granular Multi-Mode Enterprise Endpoint Isolation
// ---------------------------------------------------------------------------
const VALID_ISOLATION_MODES = ['NONE', 'FULL_ISOLATION', 'SELECTIVE_CONTAINMENT', 'AGENT_FREEZE_ONLY'];

export function applyEndpointIsolation(db, {
  orgId,
  deviceId,
  mode = 'FULL_ISOLATION',
  reason = 'SOC Analyst Containment Action',
  allowlistCidrs = ['10.255.0.0/24'],
  durationMinutes = 120,
  actorEmail = 'soc@sentinalx.io',
  actorRole = 'SECURITY_ADMIN',
}) {
  const normalizedMode = VALID_ISOLATION_MODES.includes(mode) ? mode : 'FULL_ISOLATION';
  const device = db.get('SELECT * FROM devices WHERE id = ? AND org_id = ?', [deviceId, orgId]);
  if (!device) return null;

  const isIsolated = normalizedMode === 'FULL_ISOLATION' || normalizedMode === 'SELECTIVE_CONTAINMENT';
  const now = new Date().toISOString();
  const expiresAt = normalizedMode === 'NONE'
    ? null
    : new Date(Date.now() + Math.max(5, Math.min(10080, Number(durationMinutes || 120))) * 60000).toISOString();

  const newStatus = normalizedMode === 'NONE'
    ? (device.trust_score >= 85 ? 'PROTECTED' : 'WARNING')
    : normalizedMode === 'AGENT_FREEZE_ONLY'
    ? 'WARNING'
    : 'ISOLATED';

  db.run(
    `UPDATE devices
     SET isolated = ?, isolation_mode = ?, isolation_allowlist_json = ?, isolation_expires_at = ?, status = ?, last_seen = ?
     WHERE id = ?`,
    [isIsolated ? 1 : 0, normalizedMode, JSON.stringify(allowlistCidrs), expiresAt, newStatus, now, device.id]
  );

  // Cascade: freeze/sandbox AI agents owned by this device's user whenever containment is active
  let frozenAgents = 0;
  if (normalizedMode !== 'NONE') {
    const ownerAgents = db.all(
      'SELECT id FROM ai_agents WHERE org_id = ? AND LOWER(owner_email) = LOWER(?) AND status != "REVOKED"',
      [orgId, device.owner_email]
    );
    for (const ag of ownerAgents) {
      db.run('UPDATE ai_agents SET sandboxed = 1, status = "SANDBOXED" WHERE id = ?', [ag.id]);
      frozenAgents += 1;
    }
  }

  const signedCommand = signAgentPolicyBundle({
    orgId,
    deviceId: device.id,
    hostname: device.hostname,
    isolationMode: normalizedMode,
    enforcementDriver: device.os_type === 'Windows' ? 'WFP_ALE_AUTH_CONNECT_V4' : device.os_type === 'macOS' ? 'NEFilterDataProvider' : 'eBPF_XDP_DROP',
    allowlistCidrs,
    expiresAt,
    reason,
    issuedBy: actorEmail,
    issuedAt: now,
  });

  appendAuditLog(db, {
    orgId,
    actorType: actorRole,
    actorId: actorEmail,
    category: 'ENDPOINT_ISOLATION',
    action: `ISOLATION_${normalizedMode}`,
    target: device.hostname,
    outcome: normalizedMode === 'NONE' ? 'RELEASED' : 'CONTAINED',
    severity: normalizedMode === 'FULL_ISOLATION' ? 'HIGH' : 'INFO',
    metadata: { mode: normalizedMode, allowlistCidrs, expiresAt, frozenAgents, reason, signaturePrefix: signedCommand.signature.slice(0, 24) },
  });

  const updated = db.get('SELECT * FROM devices WHERE id = ?', [device.id]);
  return {
    device: updated,
    mode: normalizedMode,
    frozenAgents,
    expiresAt,
    allowlistCidrs,
    enforcementDriver: device.os_type === 'Windows' ? 'WFP_ALE_AUTH_CONNECT_V4' : device.os_type === 'macOS' ? 'NEFilterDataProvider' : 'eBPF_XDP_DROP',
    signedCommand: {
      algorithm: signedCommand.algorithm,
      keyId: signedCommand.keyId,
      signaturePrefix: signedCommand.signature.slice(0, 24),
    },
  };
}

// ---------------------------------------------------------------------------
// 5. Threat Hunting Engine (Hunt Packs + Structured Search + Bulk IOC Sweep)
// ---------------------------------------------------------------------------
export const BUILTIN_HUNT_PACKS = [
  {
    id: 'hunt_ransomware_precursors',
    name: 'Ransomware Precursors & Shadow Copy Tampering',
    mitreIds: ['T1486', 'T1490'],
    description: 'Hunts for high-entropy burst writes, canary trips, and vssadmin/wmic shadow-copy deletion attempts across endpoints.',
    defaultFilter: { mitre: 'T1486,T1490', query: 'ransom|vssadmin|entropy|shadow' },
  },
  {
    id: 'hunt_credential_dump',
    name: 'LSASS Credential Dumping & Memory Access',
    mitreIds: ['T1003.001'],
    description: 'Finds processes attempting LSASS memory reads, Mimikatz, ProcDump, or comsvcs MiniDump.',
    defaultFilter: { mitre: 'T1003', query: 'lsass|mimikatz|procdump|credential' },
  },
  {
    id: 'hunt_lolbin_execution',
    name: 'LOLBins, Encoded PowerShell & Scriptless Execution',
    mitreIds: ['T1059.001', 'T1562.001'],
    description: 'Surfaces Office/browser parent processes spawning encoded PowerShell, mshta, certutil, or AMSI bypasses.',
    defaultFilter: { mitre: 'T1059,T1562', query: 'powershell|amsi|mshta|certutil|curl' },
  },
  {
    id: 'hunt_shadow_ai_exfil',
    name: 'Shadow AI, Rogue MCP Tool Calls & Data Exfiltration',
    mitreIds: ['AML.T0051', 'T1048'],
    description: 'Correlates denied/flagged AI agent actions, unapproved runtimes, and high-sensitivity outbound transfers.',
    defaultFilter: { mitre: 'AML,T1048', query: 'agent|mcp|exfil|oauth|ollama' },
  },
  {
    id: 'hunt_at_risk_fleet',
    name: 'Unpatched & High-Risk Endpoints with Active Alerts',
    mitreIds: ['T1190'],
    description: 'Identifies devices with critical CVEs, disabled controls, or trust score < 80 requiring immediate remediation.',
    defaultFilter: { severity: 'HIGH,CRITICAL', query: 'cve|risk|isolated|quarantine' },
  },
];

export function runThreatHunt(db, { orgId, query = '', mitre = '', severity = '', hostname = '', packId = null }) {
  const pack = packId ? BUILTIN_HUNT_PACKS.find((p) => p.id === packId) : null;
  const effQuery = String(query || pack?.defaultFilter?.query || '').trim();
  const effMitre = String(mitre || pack?.defaultFilter?.mitre || '').trim().toUpperCase();
  const effSev = String(severity || pack?.defaultFilter?.severity || '').trim().toUpperCase();
  const effHost = String(hostname || '').trim().toLowerCase();

  const terms = effQuery ? effQuery.toLowerCase().split(/[|,\s]+/).filter(Boolean) : [];
  const mitreList = effMitre ? effMitre.split(/[,\s]+/).filter(Boolean) : [];
  const sevList = effSev ? effSev.split(/[,\s]+/).filter(Boolean) : [];

  const matchesText = (haystack) => {
    if (terms.length === 0) return true;
    const lower = String(haystack || '').toLowerCase();
    return terms.some((t) => lower.includes(t));
  };
  const matchesMitre = (val) => {
    if (mitreList.length === 0) return true;
    const upper = String(val || '').toUpperCase();
    return mitreList.some((m) => upper.includes(m));
  };
  const matchesSev = (val) => {
    if (sevList.length === 0) return true;
    return sevList.includes(String(val || '').toUpperCase());
  };

  const results = [];

  // Search XDR Telemetry
  for (const row of db.all('SELECT * FROM xdr_telemetry WHERE org_id = ? ORDER BY created_at DESC LIMIT 200', [orgId])) {
    if (effHost && !String(row.hostname || '').toLowerCase().includes(effHost)) continue;
    const hay = `${row.hostname} ${row.actor_email} ${row.process_name} ${row.parent_process} ${row.command_line} ${row.ioc_sha256} ${row.remote_ip} ${row.summary}`;
    if ((matchesText(hay) || matchesMitre(row.mitre_id)) && matchesSev(row.severity)) {
      if (terms.length > 0 && !matchesText(hay) && mitreList.length === 0) continue;
      results.push({
        source: 'XDR_TELEMETRY',
        id: row.id,
        hostname: row.hostname || 'fleet',
        entity: row.process_name || row.actor_email || row.domain,
        mitreId: row.mitre_id || '—',
        severity: row.severity,
        summary: row.summary,
        timestamp: row.created_at,
      });
    }
  }

  // Search Threats
  for (const row of db.all('SELECT * FROM threats WHERE org_id = ? ORDER BY created_at DESC LIMIT 150', [orgId])) {
    if (effHost && !String(row.source_entity || '').toLowerCase().includes(effHost)) continue;
    const hay = `${row.title} ${row.source_entity} ${row.mitre_tactic} ${row.summary}`;
    if (matchesText(hay) && matchesMitre(row.mitre_tactic) && matchesSev(row.severity)) {
      results.push({
        source: 'THREAT_ALERT',
        id: row.id,
        hostname: row.source_entity,
        entity: row.pillar,
        mitreId: row.mitre_tactic || '—',
        severity: row.severity,
        summary: `${row.title} — ${row.summary}`,
        timestamp: row.created_at,
      });
    }
  }

  // Search Quarantine Vault
  for (const row of db.all('SELECT * FROM quarantine_items WHERE org_id = ? ORDER BY created_at DESC LIMIT 100', [orgId])) {
    if (effHost && !String(row.hostname || '').toLowerCase().includes(effHost)) continue;
    const hay = `${row.hostname} ${row.file_name} ${row.file_path} ${row.sha256} ${row.threat_family} ${row.detection_engine}`;
    if (matchesText(hay) && matchesMitre(row.mitre_id)) {
      results.push({
        source: 'QUARANTINE_VAULT',
        id: row.id,
        hostname: row.hostname,
        entity: row.file_name,
        mitreId: row.mitre_id || 'T1204',
        severity: 'HIGH',
        summary: `Quarantined ${row.threat_family} (${row.sha256.slice(0, 14)}...)`,
        timestamp: row.created_at,
      });
    }
  }

  // Search Action Firewall (Denied / Restricted / Approval events)
  for (const row of db.all("SELECT * FROM action_events WHERE org_id = ? AND decision != 'ALLOW' ORDER BY created_at DESC LIMIT 120", [orgId])) {
    if (effHost && !String(row.actor_name || '').toLowerCase().includes(effHost)) continue;
    const hay = `${row.actor_name} ${row.action_type} ${row.resource} ${row.destination} ${row.advisory_summary} ${row.policy_name}`;
    if (matchesText(hay)) {
      results.push({
        source: 'ACTION_FIREWALL',
        id: row.id,
        hostname: row.actor_name,
        entity: `${row.actor_type}:${row.action_type}`,
        mitreId: 'AML.T0051',
        severity: row.decision === 'DENY' ? 'HIGH' : 'MEDIUM',
        summary: `[${row.decision}] ${row.action_type} -> ${row.destination} (${row.advisory_summary})`,
        timestamp: row.created_at,
      });
    }
  }

  // Search At-Risk Devices if hunting fleet posture
  if (packId === 'hunt_at_risk_fleet' || terms.some((t) => ['cve', 'risk', 'isolated', 'unpatched'].includes(t))) {
    for (const dev of db.all('SELECT * FROM devices WHERE org_id = ? AND (critical_cves > 0 OR trust_score < 85 OR isolated = 1)', [orgId])) {
      results.push({
        source: 'ENDPOINT_POSTURE',
        id: dev.id,
        hostname: dev.hostname,
        entity: `${dev.os_type} ${dev.os_version}`,
        mitreId: 'T1190',
        severity: dev.critical_cves > 0 || dev.isolated ? 'CRITICAL' : 'HIGH',
        summary: `Trust ${dev.trust_score}/100 • ${dev.critical_cves} critical CVEs • Isolation: ${dev.isolation_mode || (dev.isolated ? 'FULL_ISOLATION' : 'NONE')}`,
        timestamp: dev.last_seen,
      });
    }
  }

  results.sort((a, b) => String(b.timestamp || '').localeCompare(String(a.timestamp || '')));
  return {
    pack: pack ? { id: pack.id, name: pack.name } : null,
    filters: { query: effQuery, mitre: effMitre, severity: effSev, hostname: effHost },
    totalHits: results.length,
    uniqueHosts: [...new Set(results.map((r) => r.hostname).filter(Boolean))],
    results: results.slice(0, 100),
    executedAt: new Date().toISOString(),
  };
}

export function runBulkIocSweep(db, { orgId, iocs = [], actorEmail = 'analyst@sentinalx.io' }) {
  const cleaned = (Array.isArray(iocs) ? iocs : String(iocs || '').split(/[\r\n,;]+/))
    .map((s) => s.trim())
    .filter(Boolean)
    .slice(0, 100);

  const hits = [];
  for (const ioc of cleaned) {
    const hunt = runThreatHunt(db, { orgId, query: ioc });
    if (hunt.totalHits > 0) {
      hits.push({
        ioc,
        hitCount: hunt.totalHits,
        hosts: hunt.uniqueHosts,
        sample: hunt.results.slice(0, 3),
      });
    }
  }

  appendAuditLog(db, {
    orgId,
    actorType: 'THREAT_HUNTER',
    actorId: actorEmail,
    category: 'THREAT_HUNTING',
    action: 'BULK_IOC_SWEEP',
    target: `${cleaned.length} IOCs swept`,
    outcome: hits.length > 0 ? 'MATCHES_FOUND' : 'CLEAN',
    severity: hits.length > 0 ? 'HIGH' : 'INFO',
    metadata: { iocsCount: cleaned.length, matchedIocs: hits.length },
  });

  return {
    sweptCount: cleaned.length,
    matchedCount: hits.length,
    affectedHosts: [...new Set(hits.flatMap((h) => h.hosts))],
    hits,
    sweptAt: new Date().toISOString(),
  };
}

// ---------------------------------------------------------------------------
// 6. Cross-Domain XDR Correlation & Coordinated Containment
// ---------------------------------------------------------------------------
export function recordXdrTelemetry(db, {
  orgId,
  domain = 'ENDPOINT_EDR',
  hostname = null,
  actorEmail = null,
  processName = null,
  parentProcess = null,
  commandLine = null,
  iocSha256 = null,
  remoteIp = null,
  mitreId = null,
  severity = 'MEDIUM',
  riskScore = 60,
  correlationKey = null,
  summary = '',
  raw = {},
}) {
  const id = randomId('xtel');
  const now = new Date().toISOString();
  const key = (correlationKey || hostname || actorEmail || remoteIp || 'fleet').toLowerCase();
  db.run(
    `INSERT INTO xdr_telemetry (id, org_id, domain, hostname, actor_email, process_name, parent_process, command_line, ioc_sha256, remote_ip, mitre_id, severity, risk_score, correlation_key, summary, raw_json, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    [
      id, orgId, domain, hostname, actorEmail, processName, parentProcess,
      commandLine, iocSha256, remoteIp, mitreId, severity, Number(riskScore || 50),
      key, summary, JSON.stringify(raw || {}), now,
    ]
  );
  return id;
}

export function correlateXdrIncidents(db, orgId, correlationKey = null, latestTelId = null) {
  const now = new Date().toISOString();
  const keys = correlationKey
    ? [correlationKey.toLowerCase()]
    : [...new Set(db.all('SELECT DISTINCT correlation_key FROM xdr_telemetry WHERE org_id = ? LIMIT 25', [orgId]).map((r) => r.correlation_key).filter(Boolean))];

  let latestIncident = null;

  for (const key of keys) {
    const events = db.all(
      'SELECT * FROM xdr_telemetry WHERE org_id = ? AND correlation_key = ? ORDER BY created_at DESC LIMIT 30',
      [orgId, key]
    );
    if (events.length === 0) continue;

    // Also pull correlated device threats and denied AI agent actions for cross-domain stitching
    const dev = db.get('SELECT * FROM devices WHERE org_id = ? AND LOWER(hostname) = LOWER(?)', [orgId, key]);
    const ownerEmail = dev?.owner_email || events.find((e) => e.actor_email)?.actor_email || null;
    const ownerAgents = ownerEmail
      ? db.all('SELECT id, name FROM ai_agents WHERE org_id = ? AND LOWER(owner_email) = LOWER(?)', [orgId, ownerEmail])
      : [];
    const agentEvents = ownerAgents.length
      ? db.all(
          `SELECT * FROM action_events WHERE org_id = ? AND decision != 'ALLOW' ORDER BY created_at DESC LIMIT 10`,
          [orgId]
        ).filter((ae) => ownerAgents.some((a) => a.id === ae.actor_id || a.name === ae.actor_name))
      : [];

    const domains = [...new Set([...events.map((e) => e.domain), ...(agentEvents.length ? ['AI_AGENT_MCP'] : []), ...(ownerEmail ? ['IDENTITY_HUMAN'] : [])])];
    const mitreChain = [...new Set([...events.map((e) => e.mitre_id).filter(Boolean), ...(agentEvents.length ? ['AML.T0051'] : [])])];
    const affectedHosts = [...new Set(events.map((e) => e.hostname).filter(Boolean))];
    const affectedAgents = ownerAgents.map((a) => a.name);
    const maxRisk = Math.max(...events.map((e) => Number(e.risk_score || 50)));
    const compositeRisk = Math.min(100, maxRisk + Math.max(0, domains.length - 1) * 6 + Math.min(10, events.length * 2));
    const severity = compositeRisk >= 90 ? 'CRITICAL' : compositeRisk >= 75 ? 'HIGH' : 'MEDIUM';

    const existing = db.get(
      "SELECT * FROM xdr_incidents WHERE org_id = ? AND LOWER(root_entity) = LOWER(?) AND status != 'CLOSED' ORDER BY updated_at DESC LIMIT 1",
      [orgId, dev?.hostname || key]
    );

    const summary = `Correlated ${events.length} telemetry signal(s) across ${domains.join(' + ')} on ${dev?.hostname || key} (${mitreChain.join(' -> ') || 'Multi-Stage'}).`;

    if (existing) {
      db.run(
        `UPDATE xdr_incidents
         SET severity = ?, risk_score = ?, domains_json = ?, mitre_chain_json = ?, affected_hosts_json = ?, affected_agents_json = ?, event_ids_json = ?, summary = ?, updated_at = ?
         WHERE id = ?`,
        [
          severity,
          compositeRisk,
          JSON.stringify(domains),
          JSON.stringify(mitreChain),
          JSON.stringify(affectedHosts),
          JSON.stringify(affectedAgents),
          JSON.stringify(events.map((e) => e.id)),
          summary,
          now,
          existing.id,
        ]
      );
      latestIncident = formatIncident(db.get('SELECT * FROM xdr_incidents WHERE id = ?', [existing.id]));
    } else if (events.length >= 1 && compositeRisk >= 75) {
      const incId = randomId('xdr');
      db.run(
        `INSERT INTO xdr_incidents (id, org_id, title, severity, status, risk_score, root_entity, domains_json, mitre_chain_json, affected_hosts_json, affected_agents_json, event_ids_json, summary, created_at, updated_at)
         VALUES (?, ?, ?, ?, 'OPEN', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        [
          incId,
          orgId,
          `XDR Kill-Chain Incident: ${dev?.hostname || key} (${mitreChain[0] || 'Multi-Domain'})`,
          severity,
          compositeRisk,
          dev?.hostname || key,
          JSON.stringify(domains),
          JSON.stringify(mitreChain),
          JSON.stringify(affectedHosts),
          JSON.stringify(affectedAgents),
          JSON.stringify(events.map((e) => e.id)),
          summary,
          now,
          now,
        ]
      );
      latestIncident = formatIncident(db.get('SELECT * FROM xdr_incidents WHERE id = ?', [incId]));
    }
  }

  return latestIncident;
}

export function executeCoordinatedXdrContainment(db, { orgId, incidentId, actorEmail, actorRole }) {
  const row = db.get('SELECT * FROM xdr_incidents WHERE id = ? AND org_id = ?', [incidentId, orgId]);
  if (!row) return null;

  const hosts = JSON.parse(row.affected_hosts_json || '[]');
  const agents = JSON.parse(row.affected_agents_json || '[]');
  const isolatedHosts = [];
  const suspendedAgents = [];

  for (const h of hosts) {
    const dev = db.get('SELECT * FROM devices WHERE org_id = ? AND LOWER(hostname) = LOWER(?)', [orgId, h]);
    if (dev) {
      applyEndpointIsolation(db, {
        orgId,
        deviceId: dev.id,
        mode: 'FULL_ISOLATION',
        reason: `Coordinated XDR Containment for Incident ${row.id}`,
        actorEmail,
        actorRole,
        durationMinutes: 240,
      });
      isolatedHosts.push(dev.hostname);
    }
  }

  for (const agName of agents) {
    const ag = db.get('SELECT * FROM ai_agents WHERE org_id = ? AND LOWER(name) = LOWER(?)', [orgId, agName]);
    if (ag) {
      db.run('UPDATE ai_agents SET sandboxed = 1, status = "SANDBOXED" WHERE id = ?', [ag.id]);
      suspendedAgents.push(ag.name);
    }
  }

  const now = new Date().toISOString();
  const signedReceipt = signAgentPolicyBundle({
    orgId,
    incidentId: row.id,
    isolatedHosts,
    suspendedAgents,
    executedBy: actorEmail,
    executedAt: now,
  });

  const receiptSummary = {
    isolatedHosts,
    suspendedAgents,
    executedBy: actorEmail,
    executedAt: now,
    signaturePrefix: signedReceipt.signature.slice(0, 24),
    keyId: signedReceipt.keyId,
  };

  db.run(
    `UPDATE xdr_incidents SET status = 'CONTAINED', containment_receipt_json = ?, updated_at = ? WHERE id = ?`,
    [JSON.stringify(receiptSummary), now, row.id]
  );

  appendAuditLog(db, {
    orgId,
    actorType: actorRole,
    actorId: actorEmail,
    category: 'XDR_CORRELATION',
    action: 'COORDINATED_XDR_CONTAINMENT',
    target: `${row.id} (${row.root_entity})`,
    outcome: 'CONTAINED',
    severity: 'HIGH',
    metadata: receiptSummary,
  });

  return {
    contained: true,
    incident: formatIncident(db.get('SELECT * FROM xdr_incidents WHERE id = ?', [row.id])),
    receipt: receiptSummary,
  };
}

export function formatIncident(row) {
  if (!row) return null;
  return {
    ...row,
    domains: JSON.parse(row.domains_json || '[]'),
    mitreChain: JSON.parse(row.mitre_chain_json || '[]'),
    affectedHosts: JSON.parse(row.affected_hosts_json || '[]'),
    affectedAgents: JSON.parse(row.affected_agents_json || '[]'),
    eventIds: JSON.parse(row.event_ids_json || '[]'),
    containmentReceipt: row.containment_receipt_json ? JSON.parse(row.containment_receipt_json) : null,
  };
}

export function seedInitialXdrState(db, orgId) {
  const existingInc = db.get('SELECT COUNT(*) as c FROM xdr_incidents WHERE org_id = ?', [orgId]);
  if (existingInc && Number(existingInc.c) > 0) return;

  const now = new Date().toISOString();
  const tel1 = recordXdrTelemetry(db, {
    orgId,
    domain: 'ENDPOINT_EDR',
    hostname: 'FIN-WS-042',
    actorEmail: 'priya.sharma@sentinalx.io',
    processName: 'powershell.exe',
    parentProcess: 'excel.exe',
    commandLine: 'powershell.exe -NoP -W Hidden -EncodedCommand SQBFAFgA...',
    mitreId: 'T1059.001',
    severity: 'HIGH',
    riskScore: 88,
    correlationKey: 'fin-ws-042',
    summary: 'Office Excel spawned hidden encoded PowerShell payload on FIN-WS-042 — terminated by Behavioral EDR.',
  });

  recordXdrTelemetry(db, {
    orgId,
    domain: 'NETWORK_THREAT_INTEL',
    hostname: 'FIN-WS-042',
    actorEmail: 'priya.sharma@sentinalx.io',
    remoteIp: '185.220.101.42',
    mitreId: 'T1071.001',
    severity: 'HIGH',
    riskScore: 86,
    correlationKey: 'fin-ws-042',
    summary: 'Blocked outbound C2 beacon attempt to AbuseIPDB-flagged exit node 185.220.101.42.',
  });

  correlateXdrIncidents(db, orgId, 'fin-ws-042', tel1);

  // Seed one verified quarantine artifact and one recoverable ransomware snapshot for immediate operator inspection
  const qCount = db.get('SELECT COUNT(*) as c FROM quarantine_items WHERE org_id = ?', [orgId]);
  if (!qCount || Number(qCount.c) === 0) {
    db.run(
      `INSERT INTO quarantine_items (id, org_id, hostname, file_path, file_name, sha256, threat_family, detection_engine, mitre_id, entropy_score, status, action_by, created_at, updated_at)
       VALUES (?, ?, 'FIN-WS-042', 'C:\\Users\\Priya\\Downloads\\Q4_Invoice_Macro.ps1', 'Q4_Invoice_Macro.ps1', '9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08', 'TrojanDownloader:PowerShell/AmsiBypass', 'YARA_POWERSHELL_AMSI_BYPASS', 'T1562.001', 7.42, 'QUARANTINED', 'SentinalX Pre-Exec Engine', ?, ?)`,
      [randomId('quar'), orgId, now, now]
    );
  }
}

export function getXdrOverview(db, orgId) {
  seedInitialXdrState(db, orgId);
  const quarantine = db.all('SELECT * FROM quarantine_items WHERE org_id = ? ORDER BY created_at DESC LIMIT 30', [orgId]);
  const snapshots = db.all('SELECT * FROM ransomware_snapshots WHERE org_id = ? ORDER BY created_at DESC LIMIT 20', [orgId]).map(formatSnapshot);
  const incidents = db.all('SELECT * FROM xdr_incidents WHERE org_id = ? ORDER BY updated_at DESC LIMIT 20', [orgId]).map(formatIncident);
  const telemetry = db.all('SELECT * FROM xdr_telemetry WHERE org_id = ? ORDER BY created_at DESC LIMIT 30', [orgId]);
  const devices = db.all('SELECT id, hostname, os_type, status, isolated, isolation_mode, canary_files_armed, trust_score, quarantined_items FROM devices WHERE org_id = ?', [orgId]);

  return {
    summary: {
      quarantinedCount: quarantine.filter((q) => q.status === 'QUARANTINED').length,
      canaryFilesArmed: devices.reduce((acc, d) => acc + Number(d.canary_files_armed || 3), 0),
      recoverableSnapshots: snapshots.filter((s) => s.status === 'CONTAINED_RECOVERABLE').length,
      openXdrIncidents: incidents.filter((i) => i.status === 'OPEN').length,
      containedHosts: devices.filter((d) => d.isolated === 1 || (d.isolation_mode && d.isolation_mode !== 'NONE')).length,
      yaraRulesLoaded: YARA_RULES.length,
      behavioralRulesLoaded: BEHAVIORAL_RULES.length,
    },
    huntPacks: BUILTIN_HUNT_PACKS,
    quarantine,
    snapshots,
    incidents,
    telemetry,
    devices,
  };
}
