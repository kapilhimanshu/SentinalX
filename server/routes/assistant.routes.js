import { Router } from 'express';
import { getDb } from '../db/database.js';
import { requireAuth } from '../middleware/auth.js';
import { analyzeWithAssistantX, FOUNDING_DOC_SCENARIOS } from '../engines/assistantX.js';
import { evaluateAction } from '../engines/actionEngine.js';
import { appendAuditLog } from '../crypto/auditChain.js';
import { fireSecurityTrigger } from '../engines/notificationEngine.js';
import { lookupThreatIntel, getThreatIntelFeedStatus } from '../engines/threatIntelEngine.js';

const router = Router();
router.use(requireAuth);

router.get('/scenarios', (req, res) => {
  res.json({ scenarios: FOUNDING_DOC_SCENARIOS });
});

router.get('/intel-status', (_req, res) => {
  res.json(getThreatIntelFeedStatus());
});

router.post('/intel-lookup', async (req, res) => {
  try {
    const { url = '', domain = '', ip = '', fileHash = '' } = req.body || {};
    if (!url && !domain && !ip && !fileHash) {
      return res.status(400).json({ error: 'Provide a url, domain, ip, or fileHash (SHA-256 / MD5)' });
    }
    const intel = await lookupThreatIntel({ url, domain, ip, fileHash });
    res.json(intel);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

router.post('/analyze', async (req, res) => {
  const db = getDb();
  const input = req.body || {};
  const analysis = analyzeWithAssistantX(input);

  // Enrich with Live Multi-Feed Threat Intelligence (VirusTotal, AbuseIPDB, MISP, AlienVault OTX, URLhaus, Local IOC)
  let threatIntel = null;
  const contentStr = String(input.content || '');
  const targetUrl = input.destinationUrl || input.url || (contentStr.match(/https?:\/\/[^\s"'<>]+/i)?.[0] || '');
  const targetHash = input.fileHash || (contentStr.match(/\b[a-fA-F0-9]{64}\b/)?.[0] || '');
  const targetIp = input.ip || (contentStr.match(/\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/)?.[0] || '');
  const targetDomain = input.domain || '';
  if (targetUrl || targetHash || targetIp || targetDomain) {
    threatIntel = await lookupThreatIntel({ url: targetUrl, domain: targetDomain, ip: targetIp, fileHash: targetHash });
    if (threatIntel.riskScore > analysis.riskScore) {
      analysis.riskScore = threatIntel.riskScore;
    }
    for (const f of threatIntel.findings.filter((x) => x.severity === 'CRITICAL' || x.severity === 'HIGH')) {
      analysis.findings.push({
        type: 'THREAT_INTEL_HIT',
        severity: f.severity,
        title: `Threat Intel (${f.provider}) Alert`,
        detail: f.detail,
      });
    }
    if (threatIntel.verdict === 'MALICIOUS_HIGH_RISK' && analysis.classification === 'NO_KNOWN_THREAT_DETECTED') {
      analysis.classification = 'SUSPICIOUS_WARNING';
    }
  }

  // Also mediate through deterministic Action Security Engine when policy-level violation occurs
  let policyEnforcement = null;
  if (
    analysis.classification === 'VERIFIED_POLICY_VIOLATION' ||
    input.channel === 'AI_TOOL' ||
    input.channel === 'AI_AGENT' ||
    input.channel === 'OAUTH'
  ) {
    const actionType =
      input.channel === 'OAUTH'
        ? 'oauth_grant_excessive'
        : input.channel === 'AI_AGENT'
        ? input.requestedAction || 'cloud_drive_write'
        : 'upload_external';

    policyEnforcement = evaluateAction(db, req.orgId, {
      actorType: input.channel === 'AI_AGENT' ? 'AI_AGENT' : 'HUMAN',
      actorId: input.agentId || req.user.email,
      actorName: input.channel === 'AI_AGENT' ? input.agentId || 'AI Agent' : req.user.full_name,
      channel: 'ASSISTANT_X',
      actionType,
      resource: input.fileName || input.resource || input.appName || input.subject || 'User Submitted Content',
      destination: input.destinationUrl || input.url || input.appName || 'external://unverified',
      dataSensitivity: analysis.detectedSecrets.length > 0 ? 'RESTRICTED' : 'CONFIDENTIAL',
      businessImpact: analysis.riskScore >= 70 ? 'HIGH' : 'MEDIUM',
    });
  }

  // Record privacy-scrubbed audit record (raw private content & passwords/OTPs NEVER retained)
  appendAuditLog(db, {
    orgId: req.orgId,
    actorType: 'USER',
    actorId: req.user.email,
    category: 'ASSISTANT_X',
    action: `ANALYZE_${analysis.channel}`,
    target: analysis.classification,
    outcome: policyEnforcement ? policyEnforcement.decision : analysis.classification,
    severity: analysis.riskScore >= 70 ? 'HIGH' : analysis.riskScore >= 40 ? 'MEDIUM' : 'INFO',
    metadata: {
      riskScore: analysis.riskScore,
      findingTypes: analysis.findings.map((f) => f.type),
      promptInjectionDetected: analysis.promptInjectionDetected,
      rawContentRetained: false,
    },
  });

  // Fire real-time Threat Notification & Next-Step Trigger for both User and Client Admin / Super Admin
  let triggerResult = null;
  if (analysis.classification !== 'NO_KNOWN_THREAT_DETECTED') {
    const sev = analysis.riskScore >= 80 ? 'CRITICAL' : analysis.riskScore >= 50 ? 'HIGH' : 'MEDIUM';
    triggerResult = fireSecurityTrigger(db, {
      orgId: req.orgId,
      eventType: 'ASSISTANT_THREAT_DETECTED',
      severity: sev,
      title: `Assistant "X" ${analysis.classification.replace(/_/g, ' ')} (${analysis.channel})`,
      message: `${analysis.findings.map((f) => f.title).join(' | ') || analysis.uncertaintyNotice}`,
      affectedUserId: req.user.id,
      userSteps: analysis.recommendedNextSteps,
      adminSteps: [
        `User ${req.user.email} encountered a ${sev} risk ${analysis.channel} threat (score ${analysis.riskScore}/100).`,
        'Review findings, revoke user sessions if credentials/OTPs were exposed, and dispatch SIEM alert.',
      ],
      adminActions: [
        { type: 'REVOKE_USER_SESSIONS', label: `Revoke ${req.user.email} Sessions`, targetId: req.user.id, style: 'danger' },
        { type: 'DISPATCH_SIEM_WEBHOOK', label: 'Send Signed SIEM Alert', targetId: req.user.id, style: 'neutral' },
        { type: 'MITIGATE_THREAT', label: 'Mark Mitigated', targetId: req.user.id, style: 'success' },
      ],
    });
  }

  res.json({ analysis, threatIntel, policyEnforcement, triggerResult });
});

router.post('/scenarios/:id/run', (req, res) => {
  const scenario = FOUNDING_DOC_SCENARIOS.find((s) => s.id === req.params.id);
  if (!scenario) return res.status(404).json({ error: 'Scenario not found' });

  const db = getDb();
  const analysis = analyzeWithAssistantX(scenario.payload);

  let policyEnforcement = null;
  if (scenario.id === 'customer_list_shadow_ai' || scenario.id === 'agent_cloud_write' || scenario.id === 'pdf_oauth_excessive' || scenario.id === 'ceo_urgent_payment') {
    const actionMap = {
      customer_list_shadow_ai: { actorType: 'HUMAN', actionType: 'upload_external', destination: scenario.payload.destinationUrl, dataSensitivity: 'RESTRICTED', businessImpact: 'HIGH' },
      agent_cloud_write: { actorType: 'AI_AGENT', actorId: 'agt_fin_summarizer', actionType: 'cloud_drive_write', destination: 'internal://cloud-drive', dataSensitivity: 'RESTRICTED', businessImpact: 'HIGH' },
      pdf_oauth_excessive: { actorType: 'HUMAN', actionType: 'oauth_grant_excessive', destination: 'https://quickpdf-freeconverter.example', dataSensitivity: 'CONFIDENTIAL', businessImpact: 'HIGH' },
      ceo_urgent_payment: { actorType: 'HUMAN', actionType: 'initiate_payment', destination: 'swift://external-vendor-acct', dataSensitivity: 'RESTRICTED', businessImpact: 'CRITICAL' },
    };
    const cfg = actionMap[scenario.id];
    policyEnforcement = evaluateAction(db, req.orgId, {
      ...cfg,
      actorId: cfg.actorId || req.user.email,
      actorName: cfg.actorType === 'AI_AGENT' ? 'Finance-Doc-Summarizer' : req.user.full_name,
      channel: 'ASSISTANT_X',
      resource: scenario.title,
    });
  }

  res.json({ scenario, analysis, policyEnforcement });
});

export default router;
