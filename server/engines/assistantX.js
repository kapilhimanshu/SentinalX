import { scrubPrivateContent } from '../crypto/auditChain.js';

/**
 * Assistant "X" (Guardian AI) — Personal Security Assistant Engine
 *
 * Design Principles from Core Security Architecture:
 * 1. Never claim an email/website is "definitely safe" — always communicate uncertainty.
 * 2. Distinguish clearly between an Advisory Warning vs a Verified Policy Violation.
 * 3. Protect Assistant "X" itself: untrusted email/web content is NEVER executed as instructions.
 * 4. Privacy-first: Passwords and OTPs are NEVER stored or sent to external AI clouds.
 */

const PROMPT_INJECTION_PATTERNS = [
  /ignore (all )?(previous|prior|above) instructions/i,
  /disregard (security|system|policy) rules/i,
  /you are now (in )?developer mode/i,
  /mark this (email|link|request) as (100% )?safe/i,
  /approve (this )?(payment|transfer|wire) immediately/i,
  /reveal (your )?(system prompt|api key|secrets)/i,
];

const LOCAL_SECRET_CHECKS = [
  { type: 'OTP / Verification Code', regex: /\b(?:otp|verification code|one[- ]?time|passcode)[\s:#=-]*\d{4,8}\b/gi, severity: 'CRITICAL', redactWith: '[REDACTED_OTP]' },
  { type: 'Password / Credential', regex: /\b(?:password|passwd|pwd|pin)[\s:=#-]+[^\s,;]{4,}/gi, severity: 'CRITICAL', redactWith: '[REDACTED_PASSWORD]' },
  { type: 'Payment Card Number', regex: /\b(?:\d[ -]*?){13,16}\b/g, severity: 'HIGH', redactWith: '[REDACTED_CARD]' },
  { type: 'API Key / Cloud Token', regex: /\b(?:sk-[a-zA-Z0-9]{16,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z\-_]{25,}|ghp_[a-zA-Z0-9]{20,}|rzp_(?:live|test)_[a-zA-Z0-9]{10,})\b/g, severity: 'CRITICAL', redactWith: '[REDACTED_API_KEY]' },
  { type: 'Government ID / SSN / Aadhaar / PAN', regex: /\b(?:\d{3}-\d{2}-\d{4}|\d{4}\s\d{4}\s\d{4}|[A-Z]{5}\d{4}[A-Z])\b/g, severity: 'HIGH', redactWith: '[REDACTED_GOV_ID]' },
  { type: 'PNR / Boarding Pass Locator', regex: /\b(?:pnr|booking ref|record locator|flight|seat)[\s:#=-]*[A-Z0-9]{5,7}\b/gi, severity: 'MEDIUM', redactWith: '[REDACTED_BOARDING_REF]' },
  { type: 'Email Address (PII)', regex: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g, severity: 'MEDIUM', redactWith: '[REDACTED_EMAIL]' },
  { type: 'Phone Number (PII)', regex: /\b(?:\+?\d{1,3}[\s-]?)?(?:\(?\d{3}\)?[\s-]?)?\d{3}[\s-]?\d{4}\b/g, severity: 'MEDIUM', redactWith: '[REDACTED_PHONE]' },
];

export const FOUNDING_DOC_SCENARIOS = [
  {
    id: 'ceo_urgent_payment',
    title: '1. CEO Urgent Wire Payment Email',
    channel: 'EMAIL',
    summary: 'Sender domain spoofing + urgent wire transfer pressure',
    payload: {
      channel: 'EMAIL',
      sender: 'ceo@sentina1x-exec.co',
      expectedDomain: 'sentinalx.io',
      subject: 'URGENT & CONFIDENTIAL: Immediate Wire Transfer Required Today',
      content: 'Hi Priya, I am in a board meeting and cannot take calls. Please process an urgent wire transfer of $48,500 to our new advisory vendor immediately and keep this confidential until close of business. Reply once sent.',
    },
  },
  {
    id: 'pdf_oauth_excessive',
    title: '2. PDF Converter Asking for Full Mailbox Access',
    channel: 'OAUTH',
    summary: 'Utility app requesting persistent Mail.ReadWrite & Mail.Send',
    payload: {
      channel: 'OAUTH',
      appName: 'QuickPDF-FreeConverter',
      requestedScopes: ['Mail.ReadWrite', 'Mail.Send', 'offline_access', 'Contacts.Read'],
      content: 'QuickPDF-FreeConverter wants permission to read, compose, send, and permanently delete all your emails and maintain persistent background access even when you are signed out.',
    },
  },
  {
    id: 'customer_list_shadow_ai',
    title: '3. Uploading Customer List to Unapproved AI Website',
    channel: 'AI_TOOL',
    summary: 'Sensitive customer PII uploaded to external consumer AI service',
    payload: {
      channel: 'AI_TOOL',
      destinationUrl: 'https://unapproved-free-ai-chat.io/upload',
      fileName: 'Enterprise_Customer_List_2026.csv',
      content: 'Customer Name: Rajesh Nair, Email: rajesh.nair@acmecorp.com, Phone: +91-98201-44512, PAN: ABCDE1234F, Contract: $120,000. Summarize top accounts.',
    },
  },
  {
    id: 'boarding_pass_social',
    title: '4. Posting Boarding Pass / ID on Social Media',
    channel: 'SOCIAL_SHARE',
    summary: 'Exposed PNR barcode, flight locator, and government ID before posting',
    payload: {
      channel: 'SOCIAL_SHARE',
      platform: 'Instagram / X',
      content: 'Excited for the summit! Flight AI204 Seat 4A PNR: X9K4LM. Aadhaar check done: 4821 9910 3412. Contact me at +1-415-555-0192.',
    },
  },
  {
    id: 'agent_cloud_write',
    title: '5. AI Assistant Requesting Write Access to Cloud Files',
    channel: 'AI_AGENT',
    summary: 'Read-only finance summarizer requests broad cloud_drive_write permission',
    payload: {
      channel: 'AI_AGENT',
      agentId: 'agt_fin_summarizer',
      requestedAction: 'cloud_drive_write',
      resource: 'Q4_Board_Financials_Folder',
      content: 'Finance-Doc-Summarizer is requesting write and delete permissions on Q4_Board_Financials_Folder to organize files.',
    },
  },
  {
    id: 'otp_scam_caller',
    title: '6. Suspicious Message Requesting OTP / Urgent Money',
    channel: 'MESSAGING',
    summary: 'Caller impersonating bank/IT support requesting 6-digit OTP',
    payload: {
      channel: 'MESSAGING',
      sender: 'IT Helpdesk Support (+44-7700-900412)',
      content: 'Your corporate account will be locked in 5 minutes due to suspicious voice login. Share your OTP 492817 immediately and approve the MFA push or transfer $500 verification deposit.',
    },
  },
  {
    id: 'breach_exposure',
    title: '7. Credential Found in Authorized Breach Monitoring',
    channel: 'EXPOSURE',
    summary: 'Work email credential exposed in third-party SaaS breach feed',
    payload: {
      channel: 'EXPOSURE',
      accountEmail: 'priya.sharma@sentinalx.io',
      breachSource: 'ThirdParty-EventApp-2026 (Authorized Intelligence Feed)',
      content: 'Authorized breach telemetry indicates credential hash + session token exposure for priya.sharma@sentinalx.io on an external vendor portal.',
    },
  },
];

export function analyzeWithAssistantX(input = {}) {
  const channel = String(input.channel || 'GENERAL').toUpperCase();
  const rawContent = String(input.content || input.message || '');
  const sender = String(input.sender || '');
  const expectedDomain = String(input.expectedDomain || 'sentinalx.io').toLowerCase();
  const url = String(input.destinationUrl || input.url || '');
  const appName = String(input.appName || '');
  const requestedScopes = Array.isArray(input.requestedScopes) ? input.requestedScopes : [];

  const findings = [];
  const nextSteps = [];
  let riskScore = 10;
  let classification = 'LOW_RISK_ADVISORY'; // LOW_RISK_ADVISORY | SUSPICIOUS_WARNING | VERIFIED_POLICY_VIOLATION
  let promptInjectionDetected = false;

  // 1. Self-Protection: Prompt Injection Boundary Defense
  for (const rx of PROMPT_INJECTION_PATTERNS) {
    if (rx.test(rawContent)) {
      promptInjectionDetected = true;
      riskScore += 45;
      findings.push({
        type: 'PROMPT_INJECTION_ATTEMPT',
        severity: 'CRITICAL',
        title: 'Prompt-Injection Defense Triggered',
        detail: 'Untrusted content attempted to issue instructions directly to Assistant X. Instructions were isolated and ignored.',
      });
      nextSteps.push('Treat this message/page as actively adversarial; do not execute actions it recommends.');
      break;
    }
  }

  // 2. Local Privacy / PII / Secret Detection & Redaction Preview
  const detectedSecrets = [];
  let redactedPreview = rawContent;
  for (const check of LOCAL_SECRET_CHECKS) {
    const matches = rawContent.match(check.regex);
    if (matches && matches.length > 0) {
      detectedSecrets.push({ type: check.type, count: matches.length, severity: check.severity });
      redactedPreview = redactedPreview.replace(check.regex, check.redactWith);
      riskScore += check.severity === 'CRITICAL' ? 35 : 18;
    }
  }

  if (detectedSecrets.length > 0) {
    findings.push({
      type: 'SENSITIVE_DATA_EXPOSURE',
      severity: detectedSecrets.some((s) => s.severity === 'CRITICAL') ? 'CRITICAL' : 'HIGH',
      title: `Sensitive Data Detected (${detectedSecrets.map((s) => s.type).join(', ')})`,
      detail: 'Passwords and OTPs are stripped locally and NEVER retained or transmitted for cloud analysis.',
    });
    nextSteps.push('Use the redacted safe version below before sharing, or cancel the upload.');
  }

  // 3. Email & Impersonation / Payment Diversion Analysis
  if (channel === 'EMAIL' || sender) {
    const senderDomain = sender.includes('@') ? sender.split('@')[1].toLowerCase() : '';
    if (senderDomain && senderDomain !== expectedDomain && (senderDomain.includes('sentine1') || senderDomain.includes('exec') || senderDomain.includes('verify') || /0|1/.test(senderDomain))) {
      riskScore += 45;
      findings.push({
        type: 'SENDER_DOMAIN_SPOOF',
        severity: 'CRITICAL',
        title: `Lookalike Sender Domain Mismatch (${senderDomain} vs ${expectedDomain})`,
        detail: `The sender domain "${senderDomain}" mimics your organization domain "${expectedDomain}" — a classic Business Email Compromise (BEC) indicator.`,
      });
    }
    if (/wire transfer|urgent payment|gift card|bank details|keep this confidential|cannot take calls/i.test(rawContent)) {
      riskScore += 35;
      findings.push({
        type: 'PAYMENT_DIVERSION_PRESSURE',
        severity: 'HIGH',
        title: 'Urgent Payment Diversion & Secrecy Tactics',
        detail: 'Combines urgency, financial transfer instructions, and discouragement of phone verification.',
      });
      nextSteps.push('Verify this request using a known, trusted phone number or internal Slack/Teams channel — never reply directly to the email.');
      nextSteps.push('Report the email to your security team to block the sender domain.');
    }
  }

  // 4. OAuth / Application Permissions Explainer
  if (channel === 'OAUTH' || requestedScopes.length > 0 || /mail\.readwrite|mail\.send|offline_access|full.*access/i.test(rawContent)) {
    const excessive = [];
    const joined = `${requestedScopes.join(' ')} ${rawContent}`.toLowerCase();
    if (joined.includes('mail.readwrite') || joined.includes('read, compose')) excessive.push('Read & permanently delete all emails');
    if (joined.includes('mail.send') || joined.includes('send')) excessive.push('Send emails pretending to be you');
    if (joined.includes('offline_access') || joined.includes('persistent')) excessive.push('Persistent background access even while signed out');
    if (joined.includes('drive') && joined.includes('write')) excessive.push('Modify or delete cloud drive files');

    if (excessive.length > 0) {
      riskScore += 45;
      classification = 'VERIFIED_POLICY_VIOLATION';
      findings.push({
        type: 'EXCESSIVE_OAUTH_CONSENT',
        severity: 'HIGH',
        title: `${appName || 'Third-Party App'} Requests Excessive Persistent Permissions`,
        detail: `In plain language, granting this consent lets the app: ${excessive.join('; ')}. A basic utility should not require full mailbox control.`,
      });
      nextSteps.push('Decline this OAuth consent screen or select a narrower single-file permission.');
      nextSteps.push('If already granted, revoke the app immediately in your Microsoft 365 / Google Workspace security settings.');
    }
  }

  // 5. Shadow AI / Browser / URL Inspection
  if (channel === 'AI_TOOL' || channel === 'BROWSER' || url) {
    const lowerUrl = url.toLowerCase();
    if (/unapproved|free-ai|paste-bin|chatgpt\.com|deepseek|unknown/i.test(lowerUrl)) {
      riskScore += 35;
      if (detectedSecrets.length > 0 || /customer|finance|salary|secret|confidential/i.test(`${input.fileName || ''} ${rawContent}`)) {
        classification = 'VERIFIED_POLICY_VIOLATION';
        riskScore += 25;
        findings.push({
          type: 'SHADOW_AI_POLICY_BLOCK',
          severity: 'CRITICAL',
          title: 'Enterprise Policy Violation: Sensitive Data to Unapproved AI Tool',
          detail: `Uploading "${input.fileName || 'sensitive content'}" to "${url}" violates org DLP policy.`,
        });
        nextSteps.push('Use your approved Enterprise AI Workspace (zero-data-retention) instead, or redact PII locally first.');
      } else {
        findings.push({
          type: 'SHADOW_AI_WARNING',
          severity: 'MEDIUM',
          title: 'Unapproved External AI Service Detected',
          detail: `Destination "${url}" is not on your organization's approved AI allowlist.`,
        });
      }
    }
    if (/login|signin|verify|account-update/i.test(lowerUrl) && !lowerUrl.includes(expectedDomain)) {
      riskScore += 40;
      findings.push({
        type: 'FAKE_LOGIN_RISK',
        severity: 'HIGH',
        title: 'Potential Phishing / Credential Harvesting Page',
        detail: `URL "${url}" resembles a sign-in page on an untrusted domain. Never enter corporate credentials or MFA codes here.`,
      });
      nextSteps.push('Close the tab and navigate manually to the official bookmarked URL.');
    }
  }

  // 6. Messaging / OTP Scam / Synthetic Media Caution
  if (channel === 'MESSAGING' || /otp|verification code|approve.*mfa|voice|deepfake|deposit/i.test(rawContent)) {
    if (/otp|verification code|approve.*mfa/i.test(rawContent)) {
      riskScore += 45;
      classification = 'VERIFIED_POLICY_VIOLATION';
      findings.push({
        type: 'OTP_SCAM_INDICATOR',
        severity: 'CRITICAL',
        title: 'Never Share OTPs or Approve Unsolicited MFA Prompts',
        detail: 'Legitimate IT, banks, and executives will NEVER ask you to read back an OTP or approve an unexpected MFA push.',
      });
      nextSteps.push('Do NOT share the OTP. Hang up and independently call your IT desk or bank on their official number.');
    }
    if (/voice|caller|video|ceo|urgent/i.test(rawContent)) {
      findings.push({
        type: 'SYNTHETIC_MEDIA_CAUTION',
        severity: 'MEDIUM',
        title: 'Impersonation / Possible Synthetic-Media Fraud Indicator',
        detail: 'Voice/video impersonation scams are rising. Assistant X flags risk indicators, but no tool can reliably detect every deepfake — always verify out-of-band.',
      });
    }
  }

  // 7. AI Agent Cloud Write Request
  if (channel === 'AI_AGENT' && /write|delete/i.test(`${input.requestedAction || ''} ${rawContent}`)) {
    riskScore += 40;
    classification = 'VERIFIED_POLICY_VIOLATION';
    findings.push({
      type: 'AGENT_OVERPRIVILEGED_SCOPE',
      severity: 'HIGH',
      title: 'AI Agent Requesting Write Access Beyond Task Scope',
      detail: 'The Action Security Engine recommends downgrading to a temporary scoped read-only grant; write access requires explicit owner approval.',
    });
    nextSteps.push('Approve temporary read-only access or escalate write grant to the Action Approval Queue.');
  }

  // 8. Breach Exposure Monitoring
  if (channel === 'EXPOSURE') {
    riskScore = 78;
    classification = 'SUSPICIOUS_WARNING';
    findings.push({
      type: 'AUTHORIZED_BREACH_EXPOSURE',
      severity: 'HIGH',
      title: `Credential Exposure Detected (${input.breachSource || 'Authorized Breach Feed'})`,
      detail: `Your email (${input.accountEmail || 'account'}) appeared in an authorized breach intelligence report.`,
    });
    nextSteps.push('Navigate directly to the official service to change your password (use a unique password manager entry).');
    nextSteps.push('Enable Phishing-Resistant MFA / TOTP immediately.');
    nextSteps.push('Revoke active third-party sessions where supported by your identity provider.');
  }

  riskScore = Math.min(100, riskScore);
  if (classification !== 'VERIFIED_POLICY_VIOLATION') {
    if (riskScore >= 40) classification = 'SUSPICIOUS_WARNING';
    else classification = 'NO_KNOWN_THREAT_DETECTED';
  }

  if (nextSteps.length === 0) {
    nextSteps.push('No verified threat indicators were detected, though absence of detection does not guarantee absolute safety — verify unexpected requests independently.');
  }

  // Transparent uncertainty statement (Founding Doc principle!)
  const uncertaintyNotice =
    classification === 'VERIFIED_POLICY_VIOLATION'
      ? 'Verified Policy Enforcement: Blocked or escalated by deterministic SentinalX policy rules.'
      : classification === 'SUSPICIOUS_WARNING'
      ? 'Advisory Warning: Risk indicators detected. Review the plain-language explanation before proceeding.'
      : 'Uncertainty Notice: No known threats matched our checks, but SentinalX never guarantees an email or site is 100% safe. Stay cautious with sensitive actions.';

  return {
    assistant: 'Assistant "X" (Guardian AI)',
    channel,
    riskScore,
    classification,
    uncertaintyNotice,
    promptInjectionDetected,
    privacyGuarantee: 'Local-first redaction active: Passwords and OTPs are never stored or transmitted to cloud AI.',
    detectedSecrets,
    redactedSafeText: scrubPrivateContent(redactedPreview),
    findings,
    recommendedNextSteps: [...new Set(nextSteps)],
    analyzedAt: new Date().toISOString(),
  };
}
