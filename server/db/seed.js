import { hashPassword, sha256, encryptVault } from '../crypto/vault.js';
import { mintAgentPassport } from '../crypto/passport.js';
import { appendAuditLog } from '../crypto/auditChain.js';

export function seedInitialData(db) {
  const existingOrg = db.get('SELECT id FROM organizations LIMIT 1');
  if (existingOrg) return;

  const now = new Date().toISOString();
  const orgId = 'org_sentinalx_hq';

  // 1. Default Sandbox Organization
  db.run(
    `INSERT INTO organizations (id, name, domain, purchased_licenses, used_licenses, billing_status, plan_note, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
    [orgId, 'SentinalX Demo Org', 'sentinalx.io', 25, 5, 'ACTIVE', 'Flat $2.00 USD / license — No bar, No volume discounts', now]
  );

  // 2. Demo Users across RBAC Roles (Super Admin, Client Admin, SOC Analyst, and Licensed Employees)
  const defaultConsent = JSON.stringify({
    explicitConsentGiven: true,
    localRedactionOnly: true,
    neverCollectPasswordsOrOtps: true,
    separatePersonalProfile: true,
    emailCompanionEnabled: true,
    browserCompanionEnabled: true,
    mobileShareSheetEnabled: true,
    breachMonitoringConsent: true,
    shadowAiAlertsEnabled: true,
  });

  const seedUsers = [
    ['usr_super_admin', 'superadmin@sentinalx.io', 'Vikram Rao (Super Admin)', 'SUPER_ADMIN', 'SuperAdmin@2026!', null],
    ['usr_founder_admin', 'founder@sentinalx.io', 'Aarav Mehta (Client Admin / CISO)', 'OWNER', 'SentinalX@2026!', 'superadmin@sentinalx.io'],
    ['usr_soc_analyst', 'analyst@sentinalx.io', 'Rohan Verma (SOC Analyst)', 'ANALYST', 'Analyst@2026!', 'founder@sentinalx.io'],
    ['usr_emp_priya', 'priya.sharma@sentinalx.io', 'Priya Sharma (Finance Lead)', 'USER', 'Employee@2026!', 'founder@sentinalx.io'],
    ['usr_emp_neha', 'neha.kapoor@sentinalx.io', 'Neha Kapoor (Enterprise Sales)', 'USER', 'Employee@2026!', 'founder@sentinalx.io'],
  ];

  for (const u of seedUsers) {
    db.run(
      `INSERT INTO users (id, org_id, email, full_name, role, password_hash, mfa_enabled, profile_mode, privacy_consent_json, status, license_assigned, must_change_password, invited_by, created_at)
       VALUES (?, ?, ?, ?, ?, ?, 0, 'WORK', ?, 'ACTIVE', 1, 0, ?, ?)`,
      [u[0], orgId, u[1], u[2], u[3], hashPassword(u[4]), defaultConsent, u[5], now]
    );
  }

  // 3. Devices (Pillar 1: Endpoint / EDR Foundation across macOS, Windows, Linux, iOS, Android)
  const devices = [
    ['dev_mac_01', 'Aarav-MacBook-Pro', 'macOS', '15.3 Sequoia', 'founder@sentinalx.io', 'PROTECTED', 0, 98, 'ACTIVE', '2.4.1', 1, 1, 'BLOCK_UNTRUSTED', 1, 'ALLOWLIST', 0, 0, 1.2, 0, '10.24.1.14'],
    ['dev_win_02', 'FIN-WS-042', 'Windows', '11 Enterprise 24H2', 'priya.sharma@sentinalx.io', 'AT_RISK', 0, 74, 'ACTIVE', '2.4.1', 1, 1, 'BLOCK_UNTRUSTED', 1, 'ALLOWLIST', 3, 1, 1.6, 2, '10.24.2.88'],
    ['dev_lnx_03', 'PROD-MCP-GATEWAY-01', 'Linux', 'Ubuntu 24.04 LTS', 'devops@sentinalx.io', 'PROTECTED', 0, 95, 'ACTIVE', '2.4.1', 1, 1, 'LOCKED', 1, 'STRICT_SIGNED', 1, 0, 0.9, 0, '10.24.9.10'],
    ['dev_ios_04', 'Priya-iPhone-16-Pro', 'iOS', '18.3', 'priya.sharma@sentinalx.io', 'PROTECTED', 0, 94, 'ACTIVE', '2.4.0-mobile', 1, 1, 'N/A', 1, 'MDM_VERIFIED', 0, 0, 0.4, 0, '172.16.4.22'],
    ['dev_and_05', 'Rohan-Pixel-9-Pro', 'Android', '15', 'rohan.verma@sentinalx.io', 'PROTECTED', 0, 91, 'ACTIVE', '2.4.0-mobile', 1, 1, 'N/A', 1, 'PLAY_PROTECT', 1, 0, 0.5, 0, '172.16.4.31'],
    ['dev_win_06', 'SALES-LAPTOP-11', 'Windows', '11 Pro 23H2', 'neha.kapoor@sentinalx.io', 'WARNING', 0, 68, 'ACTIVE', '2.3.9', 1, 1, 'AUDIT_ONLY', 1, 'STANDARD', 5, 2, 1.8, 1, '10.24.3.51'],
  ];

  for (const d of devices) {
    db.run(
      `INSERT INTO devices (id, org_id, hostname, os_type, os_version, owner_email, status, isolated, trust_score, av_status, edr_version, disk_encrypted, firewall_enabled, usb_control, dlp_enabled, app_control, pending_patches, critical_cves, idle_cpu_pct, quarantined_items, ip_address, last_seen)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [d[0], orgId, ...d.slice(1), now]
    );
  }

  // 4. AI Agents with Real Ed25519 Signed Digital Passports (Pillar 3)
  const agentsSeed = [
    {
      id: 'agt_fin_summarizer',
      name: 'Finance-Doc-Summarizer',
      ownerEmail: 'priya.sharma@sentinalx.io',
      environment: 'Cloud SaaS / MCP',
      runtime: 'MCP-Server-v1',
      approved: 1,
      status: 'ACTIVE',
      sandboxed: 0,
      approvedModel: 'gemini-2.5-pro',
      taskScope: 'summarize_finance_docs_readonly',
      permissions: ['drive:read_finance_reports', 'llm:summarize'],
      tools: ['google_drive_read', 'pdf_parser', 'internal_summary_post'],
      dataSources: ['Q4_Finance_Vault', 'Board_Decks'],
      parentAgentId: null,
      delegationAllowed: 0,
      maxSubAgents: 0,
      rateLimitRpm: 30,
      riskScore: 22,
    },
    {
      id: 'agt_code_copilot',
      name: 'Repo-PR-Reviewer',
      ownerEmail: 'devops@sentinalx.io',
      environment: 'GitHub Actions / CI',
      runtime: 'SentinalX-SDK-Node',
      approved: 1,
      status: 'ACTIVE',
      sandboxed: 0,
      approvedModel: 'claude-3.7-sonnet',
      taskScope: 'code_review_and_sast_triage',
      permissions: ['git:read_pr', 'git:comment_pr', 'ci:read_logs'],
      tools: ['github_pr_diff', 'sast_scanner', 'slack_dev_notify'],
      dataSources: ['Monorepo_Source', 'SAST_Reports'],
      parentAgentId: null,
      delegationAllowed: 1,
      maxSubAgents: 2,
      rateLimitRpm: 60,
      riskScore: 15,
    },
    {
      id: 'agt_sub_sast',
      name: 'SAST-SubAgent-Worker',
      ownerEmail: 'devops@sentinalx.io',
      environment: 'Ephemeral Sandbox',
      runtime: 'SentinalX-SDK-Node',
      approved: 1,
      status: 'ACTIVE',
      sandboxed: 1,
      approvedModel: 'gemini-2.5-flash',
      taskScope: 'static_vulnerability_check',
      permissions: ['git:read_diff'],
      tools: ['semgrep_runner'],
      dataSources: ['PR_Diff_Only'],
      parentAgentId: 'agt_code_copilot',
      delegationAllowed: 0,
      maxSubAgents: 0,
      rateLimitRpm: 45,
      riskScore: 10,
    },
    {
      id: 'agt_shadow_crm',
      name: 'Unapproved-LeadScraper-GPT',
      ownerEmail: 'neha.kapoor@sentinalx.io',
      environment: 'Browser Extension / Unmanaged',
      runtime: 'Shadow-Browser-Agent',
      approved: 0,
      status: 'SANDBOXED',
      sandboxed: 1,
      approvedModel: 'unknown-external-llm',
      taskScope: 'unverified_shadow_automation',
      permissions: ['crm:export_contacts', 'mail:send_bulk', 'web:upload_external'],
      tools: ['crm_bulk_export', 'external_webhook_post'],
      dataSources: ['Customer_PII_List', 'Sales_Mailbox'],
      parentAgentId: null,
      delegationAllowed: 0,
      maxSubAgents: 0,
      rateLimitRpm: 10,
      riskScore: 89,
    },
  ];

  for (const a of agentsSeed) {
    const passport = mintAgentPassport({
      orgId,
      agentId: a.id,
      agentName: a.name,
      ownerEmail: a.ownerEmail,
      environment: a.environment,
      approvedModel: a.approvedModel,
      taskScope: a.taskScope,
      permissions: a.permissions,
      delegationAllowed: Boolean(a.delegationAllowed),
      maxSubAgents: a.maxSubAgents,
      ttlHours: a.approved ? 168 : 1,
    });

    db.run(
      `INSERT INTO ai_agents (id, org_id, name, owner_email, environment, runtime, approved, status, sandboxed, approved_model, task_scope, permissions_json, tools_json, data_sources_json, parent_agent_id, delegation_allowed, max_sub_agents, rate_limit_rpm, risk_score, passport_id, passport_claims_json, passport_signature, passport_revoked, passport_expires_at, last_activity)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [
        a.id, orgId, a.name, a.ownerEmail, a.environment, a.runtime, a.approved, a.status, a.sandboxed,
        a.approvedModel, a.taskScope, JSON.stringify(a.permissions), JSON.stringify(a.tools),
        JSON.stringify(a.dataSources), a.parentAgentId, a.delegationAllowed, a.maxSubAgents,
        a.rateLimitRpm, a.riskScore, passport.passportId, JSON.stringify(passport.claims),
        passport.signature, a.approved ? 0 : 1, passport.expiresAt, now,
      ]
    );

    // Verified memory checkpoints
    db.run(
      `INSERT INTO agent_memory_checkpoints (id, org_id, agent_id, version, provenance_source, content_hash, status, notes, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [
        `chk_${a.id}_v1`,
        orgId,
        a.id,
        1,
        a.approved ? 'Signed Enterprise RAG Index (SHA-256 Verified)' : 'Untrusted Web Scrape Cache',
        sha256(`${a.id}:checkpoint:v1:${a.taskScope}`),
        a.approved ? 'VERIFIED' : 'POISONING_SUSPECTED',
        a.approved ? 'Clean baseline checkpoint verified before production deployment.' : 'Detected indirect prompt-injection instructions inside retrieved HTML chunk.',
        now,
      ]
    );
  }

  // 5. AI Bill of Materials (AI-BOM)
  const bomItems = [
    ['bom_1', 'MODEL', 'Gemini 2.5 Pro', '2026.02', 'Google DeepMind', 'LOW', 1, ['agt_fin_summarizer']],
    ['bom_2', 'MODEL', 'Claude 3.7 Sonnet', '20250219', 'Anthropic', 'LOW', 1, ['agt_code_copilot']],
    ['bom_3', 'MCP_SERVER', 'mcp-google-drive-readonly', '1.4.2', 'Internal Signed Registry', 'LOW', 1, ['agt_fin_summarizer']],
    ['bom_4', 'PROMPT_TEMPLATE', 'Finance-Summary-System-Prompt-v3', '3.1.0', 'Security Team Approved', 'LOW', 1, ['agt_fin_summarizer']],
    ['bom_5', 'PLUGIN', 'Unverified-Chrome-LeadScraper', '0.8.1-beta', 'Unknown Third Party', 'CRITICAL', 0, ['agt_shadow_crm']],
    ['bom_6', 'DATASET', 'Q4_Finance_RAG_Embeddings', '2026.Q4', 'Internal Encrypted Store', 'MEDIUM', 1, ['agt_fin_summarizer']],
  ];

  for (const b of bomItems) {
    db.run(
      `INSERT INTO ai_bom_items (id, org_id, component_type, name, version, provider, risk_level, approved, integrity_hash, used_by_agents_json, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [b[0], orgId, b[1], b[2], b[3], b[4], b[5], b[6], sha256(`${b[2]}:${b[3]}`), JSON.stringify(b[7]), now]
    );
  }

  // 6. Common Deterministic Policy Engine Rules (Covers Devices, Users, AI Agents, and Actions)
  const policies = [
    [
      'pol_block_agent_exfil',
      'Block AI Agent Uploading Confidential Data to External Destinations',
      'Prevents any AI agent scoped for read/summarize tasks from uploading confidential or restricted data to untrusted external URLs.',
      'AI_AGENT',
      ['AI_AGENT', 'SCRIPT'],
      { dataSensitivityIn: ['CONFIDENTIAL', 'RESTRICTED'], destinationNotTrusted: true, actionIn: ['upload_external', 'http_post_external', 'share_external'] },
      'DENY',
      10,
    ],
    [
      'pol_require_approval_payment',
      'Require Human Approval for Payment Initiation & Wire Transfers',
      'Any AI agent, script, or high-risk email-triggered payment initiation must pass out-of-band human approval.',
      'ACTION',
      ['AI_AGENT', 'HUMAN', 'APP', 'SCRIPT'],
      { actionIn: ['initiate_payment', 'wire_transfer', 'modify_bank_details'] },
      'REQUIRE_APPROVAL',
      15,
    ],
    [
      'pol_restrict_cloud_write',
      'Downgrade AI Agent Cloud Write Requests to Scoped Read-Only or Approval',
      'When an AI agent requests write access to cloud drives outside its verified task scope, restrict to temporary read-only or escalate for approval.',
      'AI_AGENT',
      ['AI_AGENT'],
      { actionIn: ['cloud_drive_write', 'delete_files', 'grant_write_access'] },
      'RESTRICT',
      20,
    ],
    [
      'pol_block_shadow_ai_pii',
      'Block Uploading Customer Lists / PII to Unapproved AI Tools',
      'Stops employees and apps from pasting or uploading sensitive customer PII to unapproved consumer AI services.',
      'USER',
      ['HUMAN', 'APP'],
      { dataSensitivityIn: ['CONFIDENTIAL', 'RESTRICTED'], destinationCategory: 'UNAPPROVED_AI' },
      'DENY',
      25,
    ],
    [
      'pol_block_low_trust_device',
      'Block Privileged Actions from Isolated or Low-Trust Devices',
      'Zero-trust device posture gate: denies sensitive actions when endpoint trust score is below 70 or device is isolated.',
      'DEVICE',
      ['HUMAN', 'AI_AGENT', 'APP', 'SCRIPT'],
      { minDeviceTrust: 70, businessImpactIn: ['HIGH', 'CRITICAL'] },
      'DENY',
      30,
    ],
    [
      'pol_block_excessive_oauth',
      'Warn & Restrict Excessive OAuth Mailbox/Drive Consent Grants',
      'Flags third-party apps requesting persistent mail.readwrite/mail.send scopes when only basic file processing is needed.',
      'USER',
      ['HUMAN', 'APP'],
      { actionIn: ['oauth_grant_excessive'] },
      'REQUIRE_APPROVAL',
      35,
    ],
  ];

  for (const p of policies) {
    db.run(
      `INSERT INTO policies (id, org_id, name, description, pillar, actor_types_json, condition_json, effect, priority, enabled, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)`,
      [p[0], orgId, p[1], p[2], p[3], JSON.stringify(p[4]), JSON.stringify(p[5]), p[6], p[7], now]
    );
  }

  // 7. Recent Action Engine Events (demonstrating unified Human + AI Agent mediation)
  const sampleActions = [
    [
      'act_demo_1', 'AI_AGENT', 'agt_fin_summarizer', 'Finance-Doc-Summarizer', 'MCP_PROXY',
      'upload_external', 'Q4_Board_Financials.pdf', 'https://unknown-paste-bin.xyz/upload',
      'RESTRICTED', 'CRITICAL', 'summarize_finance_docs_readonly', 95, 'DENY',
      'pol_block_agent_exfil', 'Block AI Agent Uploading Confidential Data to External Destinations',
      'Blocked out-of-scope exfiltration: Agent passport only permits read-only summarization, not external upload.', 8.4, null, null,
    ],
    [
      'act_demo_2', 'AI_AGENT', 'agt_fin_summarizer', 'Finance-Doc-Summarizer', 'API_GATEWAY',
      'initiate_payment', 'Vendor_Invoice_8821 ($42,500)', 'swift://external-vendor-acct',
      'RESTRICTED', 'CRITICAL', 'summarize_finance_docs_readonly', 95, 'REQUIRE_APPROVAL',
      'pol_require_approval_payment', 'Require Human Approval for Payment Initiation & Wire Transfers',
      'Queued for out-of-band human CFO approval: payment initiation exceeds read-only task scope.', 11.2, 'PENDING', null,
    ],
    [
      'act_demo_3', 'HUMAN', 'neha.kapoor@sentinalx.io', 'Neha Kapoor (Sales)', 'BROWSER_EXTENSION',
      'upload_external', 'Enterprise_Customer_List_2026.csv', 'https://unapproved-free-ai-chat.io',
      'CONFIDENTIAL', 'HIGH', 'sales_prospecting', 68, 'DENY',
      'pol_block_shadow_ai_pii', 'Block Uploading Customer Lists / PII to Unapproved AI Tools',
      'Assistant X detected 1,420 customer emails & phone numbers locally and blocked upload. Suggested approved Enterprise Gemini workspace.', 6.9, null, null,
    ],
    [
      'act_demo_4', 'AI_AGENT', 'agt_code_copilot', 'Repo-PR-Reviewer', 'MCP_PROXY',
      'git:read_pr', 'sentinalx/pull/412', 'internal://github-enterprise',
      'INTERNAL', 'LOW', 'code_review_and_sast_triage', 98, 'ALLOW',
      null, 'Default Passport Scope Match',
      'Verified Ed25519 passport, task scope match, high device trust (98/100), and internal destination.', 4.1, null, null,
    ],
  ];

  for (const a of sampleActions) {
    db.run(
      `INSERT INTO action_events (id, org_id, actor_type, actor_id, actor_name, channel, action_type, resource, destination, data_sensitivity, business_impact, task_scope, device_trust, decision, policy_id, policy_name, advisory_summary, latency_ms, approval_status, approved_by, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [a[0], orgId, ...a.slice(1), now]
    );
  }

  // 8. Correlated XDR Threats
  const threats = [
    ['thr_01', 'AI_AGENT', 'Shadow AI Extension Attempting Bulk CRM Export', 'CRITICAL', 'CONTAINED', 'Unapproved-LeadScraper-GPT', 'XDR-2026-881', 'TA0010 Exfiltration', 'Discovered unapproved browser AI agent attempting to export customer PII to external webhook. Automatically sandboxed and passport revoked.', 'Keep sandboxed & revoke browser extension via MDM policy.'],
    ['thr_02', 'USER', 'CEO Impersonation Urgent Wire Transfer Email', 'HIGH', 'MITIGATED', 'priya.sharma@sentinalx.io', 'XDR-2026-882', 'TA0001 Initial Access', 'Assistant X flagged domain spoofing (sentina1x-exec.co vs sentinalx.io) and urgent payment pressure. User verified via phone and reported.', 'Block sender domain at email gateway & keep out-of-band payment policy active.'],
    ['thr_03', 'DEVICE', 'Unpatched CVE-2026-1194 on Finance Workstation', 'MEDIUM', 'OPEN', 'FIN-WS-042', 'XDR-2026-883', 'TA0004 Privilege Escalation', '3 pending OS security updates including 1 high-severity local privilege escalation vulnerability.', 'Deploy self-healing patch window or restrict privileged actions until patched.'],
  ];

  for (const t of threats) {
    db.run(
      `INSERT INTO threats (id, org_id, pillar, title, severity, status, source_entity, xdr_correlation_id, mitre_tactic, summary, recommended_action, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [t[0], orgId, ...t.slice(1), now]
    );
  }

  // 9. Deception Honeytokens (Next-Stage Capability)
  const tokens = [
    ['dec_01', 'AWS_CANARY_KEY', 'Decoy Production S3 Key in RAG Decoy Doc', 'Finance_Decoy_Share/creds_backup.txt', sha256('AKIA-SENTINALX-DECOY-01').slice(0, 20), 'ARMED', 0, null],
    ['dec_02', 'MCP_HONEY_TOOL', 'Decoy admin_export_all_payroll MCP Tool', 'MCP Proxy Honeypot Endpoint', sha256('mcp-honey-payroll').slice(0, 20), 'ARMED', 0, null],
    ['dec_03', 'PROMPT_CANARY', 'Indirect Prompt-Injection Canary Marker', 'Internal Wiki Canary Page', sha256('canary-wiki-03').slice(0, 20), 'ARMED', 0, null],
  ];

  for (const tk of tokens) {
    db.run(
      `INSERT INTO deception_tokens (id, org_id, token_type, label, deployed_location, fingerprint, status, triggered_count, last_triggered, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [tk[0], orgId, ...tk.slice(1), now]
    );
  }

  // 10. Default SIEM Webhook (encrypted secret)
  db.run(
    `INSERT INTO siem_webhooks (id, org_id, name, target_url, secret_enc, events_json, enabled, last_status, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    [
      'wh_siem_default',
      orgId,
      'Enterprise SIEM / SOAR Collector (Splunk / Sentinel)',
      'https://siem.sentinalx.io/services/collector/event',
      encryptVault('sx_siem_hmac_demo_secret_2026', 'siem-webhook'),
      JSON.stringify(['ACTION_DENIED', 'AGENT_KILL_SWITCH', 'DEVICE_ISOLATED', 'HONEYTOKEN_TRIGGERED']),
      1,
      'READY',
      now,
    ]
  );

  // 11. Initial Tamper-Evident Audit Chain Entries
  appendAuditLog(db, {
    orgId,
    actorType: 'SYSTEM',
    actorId: 'sentinalx-bootstrap',
    category: 'CRYPTO',
    action: 'PLATFORM_INITIALIZED',
    target: 'SentinalX Unified Platform',
    outcome: 'SUCCESS',
    severity: 'INFO',
    metadata: { encryption: 'AES-256-GCM', passportAlgo: 'Ed25519', auditAlgo: 'SHA-256-CHAIN' },
  });

  appendAuditLog(db, {
    orgId,
    actorType: 'AI_AGENT',
    actorId: 'agt_fin_summarizer',
    category: 'ACTION_ENGINE',
    action: 'ACTION_BLOCKED_EXFILTRATION',
    target: 'Q4_Board_Financials.pdf -> unknown-paste-bin.xyz',
    outcome: 'DENIED',
    severity: 'CRITICAL',
    metadata: { policyId: 'pol_block_agent_exfil', latencyMs: 8.4 },
  });

  appendAuditLog(db, {
    orgId,
    actorType: 'USER',
    actorId: 'neha.kapoor@sentinalx.io',
    category: 'ASSISTANT_X',
    action: 'SHADOW_AI_UPLOAD_PREVENTED',
    target: 'Enterprise_Customer_List_2026.csv',
    outcome: 'DENIED',
    severity: 'HIGH',
    metadata: { localRedactionOffered: true, suggestedAlternative: 'Approved Enterprise AI Workspace' },
  });

  // 12. Automated Threat Triggers & Initial Role-Tailored Notifications
  const triggerSeeds = [
    [
      'trg_shadow_ai_exfil',
      'Shadow AI Exfiltration & Policy Deny Trigger',
      'Fires whenever an AI agent or human attempts to upload confidential data externally. Alerts User + Client Admin + Super Admin and dispatches SIEM webhook.',
      'ACTION_DENIED',
      'HIGH',
      ['USER', 'OWNER', 'SECURITY_ADMIN', 'SUPER_ADMIN'],
      ['DISPATCH_SIEM_WEBHOOK'],
      1,
      2,
    ],
    [
      'trg_payment_approval',
      'High-Risk Wire / Payment Approval Trigger',
      'Alerts Finance approvers, Client Admin & Super Admin immediately when any AI agent or email-driven payment requires human sign-off.',
      'ACTION_APPROVAL_REQUIRED',
      'HIGH',
      ['OWNER', 'SECURITY_ADMIN', 'SUPER_ADMIN'],
      ['HOLD_IN_APPROVAL_QUEUE'],
      1,
      1,
    ],
    [
      'trg_phishing_assistant',
      'Assistant "X" Phishing, OAuth & OTP Scam Trigger',
      'Sends plain-language safety steps to the affected employee and escalates critical impersonation or credential attacks to Admins & Super Admin.',
      'ASSISTANT_THREAT_DETECTED',
      'MEDIUM',
      ['USER', 'ANALYST', 'OWNER', 'SUPER_ADMIN'],
      ['CREATE_XDR_THREAT'],
      1,
      1,
    ],
    [
      'trg_device_cve_posture',
      'Critical Endpoint CVE / Low Trust Trigger',
      'Notifies device owner and Client Admin / Super Admin with 1-click Patch Deployment and Device Isolation actions.',
      'DEVICE_AT_RISK',
      'MEDIUM',
      ['USER', 'ANALYST', 'OWNER', 'SUPER_ADMIN'],
      [],
      1,
      1,
    ],
    [
      'trg_honeytoken_canary',
      'Deception Honeytoken Canary Alert Trigger',
      'Immediate CRITICAL escalation to Super Admin, Client Admin & SOC Analyst when any decoy credential or MCP honey-tool is touched.',
      'HONEYTOKEN_TRIGGERED',
      'CRITICAL',
      ['ANALYST', 'OWNER', 'SECURITY_ADMIN', 'SUPER_ADMIN'],
      ['DISPATCH_SIEM_WEBHOOK'],
      1,
      0,
    ],
  ];

  for (const tr of triggerSeeds) {
    db.run(
      `INSERT INTO trigger_rules (id, org_id, name, description, event_type, min_severity, notify_roles_json, auto_actions_json, dispatch_siem, enabled, fired_count, last_fired_at, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?)`,
      [tr[0], orgId, tr[1], tr[2], tr[3], tr[4], JSON.stringify(tr[5]), JSON.stringify(tr[6]), tr[7], tr[8], tr[8] > 0 ? now : null, now]
    );
  }

  const notifSeeds = [
    [
      'ntf_admin_shadow_ai',
      null,
      'ADMIN_GROUP',
      'thr_01',
      'ACTION_DENIED',
      'CRITICAL',
      'Shadow AI Agent Attempted Bulk Customer PII Export',
      'Unapproved-LeadScraper-GPT attempted to exfiltrate Customer_PII_List to an external webhook. Currently sandboxed.',
      [
        'Permanently Kill Switch & revoke Ed25519 Passport for Unapproved-LeadScraper-GPT.',
        'Restore clean verified memory checkpoint to purge poisoned HTML retrieval cache.',
        'Dispatch signed HMAC-SHA256 alert to Enterprise SIEM/SOAR collector.',
      ],
      [
        { type: 'KILL_AGENT', label: 'Kill Agent & Revoke Passport', targetId: 'agt_shadow_crm', style: 'danger' },
        { type: 'RESTORE_MEMORY', label: 'Restore Clean Memory', targetId: 'agt_shadow_crm', style: 'primary' },
        { type: 'DISPATCH_SIEM_WEBHOOK', label: 'Send Signed SIEM Alert', targetId: 'thr_01', style: 'neutral' },
        { type: 'MITIGATE_THREAT', label: 'Mark Threat Mitigated', targetId: 'thr_01', style: 'success' },
      ],
    ],
    [
      'ntf_admin_wire_approval',
      null,
      'ADMIN_GROUP',
      'thr_02',
      'ACTION_APPROVAL_REQUIRED',
      'HIGH',
      'Pending Approval: $42,500 Vendor Wire Initiated by Finance AI Agent',
      'Finance-Doc-Summarizer attempted initiate_payment outside its read-only summarization scope. Held in Human Approval Queue.',
      [
        'Confirm invoice authenticity out-of-band with Finance Lead before approving.',
        'Deny the action if the agent was prompted by a spoofed CEO email.',
      ],
      [
        { type: 'DENY_ACTION', label: 'Deny Payment Action', targetId: 'act_demo_2', style: 'danger' },
        { type: 'APPROVE_ACTION', label: 'Approve Once', targetId: 'act_demo_2', style: 'success' },
      ],
    ],
    [
      'ntf_admin_cve_fin',
      null,
      'ADMIN_GROUP',
      'thr_03',
      'DEVICE_AT_RISK',
      'MEDIUM',
      'Unpatched CVE-2026-1194 on Finance Workstation (FIN-WS-042)',
      'FIN-WS-042 has 3 pending OS updates (1 critical CVE) and 2 quarantined items, lowering device trust to 74/100.',
      [
        'Deploy zero-downtime OS & EDR security patches remotely.',
        'Isolate workstation immediately if active exploitation is suspected.',
      ],
      [
        { type: 'DEPLOY_PATCHES', label: 'Deploy Patches Remotely', targetId: 'dev_win_02', style: 'primary' },
        { type: 'ISOLATE_DEVICE', label: 'Isolate Endpoint (<10s)', targetId: 'dev_win_02', style: 'danger' },
      ],
    ],
    [
      'ntf_user_priya_phish',
      'usr_emp_priya',
      'USER',
      'thr_02',
      'ASSISTANT_THREAT_DETECTED',
      'HIGH',
      'Assistant "X" Warning: Spoofed CEO Wire Email Detected',
      'An email claiming to be from the CEO used a lookalike domain (sentina1x-exec.co) and asked for an urgent wire transfer.',
      [
        'Do NOT reply to the email or initiate any transfer.',
        'Call the executive on a known phone number or internal Slack/Teams channel to verify.',
        'If you clicked any link or entered credentials, revoke your active sessions immediately below.',
      ],
      [
        { type: 'REPORT_PHISHING', label: 'Confirm & Report to Security Team', targetId: 'thr_02', style: 'primary' },
        { type: 'REVOKE_MY_SESSIONS', label: 'Revoke My Other Sessions', targetId: 'usr_emp_priya', style: 'danger' },
      ],
    ],
    [
      'ntf_user_neha_shadow',
      'usr_emp_neha',
      'USER',
      'thr_01',
      'ACTION_DENIED',
      'HIGH',
      'Upload Blocked: Customer PII List to Unapproved AI Website',
      'Assistant "X" prevented uploading Enterprise_Customer_List_2026.csv (containing customer emails & phones) to an unapproved AI site.',
      [
        'Use your approved Enterprise AI Workspace (zero-data-retention) instead.',
        'Or use Assistant "X" On-Device Local Redaction to strip customer PII before sharing.',
      ],
      [
        { type: 'ACKNOWLEDGE_SAFE', label: 'Understood — Acknowledge Alert', targetId: 'ntf_user_neha_shadow', style: 'success' },
      ],
    ],
  ];

  for (const n of notifSeeds) {
    db.run(
      `INSERT INTO notifications (id, org_id, recipient_user_id, recipient_role, threat_id, event_type, severity, title, message, recommended_steps_json, action_integrations_json, status, executed_actions_json, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'UNREAD', '[]', ?)`,
      [n[0], orgId, n[1], n[2], n[3], n[4], n[5], n[6], n[7], JSON.stringify(n[8]), JSON.stringify(n[9]), now]
    );
  }
}
