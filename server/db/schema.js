function safeAddColumn(db, table, colDef) {
  try {
    db.exec(`ALTER TABLE ${table} ADD COLUMN ${colDef};`);
  } catch {
    // Column already exists
  }
}

export function applySchema(db) {
  db.exec(`
    CREATE TABLE IF NOT EXISTS organizations (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      domain TEXT NOT NULL,
      purchased_licenses INTEGER NOT NULL DEFAULT 5,
      used_licenses INTEGER NOT NULL DEFAULT 1,
      billing_status TEXT NOT NULL DEFAULT 'TRIAL',
      plan_note TEXT NOT NULL DEFAULT 'Flat $2 USD / license — No bar, No volume discounts',
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS users (
      id TEXT PRIMARY KEY,
      org_id TEXT NOT NULL,
      email TEXT NOT NULL UNIQUE,
      full_name TEXT NOT NULL,
      role TEXT NOT NULL DEFAULT 'OWNER',
      password_hash TEXT NOT NULL,
      mfa_enabled INTEGER NOT NULL DEFAULT 0,
      mfa_secret_enc TEXT,
      profile_mode TEXT NOT NULL DEFAULT 'WORK',
      privacy_consent_json TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'ACTIVE',
      license_assigned INTEGER NOT NULL DEFAULT 1,
      must_change_password INTEGER NOT NULL DEFAULT 0,
      invited_by TEXT,
      last_login TEXT,
      created_at TEXT NOT NULL,
      FOREIGN KEY (org_id) REFERENCES organizations(id)
    );

    CREATE TABLE IF NOT EXISTS user_invites (
      id TEXT PRIMARY KEY,
      org_id TEXT NOT NULL,
      email TEXT NOT NULL,
      full_name TEXT NOT NULL,
      role TEXT NOT NULL DEFAULT 'USER',
      token_hash TEXT NOT NULL UNIQUE,
      assign_license INTEGER NOT NULL DEFAULT 1,
      invited_by TEXT NOT NULL,
      expires_at TEXT NOT NULL,
      accepted_at TEXT,
      revoked INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL,
      FOREIGN KEY (org_id) REFERENCES organizations(id)
    );

    CREATE TABLE IF NOT EXISTS refresh_tokens (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL,
      org_id TEXT NOT NULL,
      token_hash TEXT NOT NULL UNIQUE,
      expires_at TEXT NOT NULL,
      revoked INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS devices (
      id TEXT PRIMARY KEY,
      org_id TEXT NOT NULL,
      hostname TEXT NOT NULL,
      os_type TEXT NOT NULL,
      os_version TEXT NOT NULL,
      owner_email TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'PROTECTED',
      isolated INTEGER NOT NULL DEFAULT 0,
      trust_score INTEGER NOT NULL DEFAULT 96,
      av_status TEXT NOT NULL DEFAULT 'ACTIVE',
      edr_version TEXT NOT NULL DEFAULT '2.4.1',
      disk_encrypted INTEGER NOT NULL DEFAULT 1,
      firewall_enabled INTEGER NOT NULL DEFAULT 1,
      usb_control TEXT NOT NULL DEFAULT 'BLOCK_UNTRUSTED',
      dlp_enabled INTEGER NOT NULL DEFAULT 1,
      app_control TEXT NOT NULL DEFAULT 'ALLOWLIST',
      pending_patches INTEGER NOT NULL DEFAULT 0,
      critical_cves INTEGER NOT NULL DEFAULT 0,
      idle_cpu_pct REAL NOT NULL DEFAULT 1.1,
      quarantined_items INTEGER NOT NULL DEFAULT 0,
      ip_address TEXT NOT NULL,
      last_seen TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS ai_agents (
      id TEXT PRIMARY KEY,
      org_id TEXT NOT NULL,
      name TEXT NOT NULL,
      owner_email TEXT NOT NULL,
      environment TEXT NOT NULL,
      runtime TEXT NOT NULL,
      approved INTEGER NOT NULL DEFAULT 1,
      status TEXT NOT NULL DEFAULT 'ACTIVE',
      sandboxed INTEGER NOT NULL DEFAULT 0,
      approved_model TEXT NOT NULL,
      task_scope TEXT NOT NULL,
      permissions_json TEXT NOT NULL,
      tools_json TEXT NOT NULL,
      data_sources_json TEXT NOT NULL,
      parent_agent_id TEXT,
      delegation_allowed INTEGER NOT NULL DEFAULT 0,
      max_sub_agents INTEGER NOT NULL DEFAULT 0,
      rate_limit_rpm INTEGER NOT NULL DEFAULT 60,
      risk_score INTEGER NOT NULL DEFAULT 18,
      passport_id TEXT,
      passport_claims_json TEXT,
      passport_signature TEXT,
      passport_revoked INTEGER NOT NULL DEFAULT 0,
      passport_expires_at TEXT,
      last_activity TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS agent_memory_checkpoints (
      id TEXT PRIMARY KEY,
      org_id TEXT NOT NULL,
      agent_id TEXT NOT NULL,
      version INTEGER NOT NULL,
      provenance_source TEXT NOT NULL,
      content_hash TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'VERIFIED',
      notes TEXT NOT NULL,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS ai_bom_items (
      id TEXT PRIMARY KEY,
      org_id TEXT NOT NULL,
      component_type TEXT NOT NULL,
      name TEXT NOT NULL,
      version TEXT NOT NULL,
      provider TEXT NOT NULL,
      risk_level TEXT NOT NULL DEFAULT 'LOW',
      approved INTEGER NOT NULL DEFAULT 1,
      integrity_hash TEXT NOT NULL,
      used_by_agents_json TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS policies (
      id TEXT PRIMARY KEY,
      org_id TEXT NOT NULL,
      name TEXT NOT NULL,
      description TEXT NOT NULL,
      pillar TEXT NOT NULL,
      actor_types_json TEXT NOT NULL,
      condition_json TEXT NOT NULL,
      effect TEXT NOT NULL,
      priority INTEGER NOT NULL DEFAULT 100,
      enabled INTEGER NOT NULL DEFAULT 1,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS action_events (
      id TEXT PRIMARY KEY,
      org_id TEXT NOT NULL,
      actor_type TEXT NOT NULL,
      actor_id TEXT NOT NULL,
      actor_name TEXT NOT NULL,
      channel TEXT NOT NULL,
      action_type TEXT NOT NULL,
      resource TEXT NOT NULL,
      destination TEXT NOT NULL,
      data_sensitivity TEXT NOT NULL,
      business_impact TEXT NOT NULL,
      task_scope TEXT NOT NULL,
      device_trust INTEGER NOT NULL DEFAULT 95,
      decision TEXT NOT NULL,
      policy_id TEXT,
      policy_name TEXT,
      advisory_summary TEXT NOT NULL,
      latency_ms REAL NOT NULL DEFAULT 12.4,
      approval_status TEXT,
      approved_by TEXT,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS threats (
      id TEXT PRIMARY KEY,
      org_id TEXT NOT NULL,
      pillar TEXT NOT NULL,
      title TEXT NOT NULL,
      severity TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'OPEN',
      source_entity TEXT NOT NULL,
      xdr_correlation_id TEXT,
      mitre_tactic TEXT,
      summary TEXT NOT NULL,
      recommended_action TEXT NOT NULL,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS deception_tokens (
      id TEXT PRIMARY KEY,
      org_id TEXT NOT NULL,
      token_type TEXT NOT NULL,
      label TEXT NOT NULL,
      deployed_location TEXT NOT NULL,
      fingerprint TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'ARMED',
      triggered_count INTEGER NOT NULL DEFAULT 0,
      last_triggered TEXT,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS siem_webhooks (
      id TEXT PRIMARY KEY,
      org_id TEXT NOT NULL,
      name TEXT NOT NULL,
      target_url TEXT NOT NULL,
      secret_enc TEXT NOT NULL,
      events_json TEXT NOT NULL,
      enabled INTEGER NOT NULL DEFAULT 1,
      last_status TEXT,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS audit_logs (
      id TEXT PRIMARY KEY,
      org_id TEXT NOT NULL,
      seq INTEGER NOT NULL,
      actor_type TEXT NOT NULL,
      actor_id TEXT NOT NULL,
      category TEXT NOT NULL,
      action TEXT NOT NULL,
      target TEXT NOT NULL,
      outcome TEXT NOT NULL,
      severity TEXT NOT NULL,
      metadata_json TEXT NOT NULL,
      prev_hash TEXT NOT NULL,
      entry_hash TEXT NOT NULL,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS billing_orders (
      id TEXT PRIMARY KEY,
      org_id TEXT NOT NULL,
      user_id TEXT NOT NULL,
      razorpay_order_id TEXT NOT NULL UNIQUE,
      razorpay_payment_id TEXT,
      razorpay_signature TEXT,
      license_count INTEGER NOT NULL,
      unit_price_usd REAL NOT NULL DEFAULT 2.00,
      total_usd REAL NOT NULL,
      currency TEXT NOT NULL DEFAULT 'INR',
      exchange_rate REAL NOT NULL DEFAULT 84.50,
      amount_subunit INTEGER NOT NULL,
      display_total TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'CREATED',
      mode TEXT NOT NULL DEFAULT 'SANDBOX',
      invoice_number TEXT NOT NULL,
      created_at TEXT NOT NULL,
      paid_at TEXT
    );

    CREATE TABLE IF NOT EXISTS notifications (
      id TEXT PRIMARY KEY,
      org_id TEXT NOT NULL,
      recipient_user_id TEXT,
      recipient_role TEXT NOT NULL DEFAULT 'ALL',
      threat_id TEXT,
      event_type TEXT NOT NULL,
      severity TEXT NOT NULL DEFAULT 'MEDIUM',
      title TEXT NOT NULL,
      message TEXT NOT NULL,
      recommended_steps_json TEXT NOT NULL,
      action_integrations_json TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'UNREAD',
      executed_actions_json TEXT NOT NULL DEFAULT '[]',
      resolved_by TEXT,
      resolved_at TEXT,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS trigger_rules (
      id TEXT PRIMARY KEY,
      org_id TEXT NOT NULL,
      name TEXT NOT NULL,
      description TEXT NOT NULL,
      event_type TEXT NOT NULL,
      min_severity TEXT NOT NULL DEFAULT 'MEDIUM',
      notify_roles_json TEXT NOT NULL,
      auto_actions_json TEXT NOT NULL,
      dispatch_siem INTEGER NOT NULL DEFAULT 1,
      enabled INTEGER NOT NULL DEFAULT 1,
      fired_count INTEGER NOT NULL DEFAULT 0,
      last_fired_at TEXT,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS trust_verifications (
      id TEXT PRIMARY KEY,
      org_id TEXT NOT NULL,
      requester_user_id TEXT NOT NULL,
      requester_email TEXT NOT NULL,
      target_user_id TEXT,
      target_email TEXT NOT NULL,
      action_summary TEXT NOT NULL,
      amount_or_scope TEXT NOT NULL,
      short_code TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'PENDING',
      payload_json TEXT NOT NULL,
      ed25519_signature TEXT,
      expires_at TEXT NOT NULL,
      verified_at TEXT,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS release_rings (
      id TEXT PRIMARY KEY,
      org_id TEXT NOT NULL,
      ring_order INTEGER NOT NULL,
      name TEXT NOT NULL,
      fleet_pct INTEGER NOT NULL,
      active_version TEXT NOT NULL,
      previous_version TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'HEALTHY',
      crash_rate_pct REAL NOT NULL DEFAULT 0.0,
      soak_hours_required INTEGER NOT NULL DEFAULT 24,
      ed25519_sig TEXT,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS quarantine_items (
      id TEXT PRIMARY KEY,
      org_id TEXT NOT NULL,
      device_id TEXT,
      hostname TEXT NOT NULL,
      file_path TEXT NOT NULL,
      file_name TEXT NOT NULL,
      sha256 TEXT NOT NULL,
      threat_family TEXT NOT NULL,
      detection_engine TEXT NOT NULL,
      mitre_id TEXT,
      entropy_score REAL NOT NULL DEFAULT 0.0,
      status TEXT NOT NULL DEFAULT 'QUARANTINED',
      action_by TEXT,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS ransomware_snapshots (
      id TEXT PRIMARY KEY,
      org_id TEXT NOT NULL,
      device_id TEXT,
      hostname TEXT NOT NULL,
      incident_ref TEXT NOT NULL,
      process_name TEXT NOT NULL,
      pid INTEGER NOT NULL DEFAULT 0,
      canary_triggered INTEGER NOT NULL DEFAULT 0,
      vss_tamper_blocked INTEGER NOT NULL DEFAULT 0,
      entropy_score REAL NOT NULL DEFAULT 0.0,
      files_protected_json TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'CONTAINED_RECOVERABLE',
      restored_by TEXT,
      restored_at TEXT,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS xdr_telemetry (
      id TEXT PRIMARY KEY,
      org_id TEXT NOT NULL,
      domain TEXT NOT NULL,
      hostname TEXT,
      actor_email TEXT,
      process_name TEXT,
      parent_process TEXT,
      command_line TEXT,
      ioc_sha256 TEXT,
      remote_ip TEXT,
      mitre_id TEXT,
      severity TEXT NOT NULL DEFAULT 'MEDIUM',
      risk_score INTEGER NOT NULL DEFAULT 50,
      correlation_key TEXT,
      summary TEXT NOT NULL,
      raw_json TEXT NOT NULL,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS xdr_incidents (
      id TEXT PRIMARY KEY,
      org_id TEXT NOT NULL,
      title TEXT NOT NULL,
      severity TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'OPEN',
      risk_score INTEGER NOT NULL DEFAULT 80,
      root_entity TEXT NOT NULL,
      domains_json TEXT NOT NULL,
      mitre_chain_json TEXT NOT NULL,
      affected_hosts_json TEXT NOT NULL,
      affected_agents_json TEXT NOT NULL,
      event_ids_json TEXT NOT NULL,
      summary TEXT NOT NULL,
      containment_receipt_json TEXT,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS deployment_tokens (
      id TEXT PRIMARY KEY,
      org_id TEXT NOT NULL,
      label TEXT NOT NULL,
      os_target TEXT NOT NULL,
      rollout_channel TEXT NOT NULL DEFAULT 'MDM_SILENT',
      ring_name TEXT NOT NULL DEFAULT 'Ring 0 — Canary Lab',
      token_hash TEXT NOT NULL UNIQUE,
      token_prefix TEXT NOT NULL,
      ed25519_sig TEXT NOT NULL,
      max_uses INTEGER NOT NULL DEFAULT 500,
      used_count INTEGER NOT NULL DEFAULT 0,
      revoked INTEGER NOT NULL DEFAULT 0,
      created_by TEXT NOT NULL,
      expires_at TEXT NOT NULL,
      created_at TEXT NOT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_audit_org_seq ON audit_logs(org_id, seq);
    CREATE INDEX IF NOT EXISTS idx_actions_org_created ON action_events(org_id, created_at);
    CREATE INDEX IF NOT EXISTS idx_devices_org ON devices(org_id);
    CREATE INDEX IF NOT EXISTS idx_agents_org ON ai_agents(org_id);
    CREATE INDEX IF NOT EXISTS idx_billing_org ON billing_orders(org_id);
    CREATE INDEX IF NOT EXISTS idx_users_org ON users(org_id);
    CREATE INDEX IF NOT EXISTS idx_invites_org ON user_invites(org_id);
    CREATE INDEX IF NOT EXISTS idx_notif_org_created ON notifications(org_id, created_at);
    CREATE INDEX IF NOT EXISTS idx_triggers_org ON trigger_rules(org_id);
    CREATE INDEX IF NOT EXISTS idx_quarantine_org ON quarantine_items(org_id, created_at);
    CREATE INDEX IF NOT EXISTS idx_xdr_tel_org ON xdr_telemetry(org_id, created_at);
    CREATE INDEX IF NOT EXISTS idx_xdr_inc_org ON xdr_incidents(org_id, updated_at);
    CREATE INDEX IF NOT EXISTS idx_deploy_tok_org ON deployment_tokens(org_id);
  `);

  // Safe idempotent column migrations for existing databases
  safeAddColumn(db, 'users', "status TEXT NOT NULL DEFAULT 'ACTIVE'");
  safeAddColumn(db, 'users', 'license_assigned INTEGER NOT NULL DEFAULT 1');
  safeAddColumn(db, 'users', 'must_change_password INTEGER NOT NULL DEFAULT 0');
  safeAddColumn(db, 'users', 'invited_by TEXT');
  safeAddColumn(db, 'users', 'last_login TEXT');
  safeAddColumn(db, 'devices', "isolation_mode TEXT NOT NULL DEFAULT 'NONE'");
  safeAddColumn(db, 'devices', "isolation_allowlist_json TEXT NOT NULL DEFAULT '[]'");
  safeAddColumn(db, 'devices', 'isolation_expires_at TEXT');
  safeAddColumn(db, 'devices', 'canary_files_armed INTEGER NOT NULL DEFAULT 3');
}
