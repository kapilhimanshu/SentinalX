# SentinalX

Unified endpoint, user decision, AI agent, and action security platform for Web, iOS, Android, Linux, macOS, and Windows.

## Overview
- **Endpoint & Device Security**: NGAV/EDR posture, network isolation, quarantine, firewall, USB/app control, DLP, patch remediation, and XDR detections. Includes a lightweight Node.js OS sensor (`endpoint-agent/sensor.js`) alongside native Rust (`native-agent/sentinalx-agent`), Linux eBPF LSM (`native-agent/ebpf-linux`), macOS EndpointSecurity (`native-agent/macos-esf`), and Windows Minifilter/WFP drivers (`native-agent/windows-minifilter`).
- **Assistant "X"**: Real-time guidance for phishing, OAuth consent prompts, Shadow AI uploads, browser logins, OTP scams, and breach exposure. Sensitive data (passwords, OTPs, keys, IDs) is redacted locally on the device before transmission. Includes optional 1-tap `SX-VERIFY` (5-minute Ed25519 out-of-band wire and anti-deepfake verification).
- **AI Agent Controls**: Agent discovery, Ed25519-signed revocable Digital Passports, Kill Switch, sandboxing, sub-agent lineage, memory checkpoints, and AI-BOM tracking.
- **Action Firewall & MCP Proxy**: Deterministic policy engine (`<100ms`) mediating humans, AI agents, scripts, and apps with scoped 5-minute JIT credentials, a human approval queue, and a local MCP JSON-RPC proxy (`endpoint-agent/mcp-proxy.js`).
- **Threat Intelligence**: Local IOC engine plus pluggable connectors for VirusTotal v3, AbuseIPDB v2, AlienVault OTX, MISP, and URLhaus.
- **RBAC, Triggers & Compliance**: Multi-tenant user provisioning, license seat enforcement, strict billing isolation (hidden from non-admin roles), automated threat triggers with direct remediation actions, staged ring rollouts, SHA-256 hash-chained audit logs, and Ed25519-signed SOC 2 / MITRE evidence exports.
- **Licensing**: Flat `$2.00 USD` equivalent per seat via Razorpay (INR/USD) with no seat minimums or volume tiers.

## Local Development
```bash
npm install
npm run build
npm start
```

Open `http://localhost:3000`. Seeded sandbox accounts:
- Client Admin: `founder@sentinalx.io` / `SentinalX@2026!`
- Super Admin: `superadmin@sentinalx.io` / `SuperAdmin@2026!`
- Analyst: `analyst@sentinalx.io` / `Analyst@2026!`
- Employee: `priya.sharma@sentinalx.io` / `Employee@2026!`

## Testing
```bash
npm test
```

## Deployment & Architecture Docs
- Hostinger & Mobile (PWA / Capacitor): [DEPLOY_HOSTINGER.md](./DEPLOY_HOSTINGER.md)
- Security & Cryptography: [ARCHITECTURE_SECURITY.md](./ARCHITECTURE_SECURITY.md)
- Native Agents (Rust / eBPF / macOS ESF / Windows Minifilter): [native-agent/README.md](./native-agent/README.md)
- Enterprise Scale (PostgreSQL RLS / ClickHouse / Redis / KMS): [infra/enterprise-scale/ENTERPRISE_SCALE_GUIDE.md](./infra/enterprise-scale/ENTERPRISE_SCALE_GUIDE.md)
