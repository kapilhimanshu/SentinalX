# # SentinalX – Unified Cybersecurity & AI Security Platform

**Enterprise-grade cybersecurity. One intelligent platform. $2 USD per license. No minimums.**
**Unified endpoint, user decision, AI agent, and action security platform for Web, iOS, Android, Linux, macOS, and Windows.**

SentinalX is an all-in-one cybersecurity and AI security platform designed to protect businesses, endpoints, employees, AI agents, and source code from a single, easy-to-use dashboard.

Built for small businesses, startups, and global enterprises, SentinalX combines endpoint protection, ransomware defense, phishing prevention, deepfake fraud protection, AI agent governance, GitHub security, and automated incident response into one affordable cybersecurity solution.

## Comprehensive Cybersecurity Protection

- **Endpoint Security & Ransomware Protection:** Detect viruses, malware, ransomware, and suspicious device behavior with one-click device lockdown and file recovery capabilities.
- **Assistant X – Intelligent Employee Security:** Protect employees against phishing attacks, malicious links, social engineering, and accidental data leaks through plain-language security guidance and privacy-focused protection.
- **SX-VERIFY – Deepfake & Business Fraud Protection:** Verify executive requests, urgent wire transfers, and sensitive business communications to help prevent CEO impersonation, deepfake fraud, and business email compromise (BEC).
- **AI Agent Security & Governance:** Establish security boundaries, enforce permissions, and control unauthorized AI agent actions to reduce risks associated with autonomous AI systems.
- **GitHub & Source Code Security:** Protect software repositories against credential leaks, exposed secrets, unsafe releases, and unauthorized AI coding agent activity.
- **Automated Incident Response & Compliance:** Connect security intelligence across devices, employees, AI agents, and code repositories with tamper-resistant audit logs and coordinated threat containment.

## One Platform. Every Layer of Security.

SentinalX brings cybersecurity management together through a unified dashboard accessible across laptops, mobile devices, and web browsers, with dedicated interfaces for administrators and employees.

Whether your organization has 5 employees or 50,000, SentinalX delivers scalable, privacy-focused cybersecurity at a transparent price of **$2 USD per license with no minimum purchase requirements.**

**SentinalX — Silent Protection. Visible Confidence.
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
