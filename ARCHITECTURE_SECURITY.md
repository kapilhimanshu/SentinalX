# SentinalX Security & Cryptographic Architecture

## 1. Four-Pillar Unified Architecture
SentinalX runs **Device Protection (EDR/NGAV)**, **User Protection (Assistant "X")**, **AI Agent Protection**, and **Action Protection (MCP / API Firewall)** on one deterministic policy & response engine:

- **Collection**: Endpoint Sensor CLI (`endpoint-agent/sensor.js`), Browser Extension MV3 (`browser-extension/`), Web & Mobile PWA/Capacitor Share Sheet, and Live MCP Security Proxy (`endpoint-agent/mcp-proxy.js`).
- **Analysis**: Local client-side PII/Secret Redaction (`client/src/lib/localPrivacy.js`), Assistant "X" behavioral & domain-spoofing heuristics, and dynamic Predictive Attack-Path Graph.
- **Decision**: Deterministic Priority Policy Engine (`server/engines/actionEngine.js`, sub-100ms evaluation) paired with advisory explanations — **AI opinion never overrides enforceable security policy**.
- **Enforcement**: Endpoint isolation, AI Agent Kill Switch, Ed25519 Passport revocation, short-lived scoped JIT tokens, and Human-in-the-Loop Approval Queue.

## 2. Cryptographic Controls
| Security Layer | Algorithm / Primitive | Implementation |
|---|---|---|
| Passwords at Rest | `scrypt` (`N=16384, r=8, p=1`, 128-bit random salt) + `timingSafeEqual` | `server/crypto/vault.js` |
| Secrets Vault (MFA, SIEM, Ed25519 Private Key) | **AES-256-GCM** Authenticated Encryption (96-bit IV + AAD) | `server/crypto/vault.js` |
| AI Agent Digital Passports & JIT Tokens | **Ed25519** Asymmetric Signatures (Canonical JSON) | `server/crypto/passport.js` |
| Tamper-Evident Audit Trail | **SHA-256 Hash Chain** (`prevHash -> entryHash`) + Live Verifier | `server/crypto/auditChain.js` |
| Multi-Factor Authentication | **RFC 6238 TOTP** (HMAC-SHA1, 30s window, ±1 drift) | `server/crypto/vault.js` |
| Razorpay Payment & Webhook Verification | **HMAC-SHA256** Constant-Time Signature Verification | `server/engines/razorpayEngine.js` |
| Transport & HTTP Hardening | Helmet CSP/HSTS, Rate Limiting, HttpOnly Refresh Token Rotation, Zod Validation | `server/index.js` |

## 3. Privacy & Self-Protection Invariants
1. **Zero Password/OTP Cloud Collection**: Local client redaction strips passwords, OTPs, and API keys before transmission; server audit scrubber strips any sensitive patterns before ledger writes.
2. **Prompt-Injection Defense**: Assistant "X" isolates untrusted email/web content and detects/neutralizes adversarial instruction-override attempts.
3. **Transparent Uncertainty**: Assistant "X" clearly differentiates between *Verified Policy Violations*, *Advisory Warnings*, and *No Known Threat Detected* — never falsely asserting 100% safety or 100% deepfake detection.
4. **Work/Personal Separation**: Explicit consent toggles and profile mode boundaries prevent private content from leaking to employer telemetry.
