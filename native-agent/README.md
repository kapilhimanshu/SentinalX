# SentinalX — Native Rust EDR Agent (Linux eBPF LSM + macOS ESF + YARA-X + Ransomware Entropy Blocker + mTLS)

This directory contains the native compiled endpoint security layer that communicates over **Mutual TLS (mTLS)** with your SentinalX Control Plane (`/api/devices/telemetry`, `/api/devices/agent/event`, `/api/devices/agent/policy-bundle`).

## Architecture
- **`sentinalx-agent/` (Rust Core Daemon)**:
  - **Mutual TLS (`rustls` TLS 1.3)** client with per-endpoint client certificate + pinned SentinalX Root CA (`src/mtls_client.rs`).
  - **Ed25519 Signed Policy Bundle Verifier** (`src/policy_verify.rs`) — verifies remote isolation & containment commands cryptographically so tampered policies are rejected.
  - **Ransomware Shannon-Entropy Burst Blocker** (`src/ransomware.rs`) — computes $H(X) = -\sum p(x)\log_2 p(x)$ on file writes; kills offending processes rapidly writing high-entropy ($\ge 7.2$ bits/byte) ciphertext while ignoring compressed archives/media.
  - **YARA-X & Deterministic Signature Scanner** (`src/yara_scanner.rs`) — scans created/modified files against `rules/sentinalx_core.yar` (optional `--features yara-x-engine`).
  - **Sub-Second Host Isolation** (`src/linux_ebpf.rs`) — enforces `nftables` drop-all isolation while preserving mTLS management access to the SentinalX Control Plane.
- **`ebpf-linux/` (Linux Kernel 5.7+ CO-RE eBPF LSM)**:
  - `sentinalx_lsm.bpf.c` hooks `lsm/bprm_check_security` (blocks `/tmp` & `/dev/shm` payload execution), `lsm/ptrace_access_check` (blocks non-root process injection/credential dumping), and `lsm/file_open` (protects `/etc/shadow`), streaming events over a 1 MB zero-copy ring buffer.
- **`macos-esf/` (macOS 13+ Swift EndpointSecurity System Extension)**:
  - `Sources/SentinalXESF/main.swift` subscribes to `ES_EVENT_TYPE_AUTH_EXEC` and `ES_EVENT_TYPE_AUTH_UNLINK` for synchronous pre-execution blocking and agent tamper protection.

## Build & Run Instructions

### 1. Build & Test Rust Core Agent (Linux or macOS)
```bash
cd native-agent/sentinalx-agent
cargo test
cargo build --release
# Optional: compile with full YARA-X rule compiler engine
cargo build --release --features yara-x-engine
```

### 2. Compile Linux Kernel eBPF LSM Program (Ubuntu 22.04/24.04 with `CONFIG_BPF_LSM=y`)
```bash
sudo apt-get install -y clang llvm libbpf-dev linux-tools-common bpftool
cd native-agent/ebpf-linux
make
```

### 3. Build macOS EndpointSecurity Extension (macOS 13+ / Xcode 15+)
```bash
cd native-agent/macos-esf
swift build -c release
```
> Note: Production deployment on macOS requires Apple's restricted `com.apple.developer.endpoint-security.client` entitlement (template included in `SentinalXESF.entitlements`) and Developer ID notarization.

### 4. Generate mTLS Certificates & Install Linux Daemon
```bash
cd native-agent/scripts
./generate-mtls-certs.sh ./certs prod-server-01 app.yourdomain.com
sudo ./install-linux.sh
```
