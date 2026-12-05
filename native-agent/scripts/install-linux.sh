#!/usr/bin/env bash
# SentinalX — Hardened Linux systemd installer for sentinalx-agent + eBPF LSM
set -euo pipefail

if [ "$EUID" -ne 0 ]; then
  echo "Run as root (sudo ./install-linux.sh)"
  exit 1
fi

install -d -m 750 /etc/sentinalx /etc/sentinalx/rules /etc/sentinalx/certs
cp -f ../rules/sentinalx_core.yar /etc/sentinalx/rules/sentinalx_core.yar
cp -f ../sentinalx-agent/target/release/sentinalx-agent /usr/local/bin/sentinalx-agent
chmod 755 /usr/local/bin/sentinalx-agent

cat >/etc/systemd/system/sentinalx-agent.service <<'EOF'
[Unit]
Description=SentinalX Native Rust EDR Agent (eBPF LSM + YARA-X + Ransomware Entropy Guard)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
EnvironmentFile=-/etc/sentinalx/agent.env
ExecStart=/usr/local/bin/sentinalx-agent
Restart=always
RestartSec=3
CPUQuota=5%
MemoryMax=128M
ProtectSystem=strict
ReadWritePaths=/var/run /tmp
NoNewPrivileges=true
CapabilityBoundingSet=CAP_BPF CAP_PERFMON CAP_NET_ADMIN CAP_KILL CAP_DAC_READ_SEARCH
AmbientCapabilities=CAP_BPF CAP_PERFMON CAP_NET_ADMIN CAP_KILL

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now sentinalx-agent.service
systemctl status sentinalx-agent.service --no-pager
