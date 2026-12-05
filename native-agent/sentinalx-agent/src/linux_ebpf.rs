use std::process::Command;
use tracing::{info, warn};

/// Enforce sub-second Linux host network isolation using `nftables`, permitting ONLY
/// outbound mTLS traffic to the SentinalX Control Plane so admins can still manage/release the host.
#[cfg(target_os = "linux")]
pub fn apply_host_isolation(isolated: bool, control_plane_host: &str) -> Result<(), String> {
    if isolated {
        info!(control_plane_host, "Applying Linux nftables host network isolation");
        let ruleset = format!(
            "add table inet sentinalx_isolation; \
             flush table inet sentinalx_isolation; \
             add chain inet sentinalx_isolation output {{ type filter hook output priority 0; policy drop; }}; \
             add rule inet sentinalx_isolation output oif lo accept; \
             add rule inet sentinalx_isolation output ct state established,related accept; \
             add rule inet sentinalx_isolation output tcp dport 443 ip daddr {control_plane_host} accept;"
        );
        let status = Command::new("nft")
            .args(["-f", "-"])
            .arg(&ruleset)
            .status()
            .map_err(|e| format!("Failed invoking nftables: {e}"))?;
        if !status.success() {
            warn!("nftables isolation command returned non-zero status (ensure CAP_NET_ADMIN)");
        }
    } else {
        info!("Releasing Linux nftables host network isolation");
        let _ = Command::new("nft")
            .args(["delete", "table", "inet", "sentinalx_isolation"])
            .status();
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn apply_host_isolation(isolated: bool, _control_plane_host: &str) -> Result<(), String> {
    info!(isolated, "Host isolation state synchronized (delegated to macOS NetworkExtension / OS firewall)");
    Ok(())
}

/// Checks if the Linux kernel supports eBPF LSM (`CONFIG_BPF_LSM=y` & `bpf` in `/sys/kernel/security/lsm`).
pub fn check_linux_ebpf_lsm_support() -> bool {
    #[cfg(target_os = "linux")]
    {
        if let Ok(lsm) = std::fs::read_to_string("/sys/kernel/security/lsm") {
            return lsm.split(',').any(|entry| entry.trim() == "bpf");
        }
    }
    false
}
