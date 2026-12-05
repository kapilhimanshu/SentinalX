use std::env;
use std::path::PathBuf;

#[derive(Debug, Clone)]
pub struct AgentConfig {
    pub control_plane_url: String,
    pub device_hostname: String,
    pub owner_email: String,
    pub bearer_token: Option<String>,
    pub mtls_ca_cert: Option<PathBuf>,
    pub mtls_client_identity_pem: Option<PathBuf>,
    pub authority_public_key_pem: Option<PathBuf>,
    pub yara_rules_path: PathBuf,
    pub watch_directories: Vec<PathBuf>,
    pub heartbeat_interval_secs: u64,
    pub entropy_threshold: f64,
    pub entropy_burst_limit: usize,
    pub esf_socket_path: PathBuf,
}

impl AgentConfig {
    pub fn from_env() -> Self {
        let hostname = env::var("SENTINALX_HOSTNAME")
            .ok()
            .or_else(|| sysinfo::System::host_name())
            .unwrap_or_else(|| "sentinalx-host".to_string());

        let watch_dirs = env::var("SENTINALX_WATCH_DIRS")
            .unwrap_or_else(|_| "/tmp,/home,/Users".to_string())
            .split(',')
            .map(|s| PathBuf::from(s.trim()))
            .filter(|p| p.exists())
            .collect();

        Self {
            control_plane_url: env::var("SENTINALX_API_URL")
                .unwrap_or_else(|_| "https://app.yourdomain.com".to_string())
                .trim_end_matches('/')
                .to_string(),
            device_hostname: hostname,
            owner_email: env::var("SENTINALX_OWNER_EMAIL")
                .unwrap_or_else(|_| "devops@sentinalx.io".to_string()),
            bearer_token: env::var("SENTINALX_TOKEN").ok().filter(|s| !s.is_empty()),
            mtls_ca_cert: env::var("SENTINALX_MTLS_CA").ok().map(PathBuf::from),
            mtls_client_identity_pem: env::var("SENTINALX_MTLS_IDENTITY").ok().map(PathBuf::from),
            authority_public_key_pem: env::var("SENTINALX_AUTHORITY_PUBKEY").ok().map(PathBuf::from),
            yara_rules_path: PathBuf::from(
                env::var("SENTINALX_YARA_RULES")
                    .unwrap_or_else(|_| "/etc/sentinalx/rules/sentinalx_core.yar".to_string()),
            ),
            watch_directories: watch_dirs,
            heartbeat_interval_secs: env::var("SENTINALX_HEARTBEAT_SECS")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(30),
            entropy_threshold: env::var("SENTINALX_ENTROPY_THRESHOLD")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(7.2),
            entropy_burst_limit: env::var("SENTINALX_ENTROPY_BURST_LIMIT")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(5),
            esf_socket_path: PathBuf::from(
                env::var("SENTINALX_ESF_SOCKET")
                    .unwrap_or_else(|_| "/var/run/sentinalx-esf.sock".to_string()),
            ),
        }
    }
}
