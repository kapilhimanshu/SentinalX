use crate::config::AgentConfig;
use crate::policy_verify::SignedPolicyBundle;
use reqwest::{Certificate, Client, Identity};
use serde::Serialize;
use std::fs;
use std::time::Duration;

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NativeAgentEvent {
    pub hostname: String,
    pub os_type: String,
    pub sensor_layer: String, // LINUX_EBPF_LSM | MACOS_ESF | RUST_RANSOMWARE_GUARD | YARA_X
    pub event_type: String,
    pub severity: String,
    pub action_taken: String, // BLOCKED | KILLED_PID | QUARANTINED | ALERTED
    pub process_name: String,
    pub pid: Option<i32>,
    pub target_path: String,
    pub sha256: Option<String>,
    pub entropy_score: Option<f64>,
    pub rule_name: Option<String>,
    pub summary: String,
}

#[derive(Clone)]
pub struct MtlsControlClient {
    http: Client,
    base_url: String,
    bearer_token: Option<String>,
}

impl MtlsControlClient {
    pub fn build(cfg: &AgentConfig) -> Result<Self, String> {
        let mut builder = Client::builder()
            .use_rustls_tls()
            .https_only(cfg.control_plane_url.starts_with("https://"))
            .timeout(Duration::from_secs(10));

        // Pin SentinalX Root CA if provided
        if let Some(ca_path) = &cfg.mtls_ca_cert {
            if ca_path.exists() {
                let ca_pem = fs::read(ca_path).map_err(|e| format!("Failed reading CA cert: {e}"))?;
                let cert = Certificate::from_pem(&ca_pem).map_err(|e| format!("Invalid CA PEM: {e}"))?;
                builder = builder.add_root_certificate(cert);
            }
        }

        // Attach per-endpoint Mutual TLS client certificate + PKCS#8 private key
        if let Some(id_path) = &cfg.mtls_client_identity_pem {
            if id_path.exists() {
                let pem = fs::read(id_path).map_err(|e| format!("Failed reading mTLS identity PEM: {e}"))?;
                let identity = Identity::from_pem(&pem).map_err(|e| format!("Invalid mTLS client identity PEM: {e}"))?;
                builder = builder.identity(identity);
            }
        }

        let http = builder.build().map_err(|e| format!("Failed building mTLS HTTP client: {e}"))?;
        Ok(Self {
            http,
            base_url: cfg.control_plane_url.clone(),
            bearer_token: cfg.bearer_token.clone(),
        })
    }

    fn apply_auth(&self, req: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        if let Some(tok) = &self.bearer_token {
            req.bearer_auth(tok)
        } else {
            req
        }
    }

    pub async fn push_telemetry(&self, payload: &serde_json::Value) -> Result<(), String> {
        let url = format!("{}/api/devices/telemetry", self.base_url);
        let resp = self
            .apply_auth(self.http.post(&url).json(payload))
            .send()
            .await
            .map_err(|e| format!("Telemetry POST failed: {e}"))?;

        if !resp.status().is_success() {
            return Err(format!("Telemetry rejected with HTTP {}", resp.status()));
        }
        Ok(())
    }

    pub async fn push_native_event(&self, event: &NativeAgentEvent) -> Result<(), String> {
        let url = format!("{}/api/devices/agent/event", self.base_url);
        let resp = self
            .apply_auth(self.http.post(&url).json(event))
            .send()
            .await
            .map_err(|e| format!("Native event POST failed: {e}"))?;

        if !resp.status().is_success() {
            return Err(format!("Native event rejected with HTTP {}", resp.status()));
        }
        Ok(())
    }

    pub async fn fetch_signed_policy_bundle(&self, hostname: &str) -> Result<SignedPolicyBundle, String> {
        let url = format!("{}/api/devices/agent/policy-bundle?hostname={}", self.base_url, hostname);
        let resp = self
            .apply_auth(self.http.get(&url))
            .send()
            .await
            .map_err(|e| format!("Policy bundle GET failed: {e}"))?;

        if !resp.status().is_success() {
            return Err(format!("Policy bundle HTTP {}", resp.status()));
        }

        resp.json::<SignedPolicyBundle>()
            .await
            .map_err(|e| format!("Invalid policy bundle JSON: {e}"))
    }
}
