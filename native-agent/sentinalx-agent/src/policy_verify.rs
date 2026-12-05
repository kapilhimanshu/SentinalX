use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ed25519_dalek::{pkcs8::DecodePublicKey, Signature, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedPolicyBundle {
    pub bundle: serde_json::Value,
    pub signature: String,
    pub algorithm: String,
    #[serde(rename = "keyId")]
    pub key_id: String,
}

/// Deterministic canonical JSON matching `server/crypto/passport.js` so Ed25519 signatures verify identically.
pub fn canonical_json(value: &serde_json::Value) -> String {
    match value {
        serde_json::Value::Null => "null".to_string(),
        serde_json::Value::Bool(b) => b.to_string(),
        serde_json::Value::Number(n) => n.to_string(),
        serde_json::Value::String(s) => serde_json::to_string(s).unwrap_or_else(|_| "\"\"".to_string()),
        serde_json::Value::Array(arr) => {
            let items: Vec<String> = arr.iter().map(canonical_json).collect();
            format!("[{}]", items.join(","))
        }
        serde_json::Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let items: Vec<String> = keys
                .into_iter()
                .map(|k| format!("{}:{}", serde_json::to_string(k).unwrap(), canonical_json(&map[k])))
                .collect();
            format!("{{{}}}", items.join(","))
        }
    }
}

pub fn verify_signed_bundle(public_key_pem: &str, signed: &SignedPolicyBundle) -> Result<bool, String> {
    let verifying_key = VerifyingKey::from_public_key_pem(public_key_pem)
        .map_err(|e| format!("Invalid Ed25519 public key PEM: {e}"))?;

    let sig_bytes = URL_SAFE_NO_PAD
        .decode(signed.signature.trim())
        .map_err(|e| format!("Invalid base64url signature: {e}"))?;

    let signature = Signature::from_slice(&sig_bytes)
        .map_err(|e| format!("Invalid Ed25519 signature length: {e}"))?;

    let canonical = canonical_json(&signed.bundle);
    Ok(verifying_key.verify(canonical.as_bytes(), &signature).is_ok())
}

pub fn load_authority_key(path: &Path) -> Option<String> {
    fs::read_to_string(path).ok()
}
