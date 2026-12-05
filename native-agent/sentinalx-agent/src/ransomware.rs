use std::collections::{HashMap, VecDeque};
use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::time::{Duration, Instant};

/// Maximum bytes sampled per file for sub-millisecond Shannon entropy scoring.
const ENTROPY_SAMPLE_BYTES: usize = 64 * 1024;

/// Common already-compressed formats ignored to prevent false-positive ransomware alerts.
const IGNORED_COMPRESSED_EXTS: &[&str] = &[
    "zip", "gz", "tgz", "bz2", "xz", "7z", "rar", "zst", "png", "jpg", "jpeg", "webp", "mp4",
    "mkv", "mp3", "pdf", "woff2", "dmg", "pkg", "deb", "rpm",
];

#[derive(Debug, Clone)]
pub struct RansomwareVerdict {
    pub triggered: bool,
    pub entropy_bits_per_byte: f64,
    pub burst_count: usize,
    pub reason: String,
}

/// Computes Shannon Entropy H(X) = -Σ p(x) * log2(p(x)) in bits per byte (range 0.0 ..= 8.0).
/// Encrypted / ransomware-ciphered payloads cluster tightly above 7.2 – 7.99 bits/byte.
pub fn shannon_entropy(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in bytes {
        counts[b as usize] += 1;
    }
    let len = bytes.len() as f64;
    let mut entropy = 0.0;
    for &c in &counts {
        if c > 0 {
            let p = c as f64 / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}

pub fn file_shannon_entropy(path: &Path) -> std::io::Result<f64> {
    let mut file = File::open(path)?;
    let mut buf = vec![0u8; ENTROPY_SAMPLE_BYTES];
    let n = file.read(&mut buf)?;
    buf.truncate(n);
    Ok(shannon_entropy(&buf))
}

pub fn is_ignored_compressed_extension(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .map(|ext| IGNORED_COMPRESSED_EXTS.contains(&ext.to_ascii_lowercase().as_str()))
        .unwrap_or(false)
}

/// Sliding-window ransomware behavioral detector.
/// Tracks rapid high-entropy file modifications per actor/directory within a 5-second window.
pub struct RansomwareEntropyGuard {
    entropy_threshold: f64,
    burst_limit: usize,
    window: Duration,
    actor_windows: HashMap<String, VecDeque<Instant>>,
}

impl RansomwareEntropyGuard {
    pub fn new(entropy_threshold: f64, burst_limit: usize, window: Duration) -> Self {
        Self {
            entropy_threshold,
            burst_limit,
            window,
            actor_windows: HashMap::new(),
        }
    }

    pub fn inspect_write(&mut self, actor_key: &str, path: &Path, sample: &[u8]) -> RansomwareVerdict {
        if is_ignored_compressed_extension(path) || sample.len() < 256 {
            return RansomwareVerdict {
                triggered: false,
                entropy_bits_per_byte: 0.0,
                burst_count: 0,
                reason: "Ignored compressed format or small file".to_string(),
            };
        }

        let entropy = shannon_entropy(sample);
        if entropy < self.entropy_threshold {
            return RansomwareVerdict {
                triggered: false,
                entropy_bits_per_byte: entropy,
                burst_count: 0,
                reason: format!("Normal entropy ({entropy:.2} bits/byte)"),
            };
        }

        let now = Instant::now();
        let queue = self.actor_windows.entry(actor_key.to_string()).or_default();
        queue.push_back(now);
        while let Some(&front) = queue.front() {
            if now.duration_since(front) > self.window {
                queue.pop_front();
            } else {
                break;
            }
        }

        let burst_count = queue.len();
        let triggered = burst_count >= self.burst_limit;

        RansomwareVerdict {
            triggered,
            entropy_bits_per_byte: entropy,
            burst_count,
            reason: if triggered {
                format!(
                    "RANSOMWARE_ENTROPY_BURST: {burst_count} high-entropy writes ({entropy:.2} bits/byte >= {:.2}) within {}s",
                    self.entropy_threshold,
                    self.window.as_secs()
                )
            } else {
                format!("High-entropy write observed ({entropy:.2} bits/byte; burst {burst_count}/{})", self.burst_limit)
            },
        }
    }
}

/// Terminate an offending process on Linux/macOS immediately upon verified ransomware burst.
#[cfg(unix)]
pub fn kill_offending_pid(pid: i32) -> bool {
    if pid <= 1 {
        return false;
    }
    std::process::Command::new("kill")
        .args(["-9", &pid.to_string()])
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

#[cfg(not(unix))]
pub fn kill_offending_pid(_pid: i32) -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn detects_high_entropy_ransomware_burst_and_ignores_plaintext() {
        let mut guard = RansomwareEntropyGuard::new(7.2, 3, Duration::from_secs(5));
        let plaintext = b"Quarterly financial report summary text repeated plaintext ".repeat(20);
        let low = guard.inspect_write("pid:4201", &PathBuf::from("report.docx"), &plaintext);
        assert!(!low.triggered);
        assert!(low.entropy_bits_per_byte < 5.0);

        // Pseudo-random uniformly distributed bytes simulate AES/ChaCha ransomware ciphertext (~8.0 bits/byte)
        let encrypted: Vec<u8> = (0..4096u32).map(|i| ((i.wrapping_mul(1664525).wrapping_add(1013904223)) >> 16) as u8).collect();
        assert!(!guard.inspect_write("pid:4201", &PathBuf::from("doc1.locked"), &encrypted).triggered);
        assert!(!guard.inspect_write("pid:4201", &PathBuf::from("doc2.locked"), &encrypted).triggered);
        let third = guard.inspect_write("pid:4201", &PathBuf::from("doc3.locked"), &encrypted);
        assert!(third.triggered);
        assert!(third.entropy_bits_per_byte > 7.5);
    }
}
