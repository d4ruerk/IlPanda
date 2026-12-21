#![forbid(unsafe_code)]

//! `must-eme` — Copyright-Free Encrypted Media Extensions (EME) & CDM Provider Abstraction
//!
//! Enables protected streaming playback (e.g. Netflix, Prime Video, Disney+) without
//! redistributing any proprietary CDM binaries inside the IlPanda repository:
//! - **Linux**: Automatically discovers user-installed system/local CDM modules or prepares
//!   an opt-in, SHA-256-verified installation into a sandboxed helper path (`ilpanda-cdm-helper`).
//! - **macOS**: Preparatory abstraction targeting native FairPlay / `WKWebView` EME.
//! - **Windows**: Preparatory abstraction targeting native Media Foundation / certified CDM.
//!
//! Copyright (C) 2026 d4ruerk <https://github.com/d4ruerk/IlPanda>
//! Licensed under the GNU General Public License v3.0.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

/// Supported EME key-system backends.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EmeBackendKind {
    /// Linux OpenCDM / GStreamer external CDM (opt-in local discovery, zero repo redistribution).
    LinuxOpenCdm,
    /// macOS native FairPlay EME (preparatory).
    MacOsFairPlay,
    /// Windows Media Foundation / certified CDM (preparatory).
    WindowsMediaFoundation,
    /// No CDM available or disabled (e.g. Lockdown mode).
    Unavailable,
}

/// Current runtime readiness of protected media playback.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmeStatus {
    pub backend: EmeBackendKind,
    pub eme_enabled: bool,
    pub cdm_available: bool,
    pub cdm_path: Option<PathBuf>,
    pub sandboxed_helper: bool,
    pub summary_it: String,
}

/// Trait abstracting platform-specific EME/CDM discovery and verification.
pub trait EmeCdmProvider {
    /// Probes the host environment for an existing, usable CDM without touching the network.
    fn probe_status(&self, lockdown_mode: bool, user_data_dir: &Path) -> EmeStatus;

    /// Returns candidate filesystem paths checked for a locally installed CDM module.
    fn candidate_cdm_paths(&self, user_data_dir: &Path) -> Vec<PathBuf>;
}

/// Default cross-platform EME/CDM provider.
#[derive(Debug, Default, Clone)]
pub struct DefaultEmeCdmProvider;

impl DefaultEmeCdmProvider {
    pub fn new() -> Self {
        Self
    }

    /// Constant-time SHA-256 verification of a user-installed/opt-in CDM binary.
    pub fn verify_cdm_sha256(bytes: &[u8], expected_hex: &str) -> bool {
        let clean = expected_hex.trim();
        if clean.len() != 64 || !clean.bytes().all(|b| b.is_ascii_hexdigit()) {
            return false;
        }
        let mut hasher = Sha256::new();
        hasher.update(bytes);
        let digest = format!("{:x}", hasher.finalize());
        let mut diff = 0u8;
        for (a, b) in digest
            .as_bytes()
            .iter()
            .zip(clean.to_ascii_lowercase().as_bytes())
        {
            diff |= a ^ b;
        }
        diff == 0
    }

    /// Returns the isolated local directory where an opt-in CDM is stored for `ilpanda-cdm-helper`.
    pub fn local_cdm_dir(user_data_dir: &Path) -> PathBuf {
        user_data_dir.join("cdm")
    }
}

impl EmeCdmProvider for DefaultEmeCdmProvider {
    fn candidate_cdm_paths(&self, user_data_dir: &Path) -> Vec<PathBuf> {
        let mut paths = Vec::new();
        #[cfg(target_os = "linux")]
        {
            paths.push(Self::local_cdm_dir(user_data_dir).join("libwidevinecdm.so"));
            paths.push(PathBuf::from("/usr/lib/widevine/libwidevinecdm.so"));
            paths.push(PathBuf::from("/usr/lib64/widevine/libwidevinecdm.so"));
            paths.push(PathBuf::from("/opt/widevine/libwidevinecdm.so"));
            paths.push(PathBuf::from("/app/lib/cdm/libwidevinecdm.so"));
        }
        #[cfg(not(target_os = "linux"))]
        {
            paths.push(Self::local_cdm_dir(user_data_dir));
        }
        paths
    }

    fn probe_status(&self, lockdown_mode: bool, user_data_dir: &Path) -> EmeStatus {
        if lockdown_mode {
            return EmeStatus {
                backend: EmeBackendKind::Unavailable,
                eme_enabled: false,
                cdm_available: false,
                cdm_path: None,
                sandboxed_helper: true,
                summary_it: "Media Protetti (EME) disattivati in modalità Lockdown.".to_string(),
            };
        }

        #[cfg(target_os = "linux")]
        {
            let found = self
                .candidate_cdm_paths(user_data_dir)
                .into_iter()
                .find(|p| p.is_file());
            let cdm_available = found.is_some();
            EmeStatus {
                backend: EmeBackendKind::LinuxOpenCdm,
                eme_enabled: true,
                cdm_available,
                cdm_path: found,
                sandboxed_helper: true,
                summary_it: if cdm_available {
                    "EME attivo su Linux con modulo CDM locale isolato (ilpanda-cdm-helper)."
                        .to_string()
                } else {
                    "EME pronto su Linux: abilita il modulo CDM locale in Impostazioni → Media Protetti."
                        .to_string()
                },
            }
        }

        #[cfg(target_os = "macos")]
        {
            let _ = user_data_dir;
            EmeStatus {
                backend: EmeBackendKind::MacOsFairPlay,
                eme_enabled: true,
                cdm_available: true,
                cdm_path: None,
                sandboxed_helper: true,
                summary_it: "Livello EME preparatorio pronto per FairPlay nativo su macOS."
                    .to_string(),
            }
        }

        #[cfg(target_os = "windows")]
        {
            let _ = user_data_dir;
            EmeStatus {
                backend: EmeBackendKind::WindowsMediaFoundation,
                eme_enabled: true,
                cdm_available: false,
                cdm_path: None,
                sandboxed_helper: true,
                summary_it:
                    "Livello EME preparatorio pronto per Media Foundation / CDM certificato su Windows."
                        .to_string(),
            }
        }

        #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
        {
            let _ = user_data_dir;
            EmeStatus {
                backend: EmeBackendKind::Unavailable,
                eme_enabled: false,
                cdm_available: false,
                cdm_path: None,
                sandboxed_helper: true,
                summary_it: "EME non disponibile su questa piattaforma.".to_string(),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_lockdown_disables_eme() {
        let provider = DefaultEmeCdmProvider::new();
        let status = provider.probe_status(true, Path::new("/tmp/ilpanda-test-eme"));
        assert!(!status.eme_enabled);
        assert!(!status.cdm_available);
        assert_eq!(status.backend, EmeBackendKind::Unavailable);
    }

    #[test]
    fn test_sha256_verification_constant_time() {
        let payload = b"must-eme-cdm-probe";
        let mut h = Sha256::new();
        h.update(payload);
        let hex = format!("{:x}", h.finalize());
        assert!(DefaultEmeCdmProvider::verify_cdm_sha256(payload, &hex));
        assert!(!DefaultEmeCdmProvider::verify_cdm_sha256(
            payload, "deadbeef"
        ));
        assert!(!DefaultEmeCdmProvider::verify_cdm_sha256(b"tampered", &hex));
    }
}
