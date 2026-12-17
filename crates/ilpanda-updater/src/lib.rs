#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GitHubReleaseAsset {
    pub name: String,
    pub browser_download_url: String,
    pub size: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GitHubRelease {
    pub tag_name: String,
    pub name: Option<String>,
    pub html_url: String,
    pub body: Option<String>,
    pub assets: Vec<GitHubReleaseAsset>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct SemVer {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
}

impl SemVer {
    pub fn parse(s: &str) -> Option<Self> {
        let cleaned = s.trim().trim_start_matches('v');
        let parts: Vec<&str> = cleaned.split('.').collect();
        if parts.len() < 3 {
            return None;
        }
        let major = parts[0].parse().ok()?;
        let minor = parts[1].parse().ok()?;
        let patch = parts[2].split('-').next()?.parse().ok()?;
        Some(Self {
            major,
            minor,
            patch,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum UpdateStatus {
    UpToDate,
    UpdateAvailable {
        current_version: String,
        latest_version: String,
        release_url: String,
        is_flatpak: bool,
        instruction_message: String,
    },
    CheckFailed(String),
}

pub struct PandaUpdater {
    current_version: String,
}

impl PandaUpdater {
    pub fn new(current_version: &str) -> Self {
        Self {
            current_version: current_version.to_string(),
        }
    }

    /// Check if IlPanda is currently running inside an isolated Flatpak container
    pub fn is_flatpak_environment() -> bool {
        Path::new("/.flatpak-info").exists()
    }

    /// Evaluates a GitHub release payload against the current installed version
    pub fn evaluate_release(&self, release: &GitHubRelease) -> UpdateStatus {
        let current_semver = match SemVer::parse(&self.current_version) {
            Some(v) => v,
            None => return UpdateStatus::CheckFailed("Invalid local version string".to_string()),
        };

        let latest_semver = match SemVer::parse(&release.tag_name) {
            Some(v) => v,
            None => {
                return UpdateStatus::CheckFailed("Invalid release tag from GitHub".to_string())
            }
        };

        if latest_semver > current_semver {
            let is_flatpak = Self::is_flatpak_environment();
            let instruction_message = if is_flatpak {
                format!(
                    "🐼 Nuova versione {} disponibile! Poiché IlPanda è installato come Flatpak protetto, esegui 'flatpak update io.github.d4ruerk.IlPanda' o aggiorna tramite il gestore Software del tuo sistema.",
                    release.tag_name
                )
            } else {
                format!(
                    "🐼 Nuova versione {} disponibile per il download su GitHub: {}",
                    release.tag_name, release.html_url
                )
            };

            UpdateStatus::UpdateAvailable {
                current_version: self.current_version.clone(),
                latest_version: release.tag_name.clone(),
                release_url: release.html_url.clone(),
                is_flatpak,
                instruction_message,
            }
        } else {
            UpdateStatus::UpToDate
        }
    }

    /// Verify SHA-256 hash of downloaded asset against expected checksum
    pub fn verify_asset_sha256(data: &[u8], expected_sha256_hex: &str) -> bool {
        let mut hasher = Sha256::new();
        hasher.update(data);
        let digest = format!("{:x}", hasher.finalize());
        digest.eq_ignore_ascii_case(expected_sha256_hex.trim())
    }
}
