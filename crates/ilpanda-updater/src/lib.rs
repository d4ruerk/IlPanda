#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::Path;
use std::process::Command;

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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SemVer {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
    pub is_prerelease: bool,
}

impl Ord for SemVer {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        (self.major, self.minor, self.patch, !self.is_prerelease).cmp(&(
            other.major,
            other.minor,
            other.patch,
            !other.is_prerelease,
        ))
    }
}

impl PartialOrd for SemVer {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl SemVer {
    pub fn parse(s: &str) -> Option<Self> {
        let cleaned = s.trim().trim_start_matches('v');
        // Strip SemVer build metadata (+...) before parsing core and pre-release (L-10)
        let no_build = cleaned.split('+').next().unwrap_or(cleaned);
        let (core, has_pre) = match no_build.split_once('-') {
            Some((c, pre)) => (c, !pre.trim().is_empty()),
            None => (no_build, false),
        };
        let parts: Vec<&str> = core.split('.').collect();
        if parts.len() != 3 {
            return None;
        }
        let major = parts[0].parse().ok()?;
        let minor = parts[1].parse().ok()?;
        let patch = parts[2].parse().ok()?;
        Some(Self {
            major,
            minor,
            patch,
            is_prerelease: has_pre,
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

    /// Returns the preferred platform release asset filename substring for this OS/arch.
    pub fn preferred_asset_suffix() -> &'static str {
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        {
            "-linux-x86_64.flatpak"
        }
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        {
            "-macos-AppleSilicon-arm64.tar.gz"
        }
        #[cfg(all(target_os = "windows", target_arch = "x86_64"))]
        {
            "-windows-x86_64-portable.zip"
        }
        #[cfg(not(any(
            all(target_os = "linux", target_arch = "x86_64"),
            all(target_os = "macos", target_arch = "aarch64"),
            all(target_os = "windows", target_arch = "x86_64"),
        )))]
        {
            ""
        }
    }

    /// Picks the verified GitHub download URL for the matching platform asset, if present.
    pub fn pick_platform_asset(release: &GitHubRelease) -> Option<&GitHubReleaseAsset> {
        let suffix = Self::preferred_asset_suffix();
        if suffix.is_empty() {
            return None;
        }
        release.assets.iter().find(|a| {
            a.name.ends_with(suffix)
                && a.browser_download_url
                    .starts_with("https://github.com/d4ruerk/IlPanda/")
        })
    }

    /// Human-readable description of the OS/architecture package targeted by this build.
    pub fn platform_label() -> &'static str {
        if Self::is_flatpak_environment() {
            return "Linux Flatpak (x86_64)";
        }
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        {
            "Linux (x86_64)"
        }
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        {
            "macOS Apple Silicon (arm64)"
        }
        #[cfg(all(target_os = "windows", target_arch = "x86_64"))]
        {
            "Windows Portable (x86_64)"
        }
        #[cfg(not(any(
            all(target_os = "linux", target_arch = "x86_64"),
            all(target_os = "macos", target_arch = "aarch64"),
            all(target_os = "windows", target_arch = "x86_64"),
        )))]
        {
            "Sorgente / Altro OS"
        }
    }

    /// Downloads the matching OS release asset over TLS into `updates_dir` and, when
    /// running inside Flatpak or with a `.flatpak` bundle, attempts a non-destructive
    /// user-scope update preserving all profile data.
    pub fn download_and_stage_update(
        release: &GitHubRelease,
        updates_dir: &Path,
    ) -> Result<std::path::PathBuf, String> {
        let asset = Self::pick_platform_asset(release).ok_or_else(|| {
            "Nessun pacchetto compatibile trovato per questo sistema operativo".to_string()
        })?;
        if !asset
            .browser_download_url
            .starts_with("https://github.com/d4ruerk/IlPanda/")
        {
            return Err("URL pacchetto non autorizzato".to_string());
        }
        let safe_name = Path::new(&asset.name)
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| "Nome file aggiornamento non valido".to_string())?;
        std::fs::create_dir_all(updates_dir)
            .map_err(|e| format!("Impossibile creare cartella aggiornamenti: {e}"))?;
        let dest = updates_dir.join(safe_name);
        let ua = format!("User-Agent: IlPanda-Updater/{}", env!("CARGO_PKG_VERSION"));
        let out = Command::new("curl")
            .args([
                "-fsSL",
                "--proto",
                "=https",
                "--tlsv1.2",
                "--max-redirs",
                "5",
                "--max-time",
                "120",
                "-H",
                &ua,
                "-o",
            ])
            .arg(&dest)
            .arg(&asset.browser_download_url)
            .output()
            .map_err(|e| format!("Impossibile avviare curl per download aggiornamento: {e}"))?;
        if !out.status.success() {
            let _ = std::fs::remove_file(&dest);
            return Err(format!(
                "Download aggiornamento fallito (stato {:?})",
                out.status.code()
            ));
        }

        // On Linux Flatpak, trigger non-destructive user update without wiping data
        #[cfg(target_os = "linux")]
        if Self::is_flatpak_environment() {
            let _ = Command::new("flatpak-spawn")
                .args([
                    "--host",
                    "flatpak",
                    "update",
                    "-y",
                    "io.github.d4ruerk.IlPanda",
                ])
                .spawn();
        } else if safe_name.ends_with(".flatpak") {
            let _ = Command::new("flatpak")
                .args(["install", "--user", "--reinstall", "-y"])
                .arg(&dest)
                .spawn();
        }

        Ok(dest)
    }

    /// Fetches the latest GitHub release metadata over TLS (system `curl`, no shell interpolation).
    pub fn fetch_latest_release() -> Result<GitHubRelease, String> {
        let ua = format!("User-Agent: IlPanda-Updater/{}", env!("CARGO_PKG_VERSION"));
        let output = Command::new("curl")
            .args([
                "-fsSL",
                "--proto",
                "=https",
                "--tlsv1.2",
                "--max-time",
                "8",
                "-H",
                "Accept: application/vnd.github+json",
                "-H",
                &ua,
                "https://api.github.com/repos/d4ruerk/IlPanda/releases/latest",
            ])
            .output()
            .map_err(|e| format!("Impossibile avviare curl per controllo aggiornamenti: {e}"))?;
        if !output.status.success() {
            return Err(format!(
                "Controllo aggiornamenti fallito (HTTP/rete): stato {:?}",
                output.status.code()
            ));
        }
        let body = String::from_utf8(output.stdout)
            .map_err(|_| "Risposta GitHub non valida (UTF-8)".to_string())?;
        serde_json::from_str::<GitHubRelease>(&body)
            .map_err(|e| format!("JSON release GitHub non valido: {e}"))
    }

    /// Checks GitHub for a newer release compared to the current version.
    pub fn check_latest_update(&self) -> (UpdateStatus, Option<GitHubRelease>) {
        match Self::fetch_latest_release() {
            Ok(release) => {
                let status = self.evaluate_release(&release);
                (status, Some(release))
            }
            Err(err) => (UpdateStatus::CheckFailed(err), None),
        }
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
            let safe_release_url = if release
                .html_url
                .starts_with("https://github.com/d4ruerk/IlPanda/")
            {
                release.html_url.clone()
            } else {
                "https://github.com/d4ruerk/IlPanda/releases".to_string()
            };
            let is_flatpak = Self::is_flatpak_environment();
            let instruction_message = if is_flatpak {
                format!(
                    "🐼 Nuova versione {} disponibile! Poiché IlPanda è installato come Flatpak protetto, esegui 'flatpak update io.github.d4ruerk.IlPanda' o aggiorna tramite il gestore Software del tuo sistema.",
                    release.tag_name
                )
            } else {
                format!(
                    "🐼 Nuova versione {} disponibile per il download su GitHub: {}",
                    release.tag_name, safe_release_url
                )
            };

            UpdateStatus::UpdateAvailable {
                current_version: self.current_version.clone(),
                latest_version: release.tag_name.clone(),
                release_url: safe_release_url,
                is_flatpak,
                instruction_message,
            }
        } else {
            UpdateStatus::UpToDate
        }
    }

    /// Verify SHA-256 checksum of downloaded asset against expected digest.
    /// Note: authenticity/origin trust depends on TLS verification against github.com and
    /// matching signed checksums; standalone cryptographic signature verification is not yet bundled.
    pub fn verify_asset_sha256(data: &[u8], expected_sha256_hex: &str) -> bool {
        let clean = expected_sha256_hex.trim();
        if clean.len() != 64 || !clean.bytes().all(|b| b.is_ascii_hexdigit()) {
            return false;
        }
        let mut hasher = Sha256::new();
        hasher.update(data);
        let digest = format!("{:x}", hasher.finalize());
        digest.eq_ignore_ascii_case(clean)
    }
}
