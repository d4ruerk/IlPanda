#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::process::Command;

const ALLOWED_GITHUB_PREFIX: &str = "https://github.com/d4ruerk/IlPanda/";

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

/// Coherent outcome of downloading, verifying, and applying an update package.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AppliedUpdateOutcome {
    /// Binary or AppImage was atomically replaced in place; restart IlPanda to run the new version.
    AppliedRestartRequired {
        version: String,
        installed_path: PathBuf,
        backup_path: Option<PathBuf>,
        sha256_verified: bool,
    },
    /// Flatpak bundle was downloaded and verified locally; user/system Flatpak daemon must apply it
    /// (BUG-048: never invoke `flatpak-spawn --host`).
    StagedForFlatpak {
        version: String,
        bundle_path: PathBuf,
        sha256_verified: bool,
        command_hint: String,
    },
    /// Package was downloaded and verified into `updates_dir`, but automatic in-place swap
    /// was not possible (e.g., system-owned `/usr/bin`, `.dmg`, `.deb`, or read-only directory).
    StagedManualInstall {
        version: String,
        artifact_path: PathBuf,
        sha256_verified: bool,
        reason: String,
    },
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

    /// Returns the primary preferred platform release asset filename suffix for this OS/arch.
    pub fn preferred_asset_suffix() -> &'static str {
        Self::preferred_asset_suffixes_for_env(Self::is_flatpak_environment())
            .first()
            .copied()
            .unwrap_or("")
    }

    /// Returns prioritized platform release asset suffixes for the current OS/arch and runtime.
    pub fn preferred_asset_suffixes_for_env(is_flatpak: bool) -> &'static [&'static str] {
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        {
            if is_flatpak {
                &["-linux-x86_64.flatpak", ".flatpak"]
            } else {
                &[
                    "-linux-x86_64.tar.gz",
                    "-linux-x86_64.AppImage",
                    ".AppImage",
                    "-linux-x86_64.flatpak",
                    ".tar.gz",
                    ".flatpak",
                ]
            }
        }
        #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
        {
            if is_flatpak {
                &["-linux-aarch64.flatpak", "-linux-arm64.flatpak", ".flatpak"]
            } else {
                &[
                    "-linux-aarch64.tar.gz",
                    "-linux-arm64.tar.gz",
                    "-linux-aarch64.AppImage",
                    "-linux-arm64.AppImage",
                    "-linux-aarch64.flatpak",
                    ".tar.gz",
                ]
            }
        }
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        {
            let _ = is_flatpak;
            &[
                "-macos-AppleSilicon-arm64.tar.gz",
                "-macos-arm64.tar.gz",
                "-darwin-arm64.tar.gz",
                ".dmg",
            ]
        }
        #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
        {
            let _ = is_flatpak;
            &["-macos-x86_64.tar.gz", "-darwin-x86_64.tar.gz", ".dmg"]
        }
        #[cfg(all(target_os = "windows", target_arch = "x86_64"))]
        {
            let _ = is_flatpak;
            &[
                "-windows-x86_64-portable.zip",
                "-windows-x86_64.zip",
                "-windows-x86_64.exe",
                ".zip",
                ".exe",
            ]
        }
        #[cfg(not(any(
            all(target_os = "linux", target_arch = "x86_64"),
            all(target_os = "linux", target_arch = "aarch64"),
            all(target_os = "macos", target_arch = "aarch64"),
            all(target_os = "macos", target_arch = "x86_64"),
            all(target_os = "windows", target_arch = "x86_64"),
        )))]
        {
            let _ = is_flatpak;
            &[]
        }
    }

    /// Picks the verified GitHub download asset for the matching platform and runtime environment.
    pub fn pick_platform_asset_for_env(
        release: &GitHubRelease,
        is_flatpak: bool,
    ) -> Option<&GitHubReleaseAsset> {
        let suffixes = Self::preferred_asset_suffixes_for_env(is_flatpak);
        for suffix in suffixes {
            let suffix_lower = suffix.to_ascii_lowercase();
            if let Some(asset) = release.assets.iter().find(|a| {
                let name_lower = a.name.to_ascii_lowercase();
                if name_lower.ends_with(".sha256")
                    || name_lower.ends_with(".sha256sum")
                    || name_lower.ends_with(".sig")
                    || name_lower.ends_with(".asc")
                {
                    return false;
                }
                name_lower.ends_with(&suffix_lower)
                    && a.browser_download_url.starts_with(ALLOWED_GITHUB_PREFIX)
            }) {
                return Some(asset);
            }
        }
        None
    }

    /// Picks the verified GitHub download URL for the matching platform asset, if present.
    pub fn pick_platform_asset(release: &GitHubRelease) -> Option<&GitHubReleaseAsset> {
        Self::pick_platform_asset_for_env(release, Self::is_flatpak_environment())
    }

    /// Finds an optional SHA-256 checksum asset in the release matching `asset_name`.
    pub fn pick_checksum_asset<'a>(
        release: &'a GitHubRelease,
        asset_name: &str,
    ) -> Option<&'a GitHubReleaseAsset> {
        let exact_sha256 = format!("{asset_name}.sha256").to_ascii_lowercase();
        let exact_sha256sum = format!("{asset_name}.sha256sum").to_ascii_lowercase();
        if let Some(a) = release.assets.iter().find(|a| {
            let n = a.name.to_ascii_lowercase();
            (n == exact_sha256 || n == exact_sha256sum)
                && a.browser_download_url.starts_with(ALLOWED_GITHUB_PREFIX)
        }) {
            return Some(a);
        }
        release.assets.iter().find(|a| {
            let n = a.name.to_ascii_lowercase();
            (n == "sha256sums"
                || n == "sha256sums.txt"
                || n == "checksums.txt"
                || n == "checksums.sha256")
                && a.browser_download_url.starts_with(ALLOWED_GITHUB_PREFIX)
        })
    }

    /// Extracts the 64-char hex SHA-256 digest for `asset_name` from a `.sha256` or `SHA256SUMS` file.
    pub fn extract_sha256_for_asset(checksum_text: &str, asset_name: &str) -> Option<String> {
        let target_file = Path::new(asset_name)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(asset_name);
        let mut standalone_candidate: Option<String> = None;
        let mut non_empty_lines = 0usize;

        for raw_line in checksum_text.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            non_empty_lines += 1;
            let mut parts = line.split_whitespace();
            let hash = match parts.next() {
                Some(h) if h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()) => h,
                _ => continue,
            };
            if let Some(rest_name) = parts.next() {
                let clean_name = rest_name.trim_start_matches('*');
                let base = Path::new(clean_name)
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or(clean_name);
                if base == target_file {
                    return Some(hash.to_ascii_lowercase());
                }
            } else if standalone_candidate.is_none() {
                standalone_candidate = Some(hash.to_ascii_lowercase());
            }
        }
        if non_empty_lines == 1 {
            standalone_candidate
        } else {
            None
        }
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
        #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
        {
            "Linux (aarch64)"
        }
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        {
            "macOS Apple Silicon (arm64)"
        }
        #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
        {
            "macOS Intel (x86_64)"
        }
        #[cfg(all(target_os = "windows", target_arch = "x86_64"))]
        {
            "Windows Portable (x86_64)"
        }
        #[cfg(not(any(
            all(target_os = "linux", target_arch = "x86_64"),
            all(target_os = "linux", target_arch = "aarch64"),
            all(target_os = "macos", target_arch = "aarch64"),
            all(target_os = "macos", target_arch = "x86_64"),
            all(target_os = "windows", target_arch = "x86_64"),
        )))]
        {
            "Sorgente / Altro OS"
        }
    }

    fn download_url_to_path(url: &str, dest: &Path) -> Result<(), String> {
        if !url.starts_with(ALLOWED_GITHUB_PREFIX) {
            return Err("URL pacchetto non autorizzato".to_string());
        }
        if let Some(parent) = dest.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("Impossibile creare cartella aggiornamenti: {e}"))?;
        }
        let part_path = dest.with_extension(format!(
            "{}part",
            dest.extension()
                .and_then(|e| e.to_str())
                .map(|e| format!("{e}."))
                .unwrap_or_default()
        ));
        let _ = std::fs::remove_file(&part_path);
        let ua = format!("User-Agent: IlPanda-Updater/{}", env!("CARGO_PKG_VERSION"));
        let out = Command::new("curl")
            .args([
                "-fsSL",
                "--proto",
                "=https",
                "--proto-redir",
                "=https",
                "--tlsv1.2",
                "--max-redirs",
                "5",
                "--max-time",
                "180",
                "-H",
                &ua,
                "-o",
            ])
            .arg(&part_path)
            .arg("--")
            .arg(url)
            .output()
            .map_err(|e| format!("Impossibile avviare curl per download aggiornamento: {e}"))?;
        if !out.status.success() {
            let _ = std::fs::remove_file(&part_path);
            return Err(format!(
                "Download aggiornamento fallito (stato {:?})",
                out.status.code()
            ));
        }
        std::fs::rename(&part_path, dest).map_err(|e| {
            let _ = std::fs::remove_file(&part_path);
            format!("Impossibile finalizzare il file scaricato: {e}")
        })
    }

    fn verify_downloaded_asset_if_checksum_present(
        release: &GitHubRelease,
        asset_name: &str,
        downloaded_path: &Path,
        updates_dir: &Path,
    ) -> Result<bool, String> {
        let Some(checksum_asset) = Self::pick_checksum_asset(release, asset_name) else {
            return Ok(false);
        };
        let checksum_dest = updates_dir.join(format!("{}.checksum.tmp", sanitize_tag(asset_name)));
        Self::download_url_to_path(&checksum_asset.browser_download_url, &checksum_dest)?;
        let checksum_text = std::fs::read_to_string(&checksum_dest)
            .map_err(|e| format!("Impossibile leggere il file SHA-256: {e}"))?;
        let _ = std::fs::remove_file(&checksum_dest);
        let Some(expected_hash) = Self::extract_sha256_for_asset(&checksum_text, asset_name) else {
            return Ok(false);
        };
        let artifact_bytes = std::fs::read(downloaded_path)
            .map_err(|e| format!("Impossibile leggere il pacchetto scaricato per verifica: {e}"))?;
        if !Self::verify_asset_sha256(&artifact_bytes, &expected_hash) {
            let _ = std::fs::remove_file(downloaded_path);
            return Err(
                "Verifica SHA-256 fallita: il pacchetto scaricato potrebbe essere corrotto o manomesso"
                    .to_string(),
            );
        }
        Ok(true)
    }

    /// Downloads the matching OS release asset over TLS into `updates_dir` and verifies
    /// its SHA-256 checksum if published alongside the release.
    pub fn download_and_stage_update(
        release: &GitHubRelease,
        updates_dir: &Path,
    ) -> Result<PathBuf, String> {
        let asset = Self::pick_platform_asset(release).ok_or_else(|| {
            "Nessun pacchetto compatibile trovato per questo sistema operativo".to_string()
        })?;
        let safe_name = Path::new(&asset.name)
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| "Nome file aggiornamento non valido".to_string())?;
        let dest = updates_dir.join(safe_name);
        Self::download_url_to_path(&asset.browser_download_url, &dest)?;
        Self::verify_downloaded_asset_if_checksum_present(release, safe_name, &dest, updates_dir)?;

        // BUG-048: Never invoke `flatpak-spawn --host` (host sandbox escape vector).
        // Flatpak updates must be performed strictly by the user/system Flatpak daemon.

        Ok(dest)
    }

    /// Atomically swaps `new_binary` into `target_exe` via a same-directory staging copy and `.bak`
    /// rollback copy so running executables on Unix/Windows can be updated safely without corrupting
    /// the current installation.
    pub fn apply_binary_to_target(
        new_binary: &Path,
        target_exe: &Path,
    ) -> Result<Option<PathBuf>, String> {
        if !new_binary.is_file() {
            return Err("File binario estratto non trovato".to_string());
        }
        let target_parent = target_exe
            .parent()
            .ok_or_else(|| "Cartella eseguibile corrente non valida".to_string())?;
        let target_name = target_exe
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| "Nome eseguibile corrente non valido".to_string())?;

        let sibling_new = target_parent.join(format!("{target_name}.new-update"));
        let backup_path = target_parent.join(format!("{target_name}.bak"));

        let _ = std::fs::remove_file(&sibling_new);
        std::fs::copy(new_binary, &sibling_new).map_err(|e| {
            format!(
                "Permessi insufficienti o cartella di sistema non scrivibile ({}): {e}",
                target_parent.display()
            )
        })?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = std::fs::metadata(&sibling_new)
                .map_err(|e| format!("Impossibile leggere permessi binario: {e}"))?
                .permissions();
            perms.set_mode(0o755);
            std::fs::set_permissions(&sibling_new, perms)
                .map_err(|e| format!("Impossibile rendere eseguibile il nuovo binario: {e}"))?;
        }

        let had_existing = target_exe.exists();
        if had_existing {
            let _ = std::fs::remove_file(&backup_path);
            if let Err(e) = std::fs::rename(target_exe, &backup_path) {
                let _ = std::fs::remove_file(&sibling_new);
                return Err(format!(
                    "Impossibile preparare il backup dell'eseguibile: {e}"
                ));
            }
        }

        if let Err(e) = std::fs::rename(&sibling_new, target_exe) {
            // Rollback so the installation is never left without a working binary
            if had_existing {
                let _ = std::fs::rename(&backup_path, target_exe);
            }
            let _ = std::fs::remove_file(&sibling_new);
            return Err(format!(
                "Sostituzione atomica del binario non riuscita: {e}"
            ));
        }

        Ok(if had_existing {
            Some(backup_path)
        } else {
            None
        })
    }

    fn extract_binary_from_tar_gz(
        archive_path: &Path,
        staging_dir: &Path,
    ) -> Result<PathBuf, String> {
        if staging_dir.exists() {
            let _ = std::fs::remove_dir_all(staging_dir);
        }
        std::fs::create_dir_all(staging_dir)
            .map_err(|e| format!("Impossibile creare directory di estrazione: {e}"))?;
        let out = Command::new("tar")
            .args(["-xzf"])
            .arg(archive_path)
            .arg("-C")
            .arg(staging_dir)
            .output()
            .map_err(|e| format!("Impossibile avviare tar per estrarre l'aggiornamento: {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "Estrazione archivio aggiornamento fallita (stato {:?})",
                out.status.code()
            ));
        }
        find_extracted_binary(staging_dir, 0).ok_or_else(|| {
            "Eseguibile 'ilpanda' non trovato all'interno dell'archivio scaricato".to_string()
        })
    }

    /// Downloads the matching platform asset, verifies SHA-256 (when published), and applies it
    /// coherently according to the runtime environment (in-place atomic swap for native/AppImage
    /// binaries, verified local staging for Flatpak or root-owned system installs).
    pub fn download_verify_and_apply_update(
        release: &GitHubRelease,
        updates_dir: &Path,
    ) -> Result<AppliedUpdateOutcome, String> {
        let asset = Self::pick_platform_asset(release).ok_or_else(|| {
            "Nessun pacchetto compatibile trovato per questo sistema operativo".to_string()
        })?;
        let safe_name = Path::new(&asset.name)
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| "Nome file aggiornamento non valido".to_string())?;
        let dest = updates_dir.join(safe_name);
        Self::download_url_to_path(&asset.browser_download_url, &dest)?;
        let sha256_verified = Self::verify_downloaded_asset_if_checksum_present(
            release,
            safe_name,
            &dest,
            updates_dir,
        )?;

        let version = release.tag_name.clone();
        let lower = safe_name.to_ascii_lowercase();

        // BUG-048: Never invoke `flatpak-spawn --host` (host sandbox escape vector).
        if Self::is_flatpak_environment() || lower.ends_with(".flatpak") {
            return Ok(AppliedUpdateOutcome::StagedForFlatpak {
                version,
                command_hint: format!("flatpak install --user --reinstall {}", dest.display()),
                bundle_path: dest,
                sha256_verified,
            });
        }

        if lower.ends_with(".appimage") {
            let target_exe = std::env::var_os("APPIMAGE")
                .map(PathBuf::from)
                .filter(|p| p.is_file())
                .or_else(|| std::env::current_exe().ok());
            if let Some(target) = target_exe {
                match Self::apply_binary_to_target(&dest, &target) {
                    Ok(backup_path) => {
                        return Ok(AppliedUpdateOutcome::AppliedRestartRequired {
                            version,
                            installed_path: target,
                            backup_path,
                            sha256_verified,
                        });
                    }
                    Err(reason) => {
                        return Ok(AppliedUpdateOutcome::StagedManualInstall {
                            version,
                            artifact_path: dest,
                            sha256_verified,
                            reason,
                        });
                    }
                }
            }
        }

        if lower.ends_with(".tar.gz") {
            let staging_dir = updates_dir.join(format!("staging-{}", sanitize_tag(&version)));
            let extracted_bin = Self::extract_binary_from_tar_gz(&dest, &staging_dir)?;
            match std::env::current_exe() {
                Ok(target) => match Self::apply_binary_to_target(&extracted_bin, &target) {
                    Ok(backup_path) => {
                        return Ok(AppliedUpdateOutcome::AppliedRestartRequired {
                            version,
                            installed_path: target,
                            backup_path,
                            sha256_verified,
                        });
                    }
                    Err(reason) => {
                        return Ok(AppliedUpdateOutcome::StagedManualInstall {
                            version,
                            artifact_path: extracted_bin,
                            sha256_verified,
                            reason,
                        });
                    }
                },
                Err(e) => {
                    return Ok(AppliedUpdateOutcome::StagedManualInstall {
                        version,
                        artifact_path: extracted_bin,
                        sha256_verified,
                        reason: format!("Percorso eseguibile corrente non rilevabile: {e}"),
                    });
                }
            }
        }

        Ok(AppliedUpdateOutcome::StagedManualInstall {
            version,
            artifact_path: dest,
            sha256_verified,
            reason: "Pacchetto scaricato: avvia l'installer o estrai l'archivio per completare l'aggiornamento".to_string(),
        })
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
            let safe_release_url = if release.html_url.starts_with(ALLOWED_GITHUB_PREFIX) {
                release.html_url.clone()
            } else {
                "https://github.com/d4ruerk/IlPanda/releases".to_string()
            };
            let is_flatpak = Self::is_flatpak_environment();
            let instruction_message = if is_flatpak {
                format!(
                    "🐼 Nuova versione {} disponibile! Poiché IlPanda è installato come Flatpak protetto, clicca Aggiorna ora per scaricare il bundle verificato oppure esegui 'flatpak update io.github.d4ruerk.IlPanda'.",
                    release.tag_name
                )
            } else {
                format!(
                    "🐼 Nuova versione {} disponibile! Clicca Aggiorna ora per scaricarla e applicarla automaticamente.",
                    release.tag_name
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
        let clean_lower = clean.to_ascii_lowercase();
        let mut diff = 0u8;
        for (a, b) in digest.as_bytes().iter().zip(clean_lower.as_bytes()) {
            diff |= std::hint::black_box(*a ^ *b);
        }
        std::hint::black_box(diff) == 0
    }
}

fn sanitize_tag(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if cleaned.is_empty() {
        "latest".to_string()
    } else {
        cleaned
    }
}

fn find_extracted_binary(dir: &Path, depth: usize) -> Option<PathBuf> {
    if depth > 4 {
        return None;
    }
    let entries = std::fs::read_dir(dir).ok()?;
    let mut subdirs = Vec::new();
    for entry in entries.flatten() {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        let path = entry.path();
        if ft.is_file() {
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                continue;
            };
            if matches!(
                name_str,
                "ilpanda" | "ilpanda-app" | "ilpanda.exe" | "IlPanda"
            ) {
                return Some(path);
            }
        } else if ft.is_dir() {
            subdirs.push(path);
        }
    }
    for sub in subdirs {
        if let Some(found) = find_extracted_binary(&sub, depth + 1) {
            return Some(found);
        }
    }
    None
}
