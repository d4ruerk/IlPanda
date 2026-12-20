// SPDX-License-Identifier: GPL-3.0-or-later
#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use std::fs;
use std::path::PathBuf;
use url::Url;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum WebAppIsolationMode {
    SharedWithProfile,
    IsolatedMicroContainer { container_id: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebAppManifest {
    pub id: String,
    pub name: String,
    pub start_url: String,
    pub scope: String,
    pub display: String,
    pub theme_color: Option<String>,
    pub background_color: Option<String>,
    pub icons: Vec<WebAppIcon>,
    pub isolation_mode: WebAppIsolationMode,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebAppIcon {
    pub src: String,
    pub sizes: String,
    pub icon_type: String,
}

pub struct WebAppManager {
    webapps_dir: PathBuf,
    /// Optional explicit directory where XDG `.desktop` launchers are written.
    /// Defaults to `None` so tests / background operations never pollute the host menu (M-30).
    desktop_output_dir: Option<PathBuf>,
}

impl WebAppManager {
    /// Creates a manager confined strictly inside `webapps_dir` (never writes to `$HOME/.local/share/applications`).
    pub fn new(webapps_dir: PathBuf) -> Self {
        fs::create_dir_all(&webapps_dir).unwrap_or_default();
        Self {
            webapps_dir,
            desktop_output_dir: None,
        }
    }

    /// Creates a manager explicitly authorized by user GUI action to install `.desktop` launchers
    /// into `desktop_dir` (e.g. XDG applications directory).
    pub fn with_desktop_dir(webapps_dir: PathBuf, desktop_dir: PathBuf) -> Self {
        fs::create_dir_all(&webapps_dir).unwrap_or_default();
        Self {
            webapps_dir,
            desktop_output_dir: Some(desktop_dir),
        }
    }

    /// Universal WebApp Engine: Generates a synthetic PWA manifest for any given URL if manifest.json is absent.
    /// Includes scheme, host (IPv6-safe), and non-default port in the derived ID to avoid collisions (L-29).
    pub fn create_synthetic_manifest(
        url_str: &str,
        page_title: Option<&str>,
        detected_icon_url: Option<&str>,
        isolation_mode: WebAppIsolationMode,
    ) -> anyhow::Result<WebAppManifest> {
        let parsed_url = Url::parse(url_str)?;
        let scheme = parsed_url.scheme();
        if scheme != "http" && scheme != "https" {
            anyhow::bail!("WebApp start_url must use http:// or https://");
        }
        let host = parsed_url.host_str().unwrap_or("webapp");
        let name = page_title
            .filter(|t| !t.trim().is_empty())
            .unwrap_or(host)
            .to_string();

        let port_suffix = match parsed_url.port() {
            Some(p) => format!("_{}", p),
            None => String::new(),
        };
        let host_slug: String = host
            .trim_matches(['[', ']'])
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() {
                    c.to_ascii_lowercase()
                } else {
                    '_'
                }
            })
            .collect();
        let scope_port = match parsed_url.port() {
            Some(p) => format!(":{}", p),
            None => String::new(),
        };

        let icon_src = detected_icon_url
            .map(|i| i.to_string())
            .unwrap_or_else(|| format!("{}://{}{}/favicon.ico", scheme, host, scope_port));

        let app_id = format!(
            "io.github.d4ruerk.IlPanda.webapp.{}{}",
            host_slug, port_suffix
        );

        Ok(WebAppManifest {
            id: app_id,
            name,
            start_url: url_str.to_string(),
            scope: format!("{}://{}{}/", scheme, host, scope_port),
            display: "standalone".to_string(),
            theme_color: Some("#2ecc71".to_string()),
            background_color: Some("#121214".to_string()),
            icons: vec![WebAppIcon {
                src: icon_src,
                sizes: "512x512".to_string(),
                icon_type: "image/png".to_string(),
            }],
            isolation_mode,
        })
    }

    fn validate_app_id(app_id: &str) -> anyhow::Result<&str> {
        let trimmed = app_id.trim();
        if trimmed.is_empty()
            || trimmed.starts_with('.')
            || trimmed.contains("..")
            || trimmed.contains('/')
            || trimmed.contains('\\')
            || trimmed.contains('\0')
            || !trimmed
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        {
            anyhow::bail!("Unsafe or invalid WebApp ID: '{}'", app_id);
        }
        Ok(trimmed)
    }

    /// Resolves standard XDG desktop entry location (isolated with IlPanda prefix so system apps cannot be shadowed).
    pub fn xdg_desktop_file(app_id: &str) -> Option<PathBuf> {
        let safe_id = Self::validate_app_id(app_id).ok()?;
        let base = std::env::var("XDG_DATA_HOME")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
            .or_else(|| {
                std::env::var("HOME")
                    .ok()
                    .filter(|s| !s.trim().is_empty())
                    .map(|h| PathBuf::from(h).join(".local/share"))
            })?;
        let fname = if safe_id.starts_with("io.github.d4ruerk.IlPanda.") {
            format!("{}.desktop", safe_id)
        } else {
            format!("io.github.d4ruerk.IlPanda.webapp.{}.desktop", safe_id)
        };
        Some(base.join("applications").join(fname))
    }

    fn desktop_entry_path_in(&self, dir: &std::path::Path, safe_id: &str) -> PathBuf {
        let fname = if safe_id.starts_with("io.github.d4ruerk.IlPanda.") {
            format!("{}.desktop", safe_id)
        } else {
            format!("io.github.d4ruerk.IlPanda.webapp.{}.desktop", safe_id)
        };
        dir.join(fname)
    }

    fn escape_desktop_arg(val: &str) -> String {
        val.replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace('\'', "\\'")
            .replace('`', "\\`")
            .replace('$', "\\$")
            .replace('%', "%%")
            .replace(['\n', '\r', '\0'], " ")
    }

    /// Installs or updates a WebApp inside `webapps_dir`.
    /// Only writes a `.desktop` launcher into `desktop_output_dir` when explicitly configured by the GUI (M-25, M-30).
    pub fn install_webapp(&self, manifest: &WebAppManifest) -> anyhow::Result<PathBuf> {
        let safe_id = Self::validate_app_id(&manifest.id)?;
        if !matches!(
            url::Url::parse(&manifest.start_url).map(|u| u.scheme().to_string()),
            Ok(ref s) if s == "http" || s == "https"
        ) {
            anyhow::bail!("WebApp start_url must use http:// or https://");
        }
        let app_dir = self.webapps_dir.join(safe_id);
        fs::create_dir_all(&app_dir)?;
        let root_canon = fs::canonicalize(&self.webapps_dir)?;
        let app_canon = fs::canonicalize(&app_dir)?;
        if !app_canon.starts_with(&root_canon) {
            anyhow::bail!("WebApp install path escaped containment root");
        }

        let manifest_file = app_dir.join("manifest.json");
        let json_data = serde_json::to_string_pretty(manifest)?;
        fs::write(manifest_file, json_data)?;

        let desktop_entry = self.generate_desktop_entry(manifest);
        let desktop_file = app_dir.join(format!("{}.desktop", safe_id));
        fs::write(desktop_file, &desktop_entry)?;

        if let Some(ref out_dir) = self.desktop_output_dir {
            let _ = fs::create_dir_all(out_dir);
            let target_desktop = self.desktop_entry_path_in(out_dir, safe_id);
            let tmp_desktop =
                target_desktop.with_extension(format!("desktop.tmp.{}", std::process::id()));
            if fs::write(&tmp_desktop, &desktop_entry).is_ok() {
                let _ = fs::rename(&tmp_desktop, &target_desktop);
            }
        }

        Ok(app_dir)
    }

    /// Generates standard FreeDesktop / Flatpak DynamicLauncher .desktop content.
    pub fn generate_desktop_entry(&self, manifest: &WebAppManifest) -> String {
        let safe_id = Self::validate_app_id(&manifest.id).unwrap_or("webapp");
        let container_flag = match &manifest.isolation_mode {
            WebAppIsolationMode::SharedWithProfile => "".to_string(),
            WebAppIsolationMode::IsolatedMicroContainer { container_id } => {
                let clean_c: String = container_id
                    .chars()
                    .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
                    .collect();
                format!(" --container={}", clean_c)
            }
        };
        let escaped_url = Self::escape_desktop_arg(&manifest.start_url);
        let escaped_name = Self::escape_desktop_arg(&manifest.name);
        let is_flatpak = std::env::var_os("FLATPAK_ID").is_some()
            || std::path::Path::new("/.flatpak-info").exists();
        let exec_bin = if is_flatpak {
            "flatpak run --command=ilpanda io.github.d4ruerk.IlPanda"
        } else {
            "ilpanda"
        };

        format!(
            "[Desktop Entry]\n\
            Version=1.0\n\
            Type=Application\n\
            Name={}\n\
            Comment=WebApp installata tramite IlPanda Browser\n\
            Exec={} --app=\"{}\" --app-name=\"{}\"{}\n\
            Icon=io.github.d4ruerk.IlPanda\n\
            Terminal=false\n\
            StartupWMClass={}\n\
            Categories=Network;WebBrowser;\n",
            manifest.name.replace(['\n', '\r', '\0'], " "),
            exec_bin,
            escaped_url,
            escaped_name,
            container_flag,
            safe_id
        )
    }

    pub fn list_installed_webapps(&self) -> Vec<WebAppManifest> {
        let mut list = Vec::new();
        if let Ok(entries) = fs::read_dir(&self.webapps_dir) {
            for entry in entries.flatten() {
                let manifest_path = entry.path().join("manifest.json");
                if manifest_path.exists() {
                    if let Ok(content) = fs::read_to_string(manifest_path) {
                        if let Ok(manifest) = serde_json::from_str::<WebAppManifest>(&content) {
                            list.push(manifest);
                        }
                    }
                }
            }
        }
        list
    }

    pub fn uninstall_webapp(&self, app_id: &str) -> anyhow::Result<()> {
        let safe_id = Self::validate_app_id(app_id)?;
        let app_dir = self.webapps_dir.join(safe_id);
        if app_dir.exists() {
            let root_canon = fs::canonicalize(&self.webapps_dir)?;
            let app_canon = fs::canonicalize(&app_dir)?;
            if !app_canon.starts_with(&root_canon) || app_canon == root_canon {
                anyhow::bail!("Refusing unsafe WebApp uninstall outside root");
            }
            fs::remove_dir_all(&app_canon)?;
        }
        if let Some(ref out_dir) = self.desktop_output_dir {
            let target_desktop = self.desktop_entry_path_in(out_dir, safe_id);
            if let Ok(meta) = fs::symlink_metadata(&target_desktop) {
                if !meta.file_type().is_symlink() {
                    let _ = fs::remove_file(target_desktop);
                }
            }
        }
        Ok(())
    }
}
