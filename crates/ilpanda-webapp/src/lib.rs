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
}

impl WebAppManager {
    pub fn new(webapps_dir: PathBuf) -> Self {
        fs::create_dir_all(&webapps_dir).unwrap_or_default();
        Self { webapps_dir }
    }

    /// Universal WebApp Engine: Generates a synthetic PWA manifest for any given URL if manifest.json is absent
    pub fn create_synthetic_manifest(
        url_str: &str,
        page_title: Option<&str>,
        detected_icon_url: Option<&str>,
        isolation_mode: WebAppIsolationMode,
    ) -> anyhow::Result<WebAppManifest> {
        let parsed_url = Url::parse(url_str)?;
        let host = parsed_url.host_str().unwrap_or("webapp");
        let name = page_title
            .filter(|t| !t.trim().is_empty())
            .unwrap_or(host)
            .to_string();

        let icon_src = detected_icon_url
            .map(|i| i.to_string())
            .unwrap_or_else(|| format!("{}://{}/favicon.ico", parsed_url.scheme(), host));

        let app_id = format!(
            "io.github.d4ruerk.IlPanda.webapp.{}",
            host.replace('.', "_")
        );

        Ok(WebAppManifest {
            id: app_id,
            name,
            start_url: url_str.to_string(),
            scope: format!("{}://{}/", parsed_url.scheme(), host),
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

    fn xdg_desktop_file(app_id: &str) -> Option<PathBuf> {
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
        Some(
            base.join("applications")
                .join(format!("{}.desktop", app_id)),
        )
    }

    fn escape_desktop_arg(val: &str) -> String {
        val.replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace(['\n', '\r'], " ")
    }

    /// Installs WebApp and registers it locally (including user XDG .desktop launcher when writable)
    pub fn install_webapp(&self, manifest: &WebAppManifest) -> anyhow::Result<PathBuf> {
        let app_dir = self.webapps_dir.join(&manifest.id);
        fs::create_dir_all(&app_dir)?;

        let manifest_file = app_dir.join("manifest.json");
        let json_data = serde_json::to_string_pretty(manifest)?;
        fs::write(manifest_file, json_data)?;

        // Generate Desktop entry (DynamicLauncher compatible)
        let desktop_entry = self.generate_desktop_entry(manifest);
        let desktop_file = app_dir.join(format!("{}.desktop", manifest.id));
        fs::write(desktop_file, &desktop_entry)?;

        if let Some(xdg_desktop) = Self::xdg_desktop_file(&manifest.id) {
            if let Some(parent) = xdg_desktop.parent() {
                let _ = fs::create_dir_all(parent);
            }
            let _ = fs::write(xdg_desktop, &desktop_entry);
        }

        Ok(app_dir)
    }

    /// Generates standard FreeDesktop / Flatpak DynamicLauncher .desktop content
    pub fn generate_desktop_entry(&self, manifest: &WebAppManifest) -> String {
        let container_flag = match &manifest.isolation_mode {
            WebAppIsolationMode::SharedWithProfile => "".to_string(),
            WebAppIsolationMode::IsolatedMicroContainer { container_id } => {
                format!(" --container={}", container_id)
            }
        };
        let escaped_url = Self::escape_desktop_arg(&manifest.start_url);
        let escaped_name = Self::escape_desktop_arg(&manifest.name);

        format!(
            "[Desktop Entry]\n\
            Version=1.0\n\
            Type=Application\n\
            Name={}\n\
            Comment=IlPanda WebApp\n\
            Exec=ilpanda --app=\"{}\" --app-name=\"{}\"{}\n\
            Icon=io.github.d4ruerk.IlPanda\n\
            Terminal=false\n\
            StartupWMClass={}\n\
            Categories=Network;WebBrowser;\n",
            manifest.name.replace(['\n', '\r'], " "),
            escaped_url,
            escaped_name,
            container_flag,
            manifest.id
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
        let app_dir = self.webapps_dir.join(app_id);
        if app_dir.exists() {
            fs::remove_dir_all(app_dir)?;
        }
        if let Some(xdg_desktop) = Self::xdg_desktop_file(app_id) {
            if xdg_desktop.exists() {
                let _ = fs::remove_file(xdg_desktop);
            }
        }
        Ok(())
    }
}
