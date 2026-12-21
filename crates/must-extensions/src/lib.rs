#![forbid(unsafe_code)]

//! Must Extensions Runtime (Pure Rust)
//!
//! Native support for both Chrome (.crx MV2/MV3) and Firefox (.xpi WebExtensions):
//! - Pure-Rust CRX2/CRX3 header parsing & ZIP (Stored + Deflate RFC 1951) extraction
//! - Path-traversal safe unpacking into per-extension sandbox directories
//! - Unified Manifest V2 / V3 & Firefox browser_specific_settings parsing
//! - WebExtension URL match pattern matching (<all_urls>, *://*.domain.com/*, etc.)
//! - Unified `chrome.*` & `browser.*` JavaScript API compatibility shim
//! - Declarative content CSS & JS injection per navigation URL
//!
//! Copyright (C) 2026 d4ruerk <https://github.com/d4ruerk/IlPanda>
//! Licensed under the GNU General Public License v3.0.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs;
use std::path::{Component, Path, PathBuf};
use url::Url;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum ExtensionSource {
    ChromeCrx,
    FirefoxXpi,
    Unpacked,
    NativeSystem,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum ExtensionPackageFormat {
    Crx2,
    Crx3,
    ZipXpi,
    Directory,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ContentScriptRule {
    #[serde(default)]
    pub matches: Vec<String>,
    #[serde(default)]
    pub exclude_matches: Vec<String>,
    #[serde(default)]
    pub include_globs: Vec<String>,
    #[serde(default)]
    pub exclude_globs: Vec<String>,
    #[serde(default)]
    pub js: Vec<String>,
    #[serde(default)]
    pub css: Vec<String>,
    #[serde(default)]
    pub run_at: Option<String>,
    #[serde(default)]
    pub all_frames: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DnrRuleResource {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DnrConfig {
    #[serde(default)]
    pub rule_resources: Vec<DnrRuleResource>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct BackgroundConfig {
    #[serde(default)]
    pub service_worker: Option<String>,
    #[serde(default)]
    pub scripts: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DnrParsedRule {
    pub url_filter: String,
    #[serde(default)]
    pub request_domains: Vec<String>,
    #[serde(default)]
    pub excluded_domains: Vec<String>,
    pub is_block: bool,
    /// Chrome MV3 DNR: `main_frame` blocking is opt-in (only when `resourceTypes` explicitly includes `main_frame`, H-11).
    #[serde(default)]
    pub applies_to_main_frame: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct GeckoSpecificSettings {
    pub id: Option<String>,
    pub strict_min_version: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct BrowserSpecificSettings {
    pub gecko: Option<GeckoSpecificSettings>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExtensionManifest {
    pub manifest_version: u8,
    pub name: String,
    pub version: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub default_locale: Option<String>,
    #[serde(default)]
    pub permissions: Vec<String>,
    #[serde(default)]
    pub host_permissions: Vec<String>,
    #[serde(default)]
    pub content_scripts: Vec<ContentScriptRule>,
    #[serde(default)]
    pub declarative_net_request: Option<DnrConfig>,
    #[serde(default)]
    pub background: Option<BackgroundConfig>,
    #[serde(default)]
    pub browser_specific_settings: Option<BrowserSpecificSettings>,
    #[serde(default)]
    pub applications: Option<BrowserSpecificSettings>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstalledExtension {
    pub id: String,
    pub name: String,
    pub version: String,
    pub description: String,
    pub manifest_version: u8,
    pub source: ExtensionSource,
    pub enabled: bool,
    pub immutable: bool,
    pub install_dir: PathBuf,
    pub permissions: Vec<String>,
    pub content_scripts: Vec<ContentScriptRule>,
    #[serde(default)]
    pub default_locale: Option<String>,
    #[serde(default)]
    pub locale_messages: HashMap<String, String>,
    #[serde(default)]
    pub dnr_rules: Vec<DnrParsedRule>,
    #[serde(default)]
    pub public_key_sha256: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct ExtensionInjectionBundle {
    pub css: Vec<String>,
    pub js_document_start: Vec<String>,
    pub js_document_end: Vec<String>,
    pub js_start_all_frames: Vec<bool>,
    pub js_end_all_frames: Vec<bool>,
    pub matched_extensions: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct RegistryFile {
    extensions: Vec<InstalledExtension>,
}

pub struct MustExtensionManager {
    extensions_root: PathBuf,
    registry_path: PathBuf,
    extensions: HashMap<String, InstalledExtension>,
}

impl MustExtensionManager {
    pub fn new(extensions_root: PathBuf) -> Self {
        let _ = fs::create_dir_all(&extensions_root);
        let registry_path = extensions_root.join("registry.json");
        let mut mgr = Self {
            extensions_root,
            registry_path,
            extensions: HashMap::new(),
        };
        mgr.load_registry();
        mgr.ensure_builtin_must_shield();
        mgr
    }

    fn ensure_builtin_must_shield(&mut self) {
        let id = "must-shield-native@ilpanda".to_string();
        if !self.extensions.contains_key(&id) {
            self.extensions.insert(
                id.clone(),
                InstalledExtension {
                    id,
                    name: "AdBlock".to_string(),
                    version: "1.0.0".to_string(),
                    description: "Motore AdBlock nativo per blocco annunci, tracker e filtri cosmetici (GNU GPL v3.0).".to_string(),
                    manifest_version: 3,
                    source: ExtensionSource::NativeSystem,
                    enabled: true,
                    immutable: true,
                    install_dir: self.extensions_root.join("must-shield-native"),
                    permissions: vec![
                        "webRequest".to_string(),
                        "declarativeNetRequest".to_string(),
                        "storage".to_string(),
                    ],
                    content_scripts: vec![],
                    default_locale: Some("it".to_string()),
                    locale_messages: HashMap::new(),
                    dnr_rules: vec![],
                    public_key_sha256: None,
                },
            );
            let _ = self.persist_registry();
        }
    }

    pub fn load_registry(&mut self) {
        if let Ok(raw) = fs::read_to_string(&self.registry_path) {
            if let Ok(parsed) = serde_json::from_str::<RegistryFile>(&raw) {
                self.extensions.clear();
                for ext in parsed.extensions {
                    self.extensions.insert(ext.id.clone(), ext);
                }
            }
        }
    }

    pub fn persist_registry(&self) -> anyhow::Result<()> {
        let mut list: Vec<InstalledExtension> = self.extensions.values().cloned().collect();
        list.sort_by(|a, b| a.name.cmp(&b.name));
        let data = serde_json::to_string_pretty(&RegistryFile { extensions: list })?;
        let tmp_path = self
            .registry_path
            .with_extension(format!("json.tmp.{}", std::process::id()));
        {
            use std::io::Write;
            let mut opts = fs::OpenOptions::new();
            opts.write(true).create(true).truncate(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut f = opts.open(&tmp_path)?;
            f.write_all(data.as_bytes())?;
            f.sync_all()?;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600));
        }
        fs::rename(&tmp_path, &self.registry_path)?;
        Ok(())
    }

    pub fn list_extensions(&self) -> Vec<InstalledExtension> {
        let mut list: Vec<InstalledExtension> = self.extensions.values().cloned().collect();
        list.sort_by(|a, b| {
            b.immutable
                .cmp(&a.immutable)
                .then_with(|| a.name.cmp(&b.name))
        });
        list
    }

    /// Detect package format and extract raw ZIP slice (for .crx or .xpi)
    pub fn detect_format(bytes: &[u8]) -> anyhow::Result<(ExtensionPackageFormat, &[u8])> {
        if bytes.len() >= 12 && &bytes[0..4] == b"Cr24" {
            let version = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
            if version == 2 {
                if bytes.len() < 16 {
                    anyhow::bail!("Truncated CRX2 header");
                }
                let pubkey_len =
                    u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]) as usize;
                let sig_len =
                    u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]) as usize;
                let offset = 16usize
                    .checked_add(pubkey_len)
                    .and_then(|v| v.checked_add(sig_len))
                    .ok_or_else(|| anyhow::anyhow!("CRX2 header length overflow"))?;
                if offset >= bytes.len() {
                    anyhow::bail!("CRX2 payload offset exceeds file size");
                }
                return Ok((ExtensionPackageFormat::Crx2, &bytes[offset..]));
            } else if version == 3 {
                let header_size =
                    u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]) as usize;
                let offset = 12usize
                    .checked_add(header_size)
                    .ok_or_else(|| anyhow::anyhow!("CRX3 header length overflow"))?;
                if offset >= bytes.len() {
                    anyhow::bail!("CRX3 payload offset exceeds file size");
                }
                return Ok((ExtensionPackageFormat::Crx3, &bytes[offset..]));
            } else {
                anyhow::bail!("Unsupported CRX version: {}", version);
            }
        }
        if bytes.len() >= 4 && &bytes[0..2] == b"PK" {
            return Ok((ExtensionPackageFormat::ZipXpi, bytes));
        }
        anyhow::bail!(
            "Unsupported extension package format (expected Chrome .crx or Firefox .xpi ZIP)"
        )
    }

    /// Installs a Chrome (.crx), Firefox (.xpi), or unpacked extension directory
    pub fn install_from_path(&mut self, path: &Path) -> anyhow::Result<InstalledExtension> {
        if path.is_dir() {
            let manifest_path = path.join("manifest.json");
            if !manifest_path.exists() {
                anyhow::bail!("Directory does not contain manifest.json");
            }
            let manifest_raw = fs::read_to_string(&manifest_path)?;
            let manifest: ExtensionManifest = serde_json::from_str(&manifest_raw)?;
            let ext_id = derive_extension_id(&manifest, path.to_string_lossy().as_bytes());
            if ext_id == "must-shield-native@ilpanda"
                || self.extensions.get(&ext_id).is_some_and(|e| e.immutable)
            {
                anyhow::bail!(
                    "Security Constraint: '{}' is a protected immutable system ID and cannot be overwritten",
                    ext_id
                );
            }
            let target_dir = self.extensions_root.join(&ext_id);
            let root_canon = fs::canonicalize(&self.extensions_root)?;
            if target_dir.exists() {
                let existing_canon = fs::canonicalize(&target_dir)?;
                if !existing_canon.starts_with(&root_canon) || existing_canon == root_canon {
                    anyhow::bail!("Unsafe extension directory escape rejected");
                }
                if let Some(existing) = self.extensions.get(&ext_id) {
                    if !is_version_ge(&manifest.version, &existing.version) {
                        anyhow::bail!(
                            "Extension downgrade blocked for '{}' ({} < {})",
                            ext_id,
                            manifest.version,
                            existing.version
                        );
                    }
                }
                fs::remove_dir_all(&existing_canon)?;
            }
            copy_dir_recursive(path, &target_dir)?;
            return self.register_installed(
                ext_id,
                manifest,
                ExtensionSource::Unpacked,
                target_dir,
            );
        }

        // BUG-066: Check file size metadata before reading into RAM to prevent OOM DoS
        let meta = fs::metadata(path)?;
        if meta.len() > MAX_PACKAGE_BYTES as u64 {
            anyhow::bail!(
                "Extension package exceeds maximum allowed size ({} MB)",
                MAX_PACKAGE_BYTES / (1024 * 1024)
            );
        }
        let raw_bytes = fs::read(path)?;
        if raw_bytes.len() > MAX_PACKAGE_BYTES {
            anyhow::bail!(
                "Extension package exceeds maximum allowed size ({} MB)",
                MAX_PACKAGE_BYTES / (1024 * 1024)
            );
        }
        let (fmt, zip_slice) = Self::detect_format(&raw_bytes)?;
        let source = match fmt {
            ExtensionPackageFormat::Crx2 | ExtensionPackageFormat::Crx3 => {
                ExtensionSource::ChromeCrx
            }
            ExtensionPackageFormat::ZipXpi => {
                if path
                    .extension()
                    .and_then(|e| e.to_str())
                    .map(|e| e.eq_ignore_ascii_case("crx"))
                    .unwrap_or(false)
                {
                    ExtensionSource::ChromeCrx
                } else {
                    ExtensionSource::FirefoxXpi
                }
            }
            ExtensionPackageFormat::Directory => ExtensionSource::Unpacked,
        };

        let files = extract_zip_entries(zip_slice)?;
        let manifest_bytes = files
            .get("manifest.json")
            .ok_or_else(|| anyhow::anyhow!("Archive does not contain a root manifest.json"))?;
        let manifest_str = String::from_utf8_lossy(manifest_bytes);
        let manifest: ExtensionManifest = serde_json::from_str(&manifest_str)?;

        let pubkey_sha256 = compute_crx_pubkey_sha256(&raw_bytes);
        let ext_id = derive_extension_id(&manifest, &raw_bytes);
        if ext_id == "must-shield-native@ilpanda"
            || self.extensions.get(&ext_id).is_some_and(|e| e.immutable)
        {
            anyhow::bail!(
                "Security Constraint: '{}' is a protected immutable system ID and cannot be overwritten",
                ext_id
            );
        }
        let target_dir = self.extensions_root.join(&ext_id);
        let root_canon = fs::canonicalize(&self.extensions_root)?;
        if let Some(existing) = self.extensions.get(&ext_id) {
            if !is_version_ge(&manifest.version, &existing.version) {
                anyhow::bail!(
                    "Extension downgrade blocked for '{}' ({} < {})",
                    ext_id,
                    manifest.version,
                    existing.version
                );
            }
            // M-20: Prevent unsigned/different-key package takeover of an existing extension ID
            if let Some(ref existing_key) = existing.public_key_sha256 {
                if pubkey_sha256.as_deref() != Some(existing_key.as_str()) {
                    anyhow::bail!(
                        "Security Constraint: Extension '{}' update signing key mismatch (takeover blocked)",
                        ext_id
                    );
                }
            }
        }
        // Extract atomically into a staging dir first before replacing target_dir (M-20)
        let staging_dir =
            self.extensions_root
                .join(format!(".staging-{}-{}", ext_id, std::process::id()));
        if staging_dir.exists() {
            let _ = fs::remove_dir_all(&staging_dir);
        }
        fs::create_dir_all(&staging_dir)?;
        for (rel_path, content) in files {
            let safe_rel = match sanitize_relative_path(&rel_path) {
                Ok(p) => p,
                Err(e) => {
                    let _ = fs::remove_dir_all(&staging_dir);
                    return Err(e);
                }
            };
            let out_path = staging_dir.join(safe_rel);
            if let Some(parent) = out_path.parent() {
                if let Err(e) = fs::create_dir_all(parent) {
                    let _ = fs::remove_dir_all(&staging_dir);
                    return Err(e.into());
                }
            }
            if let Err(e) = fs::write(out_path, content) {
                let _ = fs::remove_dir_all(&staging_dir);
                return Err(e.into());
            }
        }
        if target_dir.exists() {
            let existing_canon = fs::canonicalize(&target_dir)?;
            if !existing_canon.starts_with(&root_canon) || existing_canon == root_canon {
                let _ = fs::remove_dir_all(&staging_dir);
                anyhow::bail!("Unsafe extension directory escape rejected");
            }
            fs::remove_dir_all(&existing_canon)?;
        }
        fs::rename(&staging_dir, &target_dir)?;

        let mut ext = self.register_installed(ext_id, manifest, source, target_dir)?;
        ext.public_key_sha256 = pubkey_sha256;
        self.extensions.insert(ext.id.clone(), ext.clone());
        self.persist_registry()?;
        Ok(ext)
    }

    fn register_installed(
        &mut self,
        id: String,
        manifest: ExtensionManifest,
        source: ExtensionSource,
        install_dir: PathBuf,
    ) -> anyhow::Result<InstalledExtension> {
        let mut perms = manifest.permissions.clone();
        perms.extend(manifest.host_permissions.clone());

        let locale_messages =
            load_locale_messages(&install_dir, manifest.default_locale.as_deref());
        let resolved_name = resolve_msg_placeholder(&manifest.name, &locale_messages);
        let raw_desc = manifest
            .description
            .unwrap_or_else(|| "Estensione WebExtension installata su Must Engine".to_string());
        let resolved_desc = resolve_msg_placeholder(&raw_desc, &locale_messages);
        let dnr_rules = manifest
            .declarative_net_request
            .as_ref()
            .map(|cfg| parse_dnr_rules(&install_dir, cfg))
            .unwrap_or_default();

        let ext = InstalledExtension {
            id: id.clone(),
            name: resolved_name,
            version: manifest.version.clone(),
            description: resolved_desc,
            manifest_version: manifest.manifest_version,
            source,
            enabled: true,
            immutable: false,
            install_dir,
            permissions: perms,
            content_scripts: manifest.content_scripts,
            default_locale: manifest.default_locale,
            locale_messages,
            dnr_rules,
            public_key_sha256: None,
        };

        self.extensions.insert(id, ext.clone());
        self.persist_registry()?;
        Ok(ext)
    }

    pub fn set_enabled(&mut self, id: &str, enabled: bool) -> anyhow::Result<()> {
        let ext = self
            .extensions
            .get_mut(id)
            .ok_or_else(|| anyhow::anyhow!("Extension '{}' not found", id))?;
        if ext.immutable && !enabled {
            anyhow::bail!(
                "System extension '{}' is protected and cannot be disabled",
                id
            );
        }
        ext.enabled = enabled;
        self.persist_registry()?;
        Ok(())
    }

    pub fn uninstall(&mut self, id: &str) -> anyhow::Result<()> {
        let is_immutable = self
            .extensions
            .get(id)
            .map(|e| e.immutable)
            .unwrap_or(false);
        if is_immutable {
            anyhow::bail!(
                "System extension '{}' is immutable and cannot be uninstalled",
                id
            );
        }
        if let Some(ext) = self.extensions.remove(id) {
            if ext.install_dir.exists() {
                if let (Ok(root_canon), Ok(target_canon)) = (
                    fs::canonicalize(&self.extensions_root),
                    fs::canonicalize(&ext.install_dir),
                ) {
                    if target_canon.starts_with(&root_canon) && target_canon != root_canon {
                        let _ = fs::remove_dir_all(&target_canon);
                    }
                }
            }
            self.persist_registry()?;
            Ok(())
        } else {
            anyhow::bail!("Extension '{}' not found", id)
        }
    }

    /// Evaluates top-level navigation DNR rules (only rules explicitly targeting `main_frame`, H-11).
    pub fn should_block_top_level_by_extensions(&self, target_url: &str) -> bool {
        self.evaluate_dnr(target_url, true)
    }

    /// Evaluates enabled Chrome MV3 declarativeNetRequest / Firefox WebExtension blocking rules.
    pub fn should_block_url_by_extensions(&self, target_url: &str) -> bool {
        self.evaluate_dnr(target_url, false)
    }

    fn evaluate_dnr(&self, target_url: &str, main_frame_only: bool) -> bool {
        let parsed = match Url::parse(target_url) {
            Ok(u) => u,
            Err(_) => return false,
        };
        let host = parsed.host_str().unwrap_or("").to_ascii_lowercase();
        let lower_url = target_url.to_ascii_lowercase();

        for ext in self.extensions.values() {
            if !ext.enabled {
                continue;
            }
            for rule in &ext.dnr_rules {
                if !rule.is_block {
                    continue;
                }
                if main_frame_only && !rule.applies_to_main_frame {
                    continue;
                }
                if !rule.excluded_domains.is_empty()
                    && rule
                        .excluded_domains
                        .iter()
                        .any(|d| host == *d || host.ends_with(&format!(".{}", d)))
                {
                    continue;
                }
                let domain_ok = rule.request_domains.is_empty()
                    || rule
                        .request_domains
                        .iter()
                        .any(|d| host == *d || host.ends_with(&format!(".{}", d)));
                if !domain_ok {
                    continue;
                }
                if rule.url_filter.is_empty() {
                    if !rule.request_domains.is_empty() {
                        return true;
                    }
                    continue;
                }
                if matches_dnr_filter(&rule.url_filter, &lower_url, &host) {
                    return true;
                }
            }
        }
        false
    }

    /// Exports enabled extension DNR blocking rules as WebKit Content Blocker JSON entries (H-10).
    pub fn to_content_blocker_rules(&self) -> Vec<serde_json::Value> {
        let mut out = Vec::new();
        for ext in self.extensions.values() {
            if !ext.enabled {
                continue;
            }
            for rule in &ext.dnr_rules {
                if !rule.is_block {
                    continue;
                }
                for dom in &rule.request_domains {
                    let clean = dom.trim().to_ascii_lowercase();
                    if clean.is_empty()
                        || !clean
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
                    {
                        continue;
                    }
                    let esc = clean.replace('.', "\\.");
                    out.push(serde_json::json!({
                        "trigger": {
                            "url-filter": format!("^https?://([a-z0-9-]+\\.)*{}[:/]", esc),
                            "load-type": ["third-party"]
                        },
                        "action": { "type": "block" }
                    }));
                    if out.len() >= 1024 {
                        return out;
                    }
                }
            }
        }
        out
    }

    pub fn dnr_rule_count(&self) -> usize {
        self.extensions
            .values()
            .filter(|e| e.enabled)
            .map(|e| e.dnr_rules.len())
            .sum()
    }

    /// Generates an isolated unified `chrome.*` & `browser.*` WebExtension compatibility factory.
    pub fn generate_webext_polyfill_js(ext: &InstalledExtension) -> String {
        let ext_id_json =
            serde_json::to_string(&ext.id).unwrap_or_else(|_| "\"must-ext\"".to_string());
        let ext_name_json =
            serde_json::to_string(&ext.name).unwrap_or_else(|_| "\"Extension\"".to_string());
        let ext_ver_json =
            serde_json::to_string(&ext.version).unwrap_or_else(|_| "\"1.0.0\"".to_string());
        let msgs_json =
            serde_json::to_string(&ext.locale_messages).unwrap_or_else(|_| "{}".to_string());
        let perms_json =
            serde_json::to_string(&ext.permissions).unwrap_or_else(|_| "[]".to_string());

        format!(
            r#"/* Must WebExtension Isolated Runtime (Chrome MV2/MV3 + Firefox WebExtensions) */
function __mustCreateWebExtApi() {{
  const __extId = {ext_id};
  const __storageKey = "must_ext_storage_" + __extId;
  const __sessionStore = Object.create(null);
  const __messages = {msgs};
  const __listeners = [];
  const __extKeyNs = "__ilpanda_ext_" + __extId + "_";
  const __extStores = {{
    local: Object.create(null),
    sync: Object.create(null),
    session: Object.create(null)
  }};
  function readStore(area) {{
    const s = __extStores[area] || (__extStores[area] = Object.create(null));
    return Object.assign({{}}, s);
  }}
  function writeStore(area, obj) {{
    const s = Object.create(null);
    const src = obj || {{}};
    Object.keys(src).forEach(k => {{
      if (k !== "__proto__" && k !== "constructor" && k !== "prototype") {{
        s[k] = src[k];
      }}
    }});
    __extStores[area] = s;
  }}
  function mkStorageArea(area) {{
    return {{
      get: (keys, cb) => {{
        const s = readStore(area);
        let out = {{}};
        if (keys == null) out = s;
        else if (typeof keys === "string") {{ if (keys in s) out[keys] = s[keys]; }}
        else if (Array.isArray(keys)) keys.forEach(k => {{ if (k in s) out[k] = s[k]; }});
        else if (typeof keys === "object") Object.keys(keys).forEach(k => out[k] = (k in s ? s[k] : keys[k]));
        const p = Promise.resolve(out);
        if (typeof cb === "function") p.then(cb);
        return p;
      }},
      set: (items, cb) => {{
        const prev = readStore(area);
        const changes = {{}};
        Object.keys(items || {{}}).forEach(k => {{ changes[k] = {{ oldValue: prev[k], newValue: items[k] }}; }});
        const next = Object.assign(prev, items || {{}});
        writeStore(area, next);
        __listeners.forEach(fn => {{ try {{ fn(changes, area); }} catch(_) {{}} }});
        const p = Promise.resolve();
        if (typeof cb === "function") p.then(cb);
        return p;
      }},
      remove: (keys, cb) => {{
        const s = readStore(area);
        (Array.isArray(keys) ? keys : [keys]).forEach(k => delete s[k]);
        writeStore(area, s);
        const p = Promise.resolve();
        if (typeof cb === "function") p.then(cb);
        return p;
      }},
      clear: (cb) => {{
        writeStore(area, {{}});
        const p = Promise.resolve();
        if (typeof cb === "function") p.then(cb);
        return p;
      }}
    }};
  }}
  const msgBus = {{
    addListener: () => {{}},
    removeListener: () => {{}},
    hasListener: () => false
  }};
  const api = {{
    runtime: {{
      id: __extId,
      lastError: null,
      getManifest: () => ({{ manifest_version: {mv}, name: {name}, version: {ver}, permissions: {perms} }}),
      getURL: (p) => "panda-ext://" + __extId + "/" + String(p || "").replace(/^\/+/, ""),
      sendMessage: (msg, cb) => {{
        const p = Promise.resolve({{ ok: true, echoed: msg }});
        if (typeof cb === "function") p.then(cb);
        return p;
      }},
      connect: () => ({{ postMessage: () => {{}}, disconnect: () => {{}}, onMessage: msgBus, onDisconnect: msgBus }}),
      onMessage: msgBus,
      onInstalled: msgBus
    }},
    extension: {{
      getURL: (p) => "panda-ext://" + __extId + "/" + String(p || "").replace(/^\/+/, "")
    }},
    storage: {{
      local: mkStorageArea("local"),
      sync: mkStorageArea("sync"),
      session: mkStorageArea("session"),
      managed: mkStorageArea("local"),
      onChanged: {{
        addListener: (fn) => {{ if (typeof fn === "function") __listeners.push(fn); }},
        removeListener: (fn) => {{ const i = __listeners.indexOf(fn); if (i >= 0) __listeners.splice(i, 1); }}
      }}
    }},
    tabs: {{
      query: (_q, cb) => {{
        const arr = [{{ id: 1, active: true, url: window.location.href, title: document.title || "" }}];
        const p = Promise.resolve(arr);
        if (typeof cb === "function") p.then(cb);
        return p;
      }},
      create: (opts, cb) => {{
        if (opts && opts.url && /^https?:\/\//.test(opts.url)) window.open(opts.url, "_blank");
        const p = Promise.resolve({{ id: 2, url: (opts && opts.url) || "" }});
        if (typeof cb === "function") p.then(cb);
        return p;
      }},
      sendMessage: (_id, msg, cb) => {{
        const p = Promise.resolve({{ ok: true, echoed: msg }});
        if (typeof cb === "function") p.then(cb);
        return p;
      }}
    }},
    permissions: {{
      contains: (q, cb) => {{
        const granted = {perms};
        const reqPerms = (q && Array.isArray(q.permissions)) ? q.permissions : [];
        const ok = reqPerms.every(p => granted.includes(p));
        const p = Promise.resolve(ok);
        if (cb) p.then(cb);
        return p;
      }},
      getAll: (cb) => {{ const p = Promise.resolve({{ permissions: {perms}, origins: ["<all_urls>"] }}); if (cb) p.then(cb); return p; }}
    }},
    action: {{ setBadgeText: () => Promise.resolve(), setBadgeBackgroundColor: () => Promise.resolve() }},
    browserAction: {{ setBadgeText: () => Promise.resolve(), setBadgeBackgroundColor: () => Promise.resolve() }},
    alarms: {{ create: () => {{}}, clear: () => Promise.resolve(true), onAlarm: msgBus }},
    contextMenus: {{ create: () => {{}}, removeAll: () => Promise.resolve(), onClicked: msgBus }},
    i18n: {{
      getMessage: (k, subs) => {{
        let m = (__messages && Object.prototype.hasOwnProperty.call(__messages, k)) ? __messages[k] : k;
        if (subs !== undefined) {{
          const arr = Array.isArray(subs) ? subs : [subs];
          arr.forEach((v, i) => {{ m = m.replace(new RegExp("\\$" + (i + 1), "g"), String(v)); }});
        }}
        return m;
      }},
      getUILanguage: () => navigator.language || "it"
    }}
  }};
  if (!window.chrome) window.chrome = api;
  if (!window.browser) window.browser = api;
  return api;
}}"#,
            ext_id = ext_id_json,
            msgs = msgs_json,
            mv = ext.manifest_version,
            name = ext_name_json,
            ver = ext_ver_json,
            perms = perms_json,
        )
    }

    /// Collects all CSS and isolated JS injections matching `target_url` from enabled Chrome & Firefox extensions.
    pub fn get_injections_for_url(&self, target_url: &str) -> ExtensionInjectionBundle {
        let mut bundle = ExtensionInjectionBundle::default();
        if !target_url.starts_with("http://") && !target_url.starts_with("https://") {
            return bundle;
        }

        for ext in self.extensions.values() {
            if !ext.enabled || ext.source == ExtensionSource::NativeSystem {
                continue;
            }
            let mut ext_matched = false;
            let mut ext_js_start: Vec<(String, bool)> = Vec::new();
            let mut ext_js_end: Vec<(String, bool)> = Vec::new();

            for rule in &ext.content_scripts {
                let matched = rule
                    .matches
                    .iter()
                    .any(|pat| matches_url_pattern(pat, target_url));
                let excluded = rule
                    .exclude_matches
                    .iter()
                    .any(|pat| matches_url_pattern(pat, target_url));
                let incl_glob_ok = rule.include_globs.is_empty()
                    || rule
                        .include_globs
                        .iter()
                        .any(|g| wildcard_match(g, target_url));
                let excl_glob_hit = rule
                    .exclude_globs
                    .iter()
                    .any(|g| wildcard_match(g, target_url));
                if !matched || excluded || !incl_glob_ok || excl_glob_hit {
                    continue;
                }
                ext_matched = true;

                for css_rel in &rule.css {
                    if let Ok(safe) = sanitize_relative_path(css_rel) {
                        if let Ok(css_body) = fs::read_to_string(ext.install_dir.join(safe)) {
                            bundle.css.push(css_body);
                        }
                    }
                }

                let run_at_start = rule.run_at.as_deref() == Some("document_start");
                for js_rel in &rule.js {
                    if let Ok(safe) = sanitize_relative_path(js_rel) {
                        if let Ok(js_body) = fs::read_to_string(ext.install_dir.join(safe)) {
                            if run_at_start {
                                ext_js_start.push((js_body, rule.all_frames));
                            } else {
                                ext_js_end.push((js_body, rule.all_frames));
                            }
                        }
                    }
                }
            }

            if ext_matched {
                bundle.matched_extensions.push(ext.id.clone());
                let polyfill = Self::generate_webext_polyfill_js(ext);
                if ext_js_start.is_empty() {
                    let init_only = format!(
                        "(function(){{\n{}\n__mustCreateWebExtApi();\n}})();",
                        polyfill
                    );
                    bundle.js_document_start.push(init_only);
                    bundle.js_start_all_frames.push(false);
                } else {
                    for (code, af) in ext_js_start {
                        let wrapped = format!(
                            "(function(){{\n{}\nconst __api=__mustCreateWebExtApi();\n(function(chrome,browser){{\n{}\n}})(__api,__api);\n}})();",
                            polyfill, code
                        );
                        bundle.js_document_start.push(wrapped);
                        bundle.js_start_all_frames.push(af);
                    }
                }
                for (code, af) in ext_js_end {
                    let wrapped = format!(
                        "(function(){{\n{}\nconst __api=__mustCreateWebExtApi();\n(function(chrome,browser){{\n{}\n}})(__api,__api);\n}})();",
                        polyfill, code
                    );
                    bundle.js_document_end.push(wrapped);
                    bundle.js_end_all_frames.push(af);
                }
            }
        }

        bundle
    }
}

fn load_locale_messages(
    install_dir: &Path,
    default_locale: Option<&str>,
) -> HashMap<String, String> {
    let mut candidates: Vec<&str> = vec!["it"];
    if let Some(def) = default_locale {
        if !def.trim().is_empty() {
            candidates.push(def.trim());
        }
    }
    candidates.push("en");
    candidates.push("en_US");

    for loc in candidates {
        if let Ok(safe_loc) = sanitize_relative_path(loc) {
            let msg_path = install_dir
                .join("_locales")
                .join(safe_loc)
                .join("messages.json");
            if let Ok(raw) = fs::read_to_string(msg_path) {
                if let Ok(parsed) = serde_json::from_str::<HashMap<String, serde_json::Value>>(&raw)
                {
                    let mut map = HashMap::new();
                    for (k, v) in parsed {
                        if let Some(m) = v.get("message").and_then(|m| m.as_str()) {
                            map.insert(k, m.to_string());
                        }
                    }
                    if !map.is_empty() {
                        return map;
                    }
                }
            }
        }
    }
    HashMap::new()
}

fn resolve_msg_placeholder(input: &str, msgs: &HashMap<String, String>) -> String {
    // BUG-065: Cap iterations & advance cursor to prevent infinite-loop DoS on self-referential __MSG_ values
    let mut out = String::with_capacity(input.len());
    let mut cursor = 0usize;
    let mut steps = 0usize;
    while cursor < input.len() && steps < 64 {
        let slice = &input[cursor..];
        let Some(rel_start) = slice.find("__MSG_") else {
            out.push_str(slice);
            return out;
        };
        out.push_str(&slice[..rel_start]);
        let after_prefix = &slice[rel_start + 6..];
        let Some(end_rel) = after_prefix.find("__") else {
            out.push_str(&slice[rel_start..]);
            return out;
        };
        let key = &after_prefix[..end_rel];
        let replacement = msgs
            .get(key)
            .cloned()
            .or_else(|| {
                msgs.iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case(key))
                    .map(|(_, v)| v.clone())
            })
            .unwrap_or_else(|| key.to_string());
        out.push_str(&replacement);
        cursor += rel_start + 6 + end_rel + 2;
        steps += 1;
    }
    if cursor < input.len() {
        out.push_str(&input[cursor..]);
    }
    out
}

fn parse_dnr_rules(install_dir: &Path, cfg: &DnrConfig) -> Vec<DnrParsedRule> {
    let mut parsed_rules = Vec::new();
    for res in &cfg.rule_resources {
        if !res.enabled || res.path.trim().is_empty() {
            continue;
        }
        let Ok(safe_rel) = sanitize_relative_path(&res.path) else {
            continue;
        };
        let Ok(raw) = fs::read_to_string(install_dir.join(safe_rel)) else {
            continue;
        };
        let Ok(arr) = serde_json::from_str::<Vec<serde_json::Value>>(&raw) else {
            continue;
        };
        for item in arr {
            let act_type = item
                .get("action")
                .and_then(|a| a.get("type"))
                .and_then(|t| t.as_str())
                .unwrap_or("");
            if act_type != "block" {
                continue;
            }
            let Some(cond) = item.get("condition") else {
                continue;
            };
            let url_filter = cond
                .get("urlFilter")
                .and_then(|u| u.as_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            let req_domains: Vec<String> = cond
                .get("requestDomains")
                .and_then(|v| v.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str().map(|s| s.to_ascii_lowercase()))
                        .collect()
                })
                .unwrap_or_default();
            let excl_domains: Vec<String> = cond
                .get("excludedDomains")
                .and_then(|v| v.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str().map(|s| s.to_ascii_lowercase()))
                        .collect()
                })
                .unwrap_or_default();
            if url_filter.is_empty() && req_domains.is_empty() {
                continue;
            }
            let resource_types: Vec<String> = cond
                .get("resourceTypes")
                .and_then(|v| v.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str().map(|s| s.to_ascii_lowercase()))
                        .collect()
                })
                .unwrap_or_default();
            let excluded_types: Vec<String> = cond
                .get("excludedResourceTypes")
                .and_then(|v| v.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str().map(|s| s.to_ascii_lowercase()))
                        .collect()
                })
                .unwrap_or_default();
            // Per Chrome MV3 DNR spec, omitting resourceTypes excludes main_frame.
            let applies_to_main_frame = resource_types.iter().any(|t| t == "main_frame")
                && !excluded_types.iter().any(|t| t == "main_frame");
            parsed_rules.push(DnrParsedRule {
                url_filter,
                request_domains: req_domains,
                excluded_domains: excl_domains,
                is_block: true,
                applies_to_main_frame,
            });
            if parsed_rules.len() >= 5000 {
                return parsed_rules;
            }
        }
    }
    parsed_rules
}

fn matches_dnr_filter(filter: &str, lower_url: &str, lower_host: &str) -> bool {
    let f = filter.trim();
    if f.is_empty() {
        return false;
    }
    if let Some(after_anchor) = f.strip_prefix("||") {
        let trimmed = after_anchor.trim_end_matches('^').trim_end_matches('*');
        if let Some((dom, path_part)) = trimmed.split_once('/') {
            let host_ok = lower_host == dom || lower_host.ends_with(&format!(".{}", dom));
            return host_ok && lower_url.contains(path_part);
        }
        return lower_host == trimmed || lower_host.ends_with(&format!(".{}", trimmed));
    }
    lower_url.contains(f.trim_matches('*').trim_end_matches('^'))
}

/// WebExtension match pattern matcher (`<all_urls>`, `*://*.example.com/*`, etc.)
pub fn matches_url_pattern(pattern: &str, url_str: &str) -> bool {
    let p = pattern.trim();
    if p == "<all_urls>" {
        return url_str.starts_with("http://") || url_str.starts_with("https://");
    }

    let parsed = match Url::parse(url_str) {
        Ok(u) => u,
        Err(_) => return false,
    };

    let (scheme_pat, rest) = match p.split_once("://") {
        Some(parts) => parts,
        None => return false,
    };

    if scheme_pat == "*" {
        if parsed.scheme() != "http" && parsed.scheme() != "https" {
            return false;
        }
    } else if parsed.scheme() != scheme_pat {
        return false;
    }

    let (host_pat, path_pat) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/*"),
    };

    let host = parsed.host_str().unwrap_or("");
    let host_ok = if host_pat == "*" {
        true
    } else if let Some(sub) = host_pat.strip_prefix("*.") {
        host == sub || host.ends_with(&format!(".{}", sub))
    } else {
        host == host_pat
    };

    if !host_ok {
        return false;
    }

    wildcard_match(path_pat, parsed.path())
}

fn wildcard_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0usize;

    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_pi = Some(pi);
            star_ti = ti;
            pi += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

fn is_version_ge(new_v: &str, old_v: &str) -> bool {
    // BUG-073: Zero-pad shorter version vector so `1.2` == `1.2.0`
    let parse = |v: &str| -> Option<Vec<u64>> {
        v.trim()
            .trim_start_matches('v')
            .split('-')
            .next()?
            .split('.')
            .map(|p| p.parse::<u64>().ok())
            .collect()
    };
    match (parse(new_v), parse(old_v)) {
        (Some(mut n), Some(mut o)) => {
            let max_len = n.len().max(o.len());
            n.resize(max_len, 0);
            o.resize(max_len, 0);
            n >= o
        }
        _ => false,
    }
}

fn derive_extension_id(manifest: &ExtensionManifest, raw_bytes: &[u8]) -> String {
    if let Some(gecko_id) = manifest
        .browser_specific_settings
        .as_ref()
        .and_then(|b| b.gecko.as_ref())
        .and_then(|g| g.id.as_ref())
        .or_else(|| {
            manifest
                .applications
                .as_ref()
                .and_then(|a| a.gecko.as_ref())
                .and_then(|g| g.id.as_ref())
        })
    {
        let sanitized: String = gecko_id
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || matches!(c, '@' | '.' | '-' | '_') {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        let trimmed = sanitized.trim_matches('.');
        if !trimmed.is_empty() && !trimmed.contains("..") {
            return trimmed.to_string();
        }
    }

    let mut hasher = Sha256::new();
    hasher.update(manifest.name.as_bytes());
    hasher.update(raw_bytes);
    let hex = format!("{:x}", hasher.finalize());
    let slug: String = manifest
        .name
        .to_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .take(24)
        .collect();
    format!("{}-{}", slug.trim_matches('-'), &hex[..10])
}

fn sanitize_relative_path(rel: &str) -> anyhow::Result<PathBuf> {
    let trimmed = rel.trim_start_matches("./").trim_start_matches('/');
    let p = Path::new(trimmed);
    let mut clean = PathBuf::new();
    for comp in p.components() {
        match comp {
            Component::Normal(seg) => clean.push(seg),
            Component::CurDir => {}
            _ => anyhow::bail!("Unsafe path component in extension package: {}", rel),
        }
    }
    if clean.as_os_str().is_empty() {
        anyhow::bail!("Empty path in extension package");
    }
    Ok(clean)
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> anyhow::Result<()> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let ty = entry.file_type()?;
        let target = dst.join(entry.file_name());
        if ty.is_dir() {
            copy_dir_recursive(&entry.path(), &target)?;
        } else if ty.is_file() {
            fs::copy(entry.path(), target)?;
        }
    }
    Ok(())
}

// ============================================================================
// Pure-Rust ZIP Unpacker (Supports Stored (method 0) & Deflate (method 8))
// Hardened against ZIP-slip & decompression bombs
// ============================================================================

const MAX_PACKAGE_BYTES: usize = 20 * 1024 * 1024;
const MAX_ENTRIES: usize = 512;
const MAX_SINGLE_FILE_BYTES: usize = 16 * 1024 * 1024;
const MAX_TOTAL_EXTRACTED_BYTES: usize = 50 * 1024 * 1024;

fn compute_crx_pubkey_sha256(bytes: &[u8]) -> Option<String> {
    if bytes.len() >= 16 && &bytes[0..4] == b"Cr24" {
        let ver = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        if ver == 2 {
            let pk_len = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]) as usize;
            if 16 + pk_len <= bytes.len() && pk_len > 0 {
                let mut h = Sha256::new();
                h.update(&bytes[16..16 + pk_len]);
                return Some(format!("{:x}", h.finalize()));
            }
        } else if ver == 3 {
            let hdr_len = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]) as usize;
            if 12 + hdr_len <= bytes.len() && hdr_len > 0 {
                let mut h = Sha256::new();
                h.update(&bytes[12..12 + hdr_len]);
                return Some(format!("{:x}", h.finalize()));
            }
        }
    }
    None
}

fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

fn extract_zip_entries(data: &[u8]) -> anyhow::Result<HashMap<String, Vec<u8>>> {
    // Find End of Central Directory record (PK\x05\x06)
    let eocd_pos = data
        .windows(4)
        .rposition(|w| w == [0x50, 0x4b, 0x05, 0x06])
        .ok_or_else(|| anyhow::anyhow!("Invalid ZIP archive: EOCD not found"))?;
    if eocd_pos + 22 > data.len() {
        anyhow::bail!("Truncated ZIP EOCD");
    }
    let disk_no = u16::from_le_bytes([data[eocd_pos + 4], data[eocd_pos + 5]]);
    let cd_disk = u16::from_le_bytes([data[eocd_pos + 6], data[eocd_pos + 7]]);
    if disk_no != 0 || cd_disk != 0 {
        anyhow::bail!("Multi-disk ZIP archives are not supported (L-09)");
    }
    let total_entries = u16::from_le_bytes([data[eocd_pos + 10], data[eocd_pos + 11]]) as usize;
    if total_entries == 0xFFFF {
        anyhow::bail!("ZIP64 archives are not supported (L-09)");
    }
    if total_entries > MAX_ENTRIES {
        anyhow::bail!("ZIP archive exceeds maximum entry limit ({})", MAX_ENTRIES);
    }
    let cd_offset = u32::from_le_bytes([
        data[eocd_pos + 16],
        data[eocd_pos + 17],
        data[eocd_pos + 18],
        data[eocd_pos + 19],
    ]) as usize;

    let mut out = HashMap::new();
    let mut pos = cd_offset;
    let mut total_extracted: usize = 0;

    for _ in 0..total_entries {
        if pos + 46 > data.len() || &data[pos..pos + 4] != b"PK\x01\x02" {
            anyhow::bail!("Invalid ZIP Central Directory header");
        }
        let version_made_by = u16::from_le_bytes([data[pos + 4], data[pos + 5]]);
        let method = u16::from_le_bytes([data[pos + 10], data[pos + 11]]);
        let expected_crc = u32::from_le_bytes([
            data[pos + 16],
            data[pos + 17],
            data[pos + 18],
            data[pos + 19],
        ]);
        let comp_size = u32::from_le_bytes([
            data[pos + 20],
            data[pos + 21],
            data[pos + 22],
            data[pos + 23],
        ]) as usize;
        let uncomp_size = u32::from_le_bytes([
            data[pos + 24],
            data[pos + 25],
            data[pos + 26],
            data[pos + 27],
        ]) as usize;
        let name_len = u16::from_le_bytes([data[pos + 28], data[pos + 29]]) as usize;
        let extra_len = u16::from_le_bytes([data[pos + 30], data[pos + 31]]) as usize;
        let comment_len = u16::from_le_bytes([data[pos + 32], data[pos + 33]]) as usize;
        let external_attrs = u32::from_le_bytes([
            data[pos + 38],
            data[pos + 39],
            data[pos + 40],
            data[pos + 41],
        ]);
        let local_offset = u32::from_le_bytes([
            data[pos + 42],
            data[pos + 43],
            data[pos + 44],
            data[pos + 45],
        ]) as usize;

        // L-08 + BUG-072: Reject both Linux/Unix (3) and macOS/Darwin (19) symlink entries
        let made_by_os = version_made_by >> 8;
        if (made_by_os == 3 || made_by_os == 19) && ((external_attrs >> 16) & 0o170000) == 0o120000
        {
            anyhow::bail!("Symlink entries are forbidden in extension archives (L-08)");
        }

        if uncomp_size > MAX_SINGLE_FILE_BYTES {
            anyhow::bail!(
                "ZIP entry exceeds maximum single-file size ({} MB)",
                MAX_SINGLE_FILE_BYTES / (1024 * 1024)
            );
        }

        if pos + 46 + name_len > data.len() {
            anyhow::bail!("Truncated ZIP entry name");
        }
        let name = String::from_utf8_lossy(&data[pos + 46..pos + 46 + name_len]).to_string();
        pos += 46 + name_len + extra_len + comment_len;

        if name.ends_with('/') {
            continue;
        }
        let _ = sanitize_relative_path(&name)?;

        if local_offset + 30 > data.len() || &data[local_offset..local_offset + 4] != b"PK\x03\x04"
        {
            anyhow::bail!("Invalid ZIP local file header for {}", name);
        }
        let l_name_len =
            u16::from_le_bytes([data[local_offset + 26], data[local_offset + 27]]) as usize;
        let l_extra_len =
            u16::from_le_bytes([data[local_offset + 28], data[local_offset + 29]]) as usize;
        let data_start = local_offset + 30 + l_name_len + l_extra_len;
        let data_end = data_start
            .checked_add(comp_size)
            .ok_or_else(|| anyhow::anyhow!("ZIP compressed size overflow"))?;
        if data_end > data.len() {
            anyhow::bail!("ZIP entry '{}' exceeds archive bounds", name);
        }

        let compressed = &data[data_start..data_end];
        let decompressed = match method {
            0 => {
                if compressed.len() > MAX_SINGLE_FILE_BYTES {
                    anyhow::bail!("Stored ZIP entry '{}' exceeds max file limit", name);
                }
                compressed.to_vec()
            }
            8 => inflate_raw(compressed, MAX_SINGLE_FILE_BYTES)?,
            other => anyhow::bail!("Unsupported ZIP compression method {} for {}", other, name),
        };
        // L-08: Verify declared uncompressed size and CRC32 integrity
        if decompressed.len() != uncomp_size {
            anyhow::bail!(
                "ZIP entry '{}' size mismatch (got {}, expected {})",
                name,
                decompressed.len(),
                uncomp_size
            );
        }
        let actual_crc = crc32_ieee(&decompressed);
        if actual_crc != expected_crc {
            anyhow::bail!(
                "ZIP entry '{}' CRC32 mismatch (got {:08x}, expected {:08x})",
                name,
                actual_crc,
                expected_crc
            );
        }
        total_extracted = total_extracted
            .checked_add(decompressed.len())
            .ok_or_else(|| anyhow::anyhow!("Total extracted size overflow"))?;
        if total_extracted > MAX_TOTAL_EXTRACTED_BYTES {
            anyhow::bail!("ZIP bomb detected: total decompressed size exceeds limit");
        }
        out.insert(name, decompressed);
    }

    Ok(out)
}

/// Pure-Rust RFC 1951 DEFLATE decompressor with strict output limit against ZIP bombs
fn inflate_raw(src: &[u8], max_out: usize) -> anyhow::Result<Vec<u8>> {
    struct BitReader<'a> {
        data: &'a [u8],
        byte_pos: usize,
        bit_buf: u32,
        bit_cnt: u8,
    }
    impl<'a> BitReader<'a> {
        fn new(data: &'a [u8]) -> Self {
            Self {
                data,
                byte_pos: 0,
                bit_buf: 0,
                bit_cnt: 0,
            }
        }
        fn ensure(&mut self, n: u8) -> anyhow::Result<()> {
            while self.bit_cnt < n {
                if self.byte_pos >= self.data.len() {
                    anyhow::bail!("Unexpected EOF in deflate stream");
                }
                self.bit_buf |= (self.data[self.byte_pos] as u32) << self.bit_cnt;
                self.byte_pos += 1;
                self.bit_cnt += 8;
            }
            Ok(())
        }
        fn read_bits(&mut self, n: u8) -> anyhow::Result<u32> {
            if n == 0 {
                return Ok(0);
            }
            self.ensure(n)?;
            let val = self.bit_buf & ((1u32 << n) - 1);
            self.bit_buf >>= n;
            self.bit_cnt -= n;
            Ok(val)
        }
        fn align_byte(&mut self) {
            let skip = self.bit_cnt & 7;
            self.bit_buf >>= skip;
            self.bit_cnt -= skip;
        }
        fn read_u16_aligned(&mut self) -> anyhow::Result<u16> {
            self.align_byte();
            let lo = self.read_bits(8)? as u16;
            let hi = self.read_bits(8)? as u16;
            Ok(lo | (hi << 8))
        }
    }

    struct HuffTree {
        counts: [u16; 16],
        symbols: Vec<u16>,
    }
    impl HuffTree {
        fn build(lengths: &[u8]) -> anyhow::Result<Self> {
            let mut counts = [0u16; 16];
            for &len in lengths {
                if len as usize >= 16 {
                    anyhow::bail!("Huffman code length overflow");
                }
                if len > 0 {
                    counts[len as usize] += 1;
                }
            }
            let mut offsets = [0u16; 16];
            let mut total = 0u16;
            for bits in 1..16 {
                offsets[bits] = total;
                total += counts[bits];
            }
            let mut symbols = vec![0u16; total as usize];
            for (sym, &len) in lengths.iter().enumerate() {
                if len > 0 {
                    let idx = offsets[len as usize] as usize;
                    offsets[len as usize] += 1;
                    symbols[idx] = sym as u16;
                }
            }
            Ok(Self { counts, symbols })
        }
        fn decode(&self, br: &mut BitReader) -> anyhow::Result<u16> {
            let mut code = 0i32;
            let mut first = 0i32;
            let mut index = 0i32;
            for len in 1..16 {
                code |= br.read_bits(1)? as i32;
                let count = self.counts[len] as i32;
                if code - count < first {
                    // BUG-061: Bounds-check symbol table lookup against malformed/over-subscribed Huffman trees
                    let sym_idx = index.checked_add(code - first);
                    if let Some(i) = sym_idx.filter(|&v| v >= 0) {
                        if let Some(&sym) = self.symbols.get(i as usize) {
                            return Ok(sym);
                        }
                    }
                    anyhow::bail!("Corrupted Huffman table index in deflate stream");
                }
                index += count;
                first = (first + count) << 1;
                code <<= 1;
            }
            anyhow::bail!("Invalid Huffman symbol in deflate stream")
        }
    }

    const LEN_BASE: [u16; 29] = [
        3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115,
        131, 163, 195, 227, 258,
    ];
    const LEN_EXTRA: [u8; 29] = [
        0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
    ];
    const DIST_BASE: [u16; 30] = [
        1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
        2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
    ];
    const DIST_EXTRA: [u8; 30] = [
        0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12,
        13, 13,
    ];
    const CL_ORDER: [usize; 19] = [
        16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
    ];

    let mut br = BitReader::new(src);
    let mut out = Vec::new();

    loop {
        let bfinal = br.read_bits(1)?;
        let btype = br.read_bits(2)?;
        match btype {
            0 => {
                let len = br.read_u16_aligned()?;
                let nlen = br.read_u16_aligned()?;
                if len != !nlen {
                    anyhow::bail!("Corrupt stored deflate block");
                }
                for _ in 0..len {
                    if out.len() >= max_out {
                        anyhow::bail!("Decompressed output exceeds maximum allowed size");
                    }
                    out.push(br.read_bits(8)? as u8);
                }
            }
            1 | 2 => {
                let (lit_tree, dist_tree) = if btype == 1 {
                    let mut lits = [0u8; 288];
                    lits[0..144].fill(8);
                    lits[144..256].fill(9);
                    lits[256..280].fill(7);
                    lits[280..288].fill(8);
                    let dists = [5u8; 32];
                    (HuffTree::build(&lits)?, HuffTree::build(&dists)?)
                } else {
                    let hlit = br.read_bits(5)? as usize + 257;
                    let hdist = br.read_bits(5)? as usize + 1;
                    let hclen = br.read_bits(4)? as usize + 4;
                    // BUG-063: Validate RFC 1951 hlit/hdist bounds before building dynamic tables
                    if hlit > 286 || hdist > 30 || hclen > 19 {
                        anyhow::bail!(
                            "Invalid dynamic Huffman header bounds (hlit={}, hdist={})",
                            hlit,
                            hdist
                        );
                    }
                    let mut cl_lens = [0u8; 19];
                    for i in 0..hclen {
                        cl_lens[CL_ORDER[i]] = br.read_bits(3)? as u8;
                    }
                    let cl_tree = HuffTree::build(&cl_lens)?;
                    let total_codes = hlit + hdist;
                    let mut lengths = Vec::with_capacity(total_codes);
                    while lengths.len() < total_codes {
                        let sym = cl_tree.decode(&mut br)?;
                        if sym < 16 {
                            lengths.push(sym as u8);
                        } else if sym == 16 {
                            let prev = *lengths
                                .last()
                                .ok_or_else(|| anyhow::anyhow!("Invalid repeat"))?;
                            let rep = br.read_bits(2)? as usize + 3;
                            lengths.extend(std::iter::repeat_n(prev, rep));
                        } else if sym == 17 {
                            let rep = br.read_bits(3)? as usize + 3;
                            lengths.extend(std::iter::repeat_n(0, rep));
                        } else {
                            let rep = br.read_bits(7)? as usize + 11;
                            lengths.extend(std::iter::repeat_n(0, rep));
                        }
                    }
                    if lengths.len() > total_codes {
                        anyhow::bail!(
                            "Dynamic Huffman code length overshoot ({} > {})",
                            lengths.len(),
                            total_codes
                        );
                    }
                    (
                        HuffTree::build(&lengths[..hlit])?,
                        HuffTree::build(&lengths[hlit..hlit + hdist])?,
                    )
                };

                loop {
                    let sym = lit_tree.decode(&mut br)?;
                    if sym < 256 {
                        if out.len() >= max_out {
                            anyhow::bail!("Decompressed output exceeds maximum allowed size");
                        }
                        out.push(sym as u8);
                    } else if sym == 256 {
                        break;
                    } else {
                        let idx = (sym - 257) as usize;
                        if idx >= LEN_BASE.len() {
                            anyhow::bail!("Invalid length symbol");
                        }
                        let length =
                            LEN_BASE[idx] as usize + br.read_bits(LEN_EXTRA[idx])? as usize;
                        let d_sym = dist_tree.decode(&mut br)? as usize;
                        if d_sym >= DIST_BASE.len() {
                            anyhow::bail!("Invalid distance symbol");
                        }
                        let dist =
                            DIST_BASE[d_sym] as usize + br.read_bits(DIST_EXTRA[d_sym])? as usize;
                        if dist == 0 || dist > out.len() {
                            anyhow::bail!("Invalid deflate back-reference distance");
                        }
                        if out.len().saturating_add(length) > max_out {
                            anyhow::bail!("Decompressed output exceeds maximum allowed size");
                        }
                        for _ in 0..length {
                            let b = out[out.len() - dist];
                            out.push(b);
                        }
                    }
                }
            }
            _ => anyhow::bail!("Invalid deflate block type"),
        }
        if bfinal == 1 {
            break;
        }
    }

    Ok(out)
}

// ============================================================================
// 7 Macro-Category Extension Permission Analyzer & Capability Pass (v1.2.0)
// ============================================================================

/// High-level user-facing permission macro-categories mapped from MV2/MV3 manifests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ExtensionMacroCategory {
    TabsAndWindows,
    TabAudioAndMedia,
    PageReadModify,
    NetworkAndContentBlocking,
    LocationAndSensors,
    HardwareDevices,
    ClipboardFilesStorage,
}

impl ExtensionMacroCategory {
    pub fn label_it(self) -> &'static str {
        match self {
            Self::TabsAndWindows => "Visibilità e Gestione Schede",
            Self::TabAudioAndMedia => "Audio e Media della Scheda",
            Self::PageReadModify => "Lettura e Modifica Pagine Web",
            Self::NetworkAndContentBlocking => "Rete, Richieste e Blocco Contenuti",
            Self::LocationAndSensors => "Posizione e Sensori",
            Self::HardwareDevices => "Dispositivi Hardware (USB / HID / Serial / BT)",
            Self::ClipboardFilesStorage => "Appunti, File e Archiviazione",
        }
    }

    pub fn default_enabled(self) -> bool {
        !matches!(self, Self::HardwareDevices | Self::LocationAndSensors)
    }
}

/// Analyzes an extension's raw manifest permissions & host permissions into the 7 macro-categories.
pub fn analyze_extension_macro_categories(
    permissions: &[String],
    host_permissions: &[String],
    has_content_scripts: bool,
) -> Vec<ExtensionMacroCategory> {
    let mut cats = Vec::new();
    let mut add = |c: ExtensionMacroCategory| {
        if !cats.contains(&c) {
            cats.push(c);
        }
    };
    if !host_permissions.is_empty() || has_content_scripts {
        add(ExtensionMacroCategory::PageReadModify);
    }
    for raw in permissions {
        let p = raw.trim().to_ascii_lowercase();
        match p.as_str() {
            "tabs" | "activetab" | "tabgroups" | "windows" | "sessions" | "history" => {
                add(ExtensionMacroCategory::TabsAndWindows);
            }
            "tabcapture" | "desktopcapture" | "offscreen" => {
                add(ExtensionMacroCategory::TabAudioAndMedia);
            }
            "scripting" | "<all_urls>" => {
                add(ExtensionMacroCategory::PageReadModify);
            }
            "declarativenetrequest"
            | "declarativenetrequestwithhostaccess"
            | "webrequest"
            | "webrequestblocking"
            | "proxy"
            | "cookies"
            | "dns" => {
                add(ExtensionMacroCategory::NetworkAndContentBlocking);
            }
            "geolocation" | "notifications" => {
                add(ExtensionMacroCategory::LocationAndSensors);
            }
            "nativemessaging" | "usb" | "hid" | "serial" | "bluetooth" => {
                add(ExtensionMacroCategory::HardwareDevices);
            }
            "clipboardread" | "clipboardwrite" | "downloads" | "storage" | "unlimitedstorage" => {
                add(ExtensionMacroCategory::ClipboardFilesStorage);
            }
            _ => {
                if p.contains("://") || p == "*://*/*" {
                    add(ExtensionMacroCategory::PageReadModify);
                }
            }
        }
    }
    cats
}
