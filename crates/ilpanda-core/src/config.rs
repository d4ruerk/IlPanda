use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::sync::{broadcast, RwLock};

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub enum ChromeColorMode {
    #[default]
    DynamicSite,
    StaticColor,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub enum TranslationMode {
    #[default]
    Auto,
    LocalOnly,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub enum ThemeMode {
    #[serde(alias = "ZenDark")]
    MustSlate,
    #[serde(alias = "ArcCoral")]
    MustCoral,
    #[default]
    Adaptive,
    StaticPandaDark,
    StaticBambooGreen,
    StaticPureBlackOled,
    StaticCustom(String),
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub enum TabLayout {
    #[default]
    Vertical, // Default: Must vertical tab sidebar
    Horizontal, // Classic horizontal top tab bar
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub enum SidebarPosition {
    #[default]
    Left,
    Right,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub enum StartupBehavior {
    #[default]
    NewTab,
    RestoreSession,
    CustomUrl(String),
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub enum SearchEngine {
    #[default]
    DuckDuckGo,
    Startpage,
    Qwant,
    BraveSearch,
    Ecosia,
    Google,
    Custom(String),
}

impl SearchEngine {
    pub fn display_name(&self) -> &str {
        match self {
            Self::DuckDuckGo => "DuckDuckGo",
            Self::Startpage => "Startpage",
            Self::Qwant => "Qwant",
            Self::BraveSearch => "Brave Search",
            Self::Ecosia => "Ecosia",
            Self::Google => "Google",
            Self::Custom(_) => "Custom",
        }
    }

    pub fn from_key(key: &str) -> Self {
        match key.trim().to_lowercase().as_str() {
            "duckduckgo" => Self::DuckDuckGo,
            "startpage" => Self::Startpage,
            "qwant" => Self::Qwant,
            "bravesearch" | "brave" | "brave search" => Self::BraveSearch,
            "ecosia" => Self::Ecosia,
            "google" => Self::Google,
            other if other.starts_with("http://") || other.starts_with("https://") => {
                Self::Custom(key.trim().to_string())
            }
            _ => Self::DuckDuckGo,
        }
    }

    pub fn search_url(&self, query: &str) -> String {
        let encoded =
            url::form_urlencoded::byte_serialize(query.trim().as_bytes()).collect::<String>();
        match self {
            Self::DuckDuckGo => format!("https://duckduckgo.com/?q={}", encoded),
            Self::Startpage => format!("https://www.startpage.com/do/search?q={}", encoded),
            Self::Qwant => format!("https://www.qwant.com/?q={}", encoded),
            Self::BraveSearch => format!("https://search.brave.com/search?q={}", encoded),
            Self::Ecosia => format!("https://www.ecosia.org/search?q={}", encoded),
            Self::Google => format!("https://www.google.com/search?q={}", encoded),
            Self::Custom(template) => {
                if template.contains("{q}") {
                    template.replace("{q}", &encoded)
                } else {
                    format!("{}{}", template, encoded)
                }
            }
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub enum SandboxMode {
    Standard,
    #[default]
    StrictContainers,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
pub enum WebSecurityProfile {
    #[default]
    Hardened,
    Lockdown,
}

impl WebSecurityProfile {
    pub fn as_key(self) -> &'static str {
        match self {
            Self::Hardened => "hardened",
            Self::Lockdown => "lockdown",
        }
    }

    pub fn from_key(k: &str) -> Self {
        match k.trim().to_lowercase().as_str() {
            "lockdown" | "strict" | "nojit" => Self::Lockdown,
            _ => Self::Hardened,
        }
    }
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct GeneralConfig {
    pub startup_behavior: StartupBehavior,
    pub homepage_url: String,
    pub language: String,
    pub download_dir: String,
    pub ask_before_download: bool,
    pub default_browser_check: bool,
    pub bookmarks_bar_visible: bool,
    pub open_links_in_new_tab: bool,
    pub show_profile_picker_on_startup: bool,
    pub news_enabled: bool,
    pub news_category: String,
    pub news_language: String,
    pub translation_auto_detect: bool,
    pub translation_target_lang: String,
    pub translation_mode: TranslationMode,
    pub auto_check_updates: bool,
    #[serde(default = "default_true")]
    pub auto_apply_updates: bool,
    #[serde(default)]
    pub notify_updates: bool,
    pub dismissed_update_version: String,
}

impl Default for GeneralConfig {
    fn default() -> Self {
        #[cfg(target_os = "windows")]
        let dl = {
            let profile =
                std::env::var("USERPROFILE").unwrap_or_else(|_| "C:\\Users\\Default".to_string());
            format!("{}\\Downloads", profile)
        };
        #[cfg(target_os = "macos")]
        let dl = {
            std::env::var("HOME")
                .ok()
                .filter(|s| !s.trim().is_empty())
                .map(|home| format!("{}/Downloads", home))
                .unwrap_or_else(|| {
                    std::env::temp_dir()
                        .join("IlPanda-Downloads")
                        .to_string_lossy()
                        .to_string()
                })
        };
        #[cfg(not(any(target_os = "windows", target_os = "macos")))]
        let dl = std::env::var("XDG_DOWNLOAD_DIR")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| {
                if let Some(home) = std::env::var("HOME").ok().filter(|s| !s.trim().is_empty()) {
                    let scaricati = format!("{}/Scaricati", home);
                    if std::path::Path::new(&scaricati).exists() {
                        scaricati
                    } else {
                        format!("{}/Downloads", home)
                    }
                } else {
                    std::env::temp_dir()
                        .join("IlPanda-Downloads")
                        .to_string_lossy()
                        .to_string()
                }
            });
        let sys_lang = crate::i18n::detect_system_language().to_string();
        Self {
            startup_behavior: StartupBehavior::NewTab,
            homepage_url: "panda://newtab".to_string(),
            language: sys_lang.clone(),
            download_dir: dl,
            ask_before_download: false,
            default_browser_check: true,
            bookmarks_bar_visible: false,
            open_links_in_new_tab: true,
            show_profile_picker_on_startup: true,
            news_enabled: false,
            news_category: "mondo".to_string(),
            news_language: "int".to_string(),
            translation_auto_detect: true,
            translation_target_lang: sys_lang,
            translation_mode: TranslationMode::Auto,
            auto_check_updates: true,
            auto_apply_updates: true,
            notify_updates: false,
            dismissed_update_version: String::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct AppearanceConfig {
    pub theme_mode: ThemeMode,
    pub tab_layout: TabLayout,
    pub sidebar_collapsed: bool,
    pub sidebar_position: SidebarPosition,
    pub sidebar_auto_hide: bool,
    pub high_contrast: bool,
    pub smooth_transitions: bool,
    pub viewport_border_radius_px: u8,
    pub font_size_px: u8,
    pub page_zoom_percent: u16,
    pub show_kofi_badge_in_newtab: bool,
    pub force_smart_dark_mode: bool,
    pub night_mode_exclusions: Vec<String>,
    pub liquid_glass_enabled: bool,
    pub auto_hide_chrome: bool,
    pub chrome_color_mode: ChromeColorMode,
    pub compact_mode: bool,
    pub ambient_gradient: bool,
    pub remote_newtab_wallpaper: bool,
    pub reduced_motion: bool,
}

impl Default for AppearanceConfig {
    fn default() -> Self {
        Self {
            theme_mode: ThemeMode::Adaptive,
            tab_layout: TabLayout::Vertical,
            sidebar_collapsed: false,
            sidebar_position: SidebarPosition::Left,
            sidebar_auto_hide: false,
            high_contrast: true,
            smooth_transitions: true,
            viewport_border_radius_px: 12,
            font_size_px: 15,
            page_zoom_percent: 100,
            show_kofi_badge_in_newtab: true,
            force_smart_dark_mode: false,
            night_mode_exclusions: Vec::new(),
            liquid_glass_enabled: true,
            auto_hide_chrome: true,
            chrome_color_mode: ChromeColorMode::DynamicSite,
            compact_mode: false,
            ambient_gradient: true,
            remote_newtab_wallpaper: false,
            reduced_motion: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct SearchConfig {
    pub default_engine: SearchEngine,
    pub show_suggestions: bool,
    pub strip_tracking_params: bool,
}

impl Default for SearchConfig {
    fn default() -> Self {
        Self {
            default_engine: SearchEngine::DuckDuckGo,
            show_suggestions: false,
            strip_tracking_params: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct PrivacyConfig {
    pub zero_telemetry: bool,
    pub disable_google_safe_browsing: bool,
    pub default_search_engine: String,
    pub adblock_enabled: bool,
    pub must_shield_enabled: bool,
    pub must_shield_auto_update: bool,
    pub must_shield_version: String,
    pub tab_suspension_enabled: bool,
    pub tab_suspension_timeout_minutes: u32,
    pub https_only_mode: bool,
    pub anti_fingerprinting: bool,
    pub block_third_party_cookies: bool,
    pub sandbox_mode: SandboxMode,
    pub security_profile: WebSecurityProfile,
    pub clear_on_exit: bool,
    pub webrtc_ip_leak_protection: bool,
    pub normalize_user_agent: bool,
    pub anti_audio_fingerprint: bool,
}

impl Default for PrivacyConfig {
    fn default() -> Self {
        Self {
            zero_telemetry: true,
            disable_google_safe_browsing: true,
            default_search_engine: "DuckDuckGo".to_string(),
            adblock_enabled: true,
            must_shield_enabled: true,
            must_shield_auto_update: true,
            must_shield_version: env!("CARGO_PKG_VERSION").to_string(),
            tab_suspension_enabled: true,
            tab_suspension_timeout_minutes: 15,
            https_only_mode: true,
            anti_fingerprinting: true,
            block_third_party_cookies: true,
            sandbox_mode: SandboxMode::StrictContainers,
            security_profile: WebSecurityProfile::Hardened,
            clear_on_exit: false,
            webrtc_ip_leak_protection: true,
            normalize_user_agent: true,
            anti_audio_fingerprint: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct PerformanceConfig {
    pub memory_saver_enabled: bool,
    pub tab_suspension_timeout_minutes: u32,
    pub max_ram_mb_per_tab: u32,
    pub max_active_tabs: u32,
    pub hardware_acceleration: bool,
    pub disable_page_cache: bool,
    pub auto_heap_compaction: bool,
}

impl Default for PerformanceConfig {
    fn default() -> Self {
        Self {
            memory_saver_enabled: true,
            tab_suspension_timeout_minutes: 15,
            max_ram_mb_per_tab: 128,
            max_active_tabs: 15,
            hardware_acceleration: true,
            disable_page_cache: true,
            auto_heap_compaction: true,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub enum ProfileSharingMode {
    #[default]
    Shared,
    IsolatedCopyOnWrite,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct ProfileConfig {
    pub active_profile: String,
    pub sharing_mode: ProfileSharingMode,
}

impl Default for ProfileConfig {
    fn default() -> Self {
        Self {
            active_profile: "default".to_string(),
            sharing_mode: ProfileSharingMode::Shared,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub enum VaultUnlockMode {
    #[default]
    MasterPassword,
    ExplicitUserApproval,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct VaultConfig {
    pub configured: bool,
    pub unlock_mode: VaultUnlockMode,
    pub auto_lock_minutes: u32,
    pub master_password_verifier_hex: Option<String>,
    pub master_password_salt_hex: Option<String>,
}

impl Default for VaultConfig {
    fn default() -> Self {
        Self {
            configured: false,
            unlock_mode: VaultUnlockMode::MasterPassword,
            auto_lock_minutes: 10,
            master_password_verifier_hex: None,
            master_password_salt_hex: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct MediaConfig {
    pub speed_min: f32,
    pub speed_max: f32,
    pub speed_remember_per_site: bool,
    pub volume_boost_max: u16,
    pub subtitles_enabled: bool,
    pub subtitles_language: String,
    pub subtitles_engine: String,
    pub download_enabled: bool,
}

impl Default for MediaConfig {
    fn default() -> Self {
        Self {
            speed_min: 0.25,
            speed_max: 5.0,
            speed_remember_per_site: true,
            volume_boost_max: 500,
            subtitles_enabled: true,
            subtitles_language: "auto".to_string(),
            subtitles_engine: "local".to_string(),
            download_enabled: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct ContextMenuConfig {
    pub smart_unblock_enabled: bool,
    pub trigger_click_count: u8,
    pub allowed_origins: Vec<String>,
}

impl Default for ContextMenuConfig {
    fn default() -> Self {
        Self {
            smart_unblock_enabled: true,
            trigger_click_count: 3,
            allowed_origins: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct DownloadsConfig {
    pub always_ask_location: bool,
    pub default_dir: String,
    pub video_dir: String,
    pub music_dir: String,
    pub images_dir: String,
    pub files_dir: String,
    pub auto_resume: bool,
    pub checkpoint_interval_secs: u64,
    pub require_manual_approval_p2p: bool,
}

impl Default for DownloadsConfig {
    fn default() -> Self {
        Self {
            always_ask_location: true,
            default_dir: GeneralConfig::default().download_dir,
            video_dir: String::new(),
            music_dir: String::new(),
            images_dir: String::new(),
            files_dir: String::new(),
            auto_resume: true,
            checkpoint_interval_secs: 2,
            require_manual_approval_p2p: true,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum WallpaperRotation {
    EveryNewTab,
    #[default]
    Daily,
    Weekly,
    Static,
}

impl WallpaperRotation {
    pub fn as_key(self) -> &'static str {
        match self {
            Self::EveryNewTab => "every_new_tab",
            Self::Daily => "daily",
            Self::Weekly => "weekly",
            Self::Static => "static",
        }
    }

    pub fn from_key(key: &str) -> Self {
        match key.trim().to_ascii_lowercase().as_str() {
            "every_new_tab" | "newtab" => Self::EveryNewTab,
            "weekly" | "week" => Self::Weekly,
            "static" | "fixed" => Self::Static,
            _ => Self::Daily,
        }
    }
}

fn default_wallpaper_category() -> String {
    "tutte".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct NewTabConfig {
    pub grid_columns: u8,
    pub grid_max_rows: u8,
    #[serde(default = "default_true")]
    pub dynamic_top_sites_enabled: bool,
    pub wallpaper_enabled: bool,
    #[serde(default = "default_wallpaper_category")]
    pub wallpaper_category: String,
    pub wallpaper_rotation: WallpaperRotation,
    pub wallpaper_show_credits: bool,
    pub wallpaper_click_opens_source: bool,
    pub wallpaper_free_sources_only: bool,
}

impl Default for NewTabConfig {
    fn default() -> Self {
        Self {
            grid_columns: 6,
            grid_max_rows: 4,
            dynamic_top_sites_enabled: true,
            wallpaper_enabled: true,
            wallpaper_category: default_wallpaper_category(),
            wallpaper_rotation: WallpaperRotation::Daily,
            wallpaper_show_credits: true,
            wallpaper_click_opens_source: true,
            wallpaper_free_sources_only: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(default)]
pub struct OnboardingConfig {
    pub completed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct AudioConfig {
    pub ui_sounds_enabled: bool,
    pub ui_sounds_volume: f32,
}

impl Default for AudioConfig {
    fn default() -> Self {
        Self {
            ui_sounds_enabled: true,
            ui_sounds_volume: 0.6,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(default)]
pub struct DiscordConfig {
    pub rich_presence_enabled: bool,
    pub share_active_domain: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(default)]
pub struct MasterConfig {
    pub config_schema_version: u32,
    pub general: GeneralConfig,
    pub appearance: AppearanceConfig,
    pub search: SearchConfig,
    pub privacy: PrivacyConfig,
    pub performance: PerformanceConfig,
    pub media: MediaConfig,
    pub context_menu: ContextMenuConfig,
    pub downloads: DownloadsConfig,
    pub new_tab: NewTabConfig,
    pub onboarding: OnboardingConfig,
    pub audio: AudioConfig,
    pub discord: DiscordConfig,
    pub profiles: ProfileConfig,
    pub vault: VaultConfig,
}

fn is_valid_ascii_hex_color(s: &str) -> bool {
    let trimmed = s.trim();
    if !trimmed.starts_with('#') {
        return false;
    }
    let hex = &trimmed[1..];
    matches!(hex.len(), 3 | 4 | 6 | 8) && hex.bytes().all(|b| b.is_ascii_hexdigit())
}

impl MasterConfig {
    pub const CURRENT_SCHEMA_VERSION: u32 = 2;

    pub fn load_or_default(path: &Path) -> Self {
        if path.exists() {
            if let Ok(content) = std::fs::read_to_string(path) {
                if let Ok(mut cfg) = toml::from_str::<MasterConfig>(&content) {
                    if cfg.config_schema_version < Self::CURRENT_SCHEMA_VERSION {
                        let backup =
                            path.with_extension(format!("toml.v{}.bak", cfg.config_schema_version));
                        if !backup.exists() {
                            let _ = std::fs::copy(path, &backup);
                        }
                        cfg.config_schema_version = Self::CURRENT_SCHEMA_VERSION;
                    }
                    return cfg;
                }
                // Preserve corrupted config/salt rather than silently discarding it on next write
                let backup = path.with_extension("toml.corrupt.bak");
                if !backup.exists() {
                    let _ = std::fs::copy(path, &backup);
                }
            }
        }
        Self {
            config_schema_version: Self::CURRENT_SCHEMA_VERSION,
            ..Self::default()
        }
    }

    pub fn save_to_file(&self, path: &Path) -> anyhow::Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
            }
        }
        let content = toml::to_string_pretty(self)?;
        let tmp_name = format!(
            "{}.tmp.{}",
            path.file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("master_config.toml"),
            std::process::id()
        );
        let tmp_path = path.with_file_name(tmp_name);
        {
            use std::io::Write;
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(&tmp_path)?;
            file.write_all(content.as_bytes())?;
            file.sync_all()?;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(0o600));
        }
        std::fs::rename(&tmp_path, path)?;
        Ok(())
    }

    /// Apply a key/value setting update from the Settings UI (`panda://action/set`).
    pub fn apply_setting(&mut self, key: &str, val: &str) -> bool {
        let parse_bool_strict = |v: &str| -> Option<bool> {
            match v.trim().to_lowercase().as_str() {
                "true" | "1" | "on" | "yes" => Some(true),
                "false" | "0" | "off" | "no" => Some(false),
                _ => None,
            }
        };
        let is_safe_nav_url = |raw: &str| -> bool {
            let t = raw.trim();
            t.starts_with("https://")
                || t.starts_with("http://")
                || (t.starts_with("panda://") && !t.starts_with("panda://action/"))
        };
        macro_rules! set_bool {
            ($field:expr) => {
                if let Some(b) = parse_bool_strict(val) {
                    $field = b;
                    true
                } else {
                    false
                }
            };
        }
        let parse_bool = |v: &str| parse_bool_strict(v).unwrap_or(false);
        match key {
            "general.startup" => {
                self.general.startup_behavior = match val.trim() {
                    "restore" => StartupBehavior::RestoreSession,
                    "newtab" => StartupBehavior::NewTab,
                    other if is_safe_nav_url(other) => {
                        StartupBehavior::CustomUrl(other.to_string())
                    }
                    _ => return false,
                };
                true
            }
            "general.homepage" => {
                if is_safe_nav_url(val) {
                    self.general.homepage_url = val.trim().to_string();
                    true
                } else {
                    false
                }
            }
            "general.language" => {
                if let Some(code) = crate::i18n::normalize_supported_lang(val) {
                    self.general.language = code.to_string();
                    self.general.translation_target_lang = code.to_string();
                    true
                } else {
                    false
                }
            }
            "general.ask_before_download" => set_bool!(self.general.ask_before_download),
            "general.bookmarks_bar" => set_bool!(self.general.bookmarks_bar_visible),
            "general.show_profile_picker" => set_bool!(self.general.show_profile_picker_on_startup),
            "general.news_enabled" => set_bool!(self.general.news_enabled),
            "general.news_category" => {
                let clean = val.trim().to_lowercase();
                if matches!(
                    clean.as_str(),
                    "mondo"
                        | "tecnologia"
                        | "scienza"
                        | "economia"
                        | "cultura"
                        | "sport"
                        | "salute"
                        | "gaming"
                        | "opensource"
                        | "italia"
                        | "linux"
                ) {
                    self.general.news_category = match clean.as_str() {
                        "italia" => "mondo".to_string(),
                        "linux" => "opensource".to_string(),
                        _ => clean,
                    };
                    true
                } else {
                    false
                }
            }
            "general.news_language" => {
                let clean = val.trim().to_lowercase();
                if matches!(clean.as_str(), "int" | "it" | "de" | "fr" | "es") {
                    self.general.news_language = clean;
                    true
                } else {
                    false
                }
            }
            "general.translation_auto_detect" => {
                self.general.translation_auto_detect = parse_bool(val);
                true
            }
            "general.translation_target_lang" => {
                if let Some(code) = crate::i18n::normalize_supported_lang(val) {
                    self.general.translation_target_lang = code.to_string();
                    true
                } else {
                    false
                }
            }
            "general.translation_mode" => {
                self.general.translation_mode = if val.trim().eq_ignore_ascii_case("local_only") {
                    TranslationMode::LocalOnly
                } else {
                    TranslationMode::Auto
                };
                true
            }
            "general.auto_check_updates" => {
                self.general.auto_check_updates = parse_bool(val);
                true
            }
            "general.auto_apply_updates" => {
                self.general.auto_apply_updates = parse_bool(val);
                true
            }
            "general.notify_updates" => {
                self.general.notify_updates = parse_bool(val);
                true
            }
            "general.dismissed_update_version" => {
                self.general.dismissed_update_version = val.trim().to_string();
                true
            }
            "appearance.liquid_glass_enabled" => {
                self.appearance.liquid_glass_enabled = parse_bool(val);
                true
            }
            "appearance.auto_hide_chrome" => {
                self.appearance.auto_hide_chrome = parse_bool(val);
                true
            }
            "appearance.chrome_color_mode" => {
                self.appearance.chrome_color_mode = if val.trim().eq_ignore_ascii_case("static") {
                    ChromeColorMode::StaticColor
                } else {
                    ChromeColorMode::DynamicSite
                };
                true
            }
            "appearance.theme" => match val.trim() {
                "adaptive" => {
                    self.appearance.theme_mode = ThemeMode::Adaptive;
                    true
                }
                "must_slate" | "zen_dark" => {
                    self.appearance.theme_mode = ThemeMode::MustSlate;
                    true
                }
                "must_coral" | "arc_coral" => {
                    self.appearance.theme_mode = ThemeMode::MustCoral;
                    true
                }
                "panda_dark" => {
                    self.appearance.theme_mode = ThemeMode::StaticPandaDark;
                    true
                }
                "bamboo" => {
                    self.appearance.theme_mode = ThemeMode::StaticBambooGreen;
                    true
                }
                "oled" => {
                    self.appearance.theme_mode = ThemeMode::StaticPureBlackOled;
                    true
                }
                hex if is_valid_ascii_hex_color(hex) => {
                    self.appearance.theme_mode = ThemeMode::StaticCustom(hex.to_string());
                    true
                }
                hex if hex.starts_with('#') => false,
                _ => false,
            },
            "appearance.custom_color" => {
                let trimmed = val.trim();
                if is_valid_ascii_hex_color(trimmed) {
                    self.appearance.theme_mode = ThemeMode::StaticCustom(trimmed.to_string());
                    true
                } else {
                    false
                }
            }
            "appearance.tab_layout" => {
                self.appearance.tab_layout = if val == "horizontal" {
                    TabLayout::Horizontal
                } else {
                    TabLayout::Vertical
                };
                true
            }
            "appearance.sidebar_position" => {
                self.appearance.sidebar_position = if val == "right" {
                    SidebarPosition::Right
                } else {
                    SidebarPosition::Left
                };
                true
            }
            "appearance.sidebar_auto_hide" => {
                self.appearance.sidebar_auto_hide = parse_bool(val);
                true
            }
            "appearance.smart_dark_mode" => {
                self.appearance.force_smart_dark_mode = parse_bool(val);
                true
            }
            "appearance.compact_mode" => {
                let on = parse_bool(val);
                self.appearance.compact_mode = on;
                self.appearance.sidebar_auto_hide = on;
                true
            }
            "appearance.ambient_gradient" => {
                self.appearance.ambient_gradient = parse_bool(val);
                true
            }
            "appearance.remote_newtab_wallpaper" => {
                self.appearance.remote_newtab_wallpaper = parse_bool(val);
                true
            }
            "appearance.reduced_motion" => {
                self.appearance.reduced_motion = parse_bool(val);
                self.appearance.smooth_transitions = !self.appearance.reduced_motion;
                true
            }
            "appearance.border_radius" => {
                if let Ok(n) = val.parse::<u8>() {
                    self.appearance.viewport_border_radius_px = n.min(24);
                    true
                } else {
                    false
                }
            }
            "appearance.font_size" => {
                if let Ok(n) = val.parse::<u8>() {
                    self.appearance.font_size_px = n.clamp(11, 24);
                    true
                } else {
                    false
                }
            }
            "appearance.zoom" | "appearance.page_zoom_percent" => {
                if let Ok(n) = val.parse::<u16>() {
                    self.appearance.page_zoom_percent = n.clamp(50, 200);
                    true
                } else {
                    false
                }
            }
            "search.engine" | "search.default_engine" => {
                let engine = SearchEngine::from_key(val);
                self.privacy.default_search_engine = engine.display_name().to_string();
                self.search.default_engine = engine;
                true
            }
            "search.suggestions" => {
                self.search.show_suggestions = parse_bool(val);
                true
            }
            "search.strip_tracking" => {
                self.search.strip_tracking_params = parse_bool(val);
                true
            }
            "privacy.https_only" => {
                self.privacy.https_only_mode = parse_bool(val);
                true
            }
            "privacy.anti_fingerprinting" => {
                self.privacy.anti_fingerprinting = parse_bool(val);
                true
            }
            "privacy.block_third_party_cookies" => {
                self.privacy.block_third_party_cookies = parse_bool(val);
                true
            }
            "privacy.adblock" => {
                self.privacy.adblock_enabled = parse_bool(val);
                true
            }
            "privacy.sandbox_mode" => {
                self.privacy.sandbox_mode = if val == "standard" {
                    SandboxMode::Standard
                } else {
                    SandboxMode::StrictContainers
                };
                true
            }
            "privacy.security_profile" => {
                self.privacy.security_profile = WebSecurityProfile::from_key(val);
                true
            }
            "privacy.clear_on_exit" => {
                self.privacy.clear_on_exit = parse_bool(val);
                true
            }
            "privacy.webrtc_protection" => {
                self.privacy.webrtc_ip_leak_protection = parse_bool(val);
                true
            }
            "privacy.normalize_user_agent" => {
                self.privacy.normalize_user_agent = parse_bool(val);
                true
            }
            "privacy.anti_audio_fingerprint" => {
                self.privacy.anti_audio_fingerprint = parse_bool(val);
                true
            }
            "vault.unlock_mode" => {
                self.vault.unlock_mode = if val == "explicit_approval" {
                    VaultUnlockMode::ExplicitUserApproval
                } else {
                    VaultUnlockMode::MasterPassword
                };
                true
            }
            "vault.auto_lock_minutes" => {
                if let Ok(m) = val.parse::<u32>() {
                    self.vault.auto_lock_minutes = m.clamp(1, 120);
                    true
                } else {
                    false
                }
            }
            "performance.ram_profile" => match val.trim().to_ascii_lowercase().as_str() {
                "low_ram" | "eco" => {
                    self.performance.memory_saver_enabled = true;
                    self.privacy.tab_suspension_enabled = true;
                    self.performance.tab_suspension_timeout_minutes = 5;
                    self.privacy.tab_suspension_timeout_minutes = 5;
                    self.performance.max_active_tabs = 6;
                    self.performance.max_ram_mb_per_tab = 192;
                    true
                }
                "balanced" | "auto" => {
                    self.performance.memory_saver_enabled = true;
                    self.privacy.tab_suspension_enabled = true;
                    self.performance.tab_suspension_timeout_minutes = 15;
                    self.privacy.tab_suspension_timeout_minutes = 15;
                    self.performance.max_active_tabs = 12;
                    self.performance.max_ram_mb_per_tab = 320;
                    true
                }
                "performance" | "power" => {
                    self.performance.memory_saver_enabled = true;
                    self.privacy.tab_suspension_enabled = true;
                    self.performance.tab_suspension_timeout_minutes = 45;
                    self.privacy.tab_suspension_timeout_minutes = 45;
                    self.performance.max_active_tabs = 25;
                    self.performance.max_ram_mb_per_tab = 512;
                    true
                }
                _ => false,
            },
            "performance.memory_saver" => {
                let b = parse_bool(val);
                self.performance.memory_saver_enabled = b;
                self.privacy.tab_suspension_enabled = b;
                true
            }
            "performance.suspension_timeout" => {
                if let Ok(m) = val.parse::<u32>() {
                    let clamped = m.clamp(1, 120);
                    self.performance.tab_suspension_timeout_minutes = clamped;
                    self.privacy.tab_suspension_timeout_minutes = clamped;
                    true
                } else {
                    false
                }
            }
            "performance.max_ram_mb" => {
                if let Ok(mb) = val.parse::<u32>() {
                    self.performance.max_ram_mb_per_tab = mb.clamp(64, 2048);
                    true
                } else {
                    false
                }
            }
            "performance.max_active_tabs" => {
                if let Ok(n) = val.parse::<u32>() {
                    self.performance.max_active_tabs = n.clamp(1, 100);
                    true
                } else {
                    false
                }
            }
            "performance.hardware_acceleration" => {
                self.performance.hardware_acceleration = parse_bool(val);
                true
            }
            "performance.disable_page_cache" => {
                self.performance.disable_page_cache = parse_bool(val);
                true
            }
            "media.speed_max" => {
                if let Ok(v) = val.trim().parse::<f32>() {
                    self.media.speed_max = v.clamp(1.0, 5.0);
                    true
                } else {
                    false
                }
            }
            "media.speed_remember_per_site" => set_bool!(self.media.speed_remember_per_site),
            "media.volume_boost_max" => {
                if let Ok(v) = val.trim().parse::<u16>() {
                    self.media.volume_boost_max = v.clamp(100, 500);
                    true
                } else {
                    false
                }
            }
            "media.subtitles_enabled" => set_bool!(self.media.subtitles_enabled),
            "media.subtitles_language" => {
                let clean = val.trim().to_lowercase();
                if matches!(
                    clean.as_str(),
                    "auto" | "off" | "it" | "en" | "es" | "fr" | "de" | "pt"
                ) {
                    self.media.subtitles_language = clean;
                    true
                } else {
                    false
                }
            }
            "media.download_enabled" => set_bool!(self.media.download_enabled),
            "context_menu.smart_unblock_enabled" => {
                set_bool!(self.context_menu.smart_unblock_enabled)
            }
            "context_menu.trigger_click_count" => {
                if let Ok(n) = val.trim().parse::<u8>() {
                    self.context_menu.trigger_click_count = n.clamp(1, 10);
                    true
                } else {
                    false
                }
            }
            "downloads.always_ask_location" => set_bool!(self.downloads.always_ask_location),
            "downloads.default_dir" => {
                let t = val.trim();
                if !t.is_empty() && !t.contains('\0') {
                    self.downloads.default_dir = t.to_string();
                    self.general.download_dir = t.to_string();
                    true
                } else {
                    false
                }
            }
            "downloads.video_dir" => {
                let t = val.trim();
                if !t.contains('\0') {
                    self.downloads.video_dir = t.to_string();
                    true
                } else {
                    false
                }
            }
            "downloads.music_dir" => {
                let t = val.trim();
                if !t.contains('\0') {
                    self.downloads.music_dir = t.to_string();
                    true
                } else {
                    false
                }
            }
            "downloads.images_dir" => {
                let t = val.trim();
                if !t.contains('\0') {
                    self.downloads.images_dir = t.to_string();
                    true
                } else {
                    false
                }
            }
            "downloads.files_dir" => {
                let t = val.trim();
                if !t.contains('\0') {
                    self.downloads.files_dir = t.to_string();
                    true
                } else {
                    false
                }
            }
            "downloads.auto_resume" => set_bool!(self.downloads.auto_resume),
            "downloads.checkpoint_interval_secs" => {
                if let Ok(n) = val.trim().parse::<u64>() {
                    self.downloads.checkpoint_interval_secs = n.clamp(1, 60);
                    true
                } else {
                    false
                }
            }
            "downloads.require_manual_approval_p2p" => {
                set_bool!(self.downloads.require_manual_approval_p2p)
            }
            "new_tab.grid_columns" => {
                if let Ok(n) = val.trim().parse::<u8>() {
                    self.new_tab.grid_columns = n.clamp(4, 8);
                    true
                } else {
                    false
                }
            }
            "new_tab.grid_max_rows" => {
                if let Ok(n) = val.trim().parse::<u8>() {
                    self.new_tab.grid_max_rows = n.clamp(1, 6);
                    true
                } else {
                    false
                }
            }
            "new_tab.wallpaper_enabled" => set_bool!(self.new_tab.wallpaper_enabled),
            "new_tab.dynamic_top_sites_enabled" => {
                self.new_tab.dynamic_top_sites_enabled = parse_bool(val);
                true
            }
            "new_tab.wallpaper_category" => {
                let c = val.trim().to_ascii_lowercase();
                if matches!(
                    c.as_str(),
                    "tutte"
                        | "montagne"
                        | "animali"
                        | "giungla"
                        | "spazio"
                        | "citta"
                        | "scienza"
                        | "tecnologia"
                        | "natura"
                        | "dipinti"
                ) {
                    self.new_tab.wallpaper_category = c;
                    true
                } else {
                    false
                }
            }
            "new_tab.wallpaper_rotation" => {
                self.new_tab.wallpaper_rotation = WallpaperRotation::from_key(val);
                true
            }
            "new_tab.wallpaper_show_credits" => set_bool!(self.new_tab.wallpaper_show_credits),
            "new_tab.wallpaper_click_opens_source" => {
                set_bool!(self.new_tab.wallpaper_click_opens_source)
            }
            "new_tab.wallpaper_free_sources_only" => {
                set_bool!(self.new_tab.wallpaper_free_sources_only)
            }
            "onboarding.completed" => set_bool!(self.onboarding.completed),
            "audio.ui_sounds_enabled" => set_bool!(self.audio.ui_sounds_enabled),
            "audio.ui_sounds_volume" => {
                if let Ok(v) = val.trim().parse::<f32>() {
                    if v.is_finite() {
                        self.audio.ui_sounds_volume = v.clamp(0.0, 1.0);
                        true
                    } else {
                        false
                    }
                } else {
                    false
                }
            }
            "discord.rich_presence_enabled" => set_bool!(self.discord.rich_presence_enabled),
            "discord.share_active_domain" => set_bool!(self.discord.share_active_domain),
            _ => false,
        }
    }
}

/// Pub-Sub In-Memory Config Synchronizer across profiles
#[derive(Clone)]
pub struct ConfigManager {
    config_path: PathBuf,
    current_config: Arc<RwLock<MasterConfig>>,
    tx: broadcast::Sender<MasterConfig>,
}

impl ConfigManager {
    pub fn new(config_path: PathBuf) -> Self {
        let initial = MasterConfig::load_or_default(&config_path);
        let (tx, _) = broadcast::channel(32);
        Self {
            config_path,
            current_config: Arc::new(RwLock::new(initial)),
            tx,
        }
    }

    pub fn config_path(&self) -> &Path {
        &self.config_path
    }

    pub async fn get(&self) -> MasterConfig {
        self.current_config.read().await.clone()
    }

    pub async fn update<F>(&self, update_fn: F) -> anyhow::Result<MasterConfig>
    where
        F: FnOnce(&mut MasterConfig),
    {
        let mut lock = self.current_config.write().await;
        update_fn(&mut lock);
        let updated = lock.clone();
        updated.save_to_file(&self.config_path)?;
        let _ = self.tx.send(updated.clone());
        Ok(updated)
    }

    pub fn subscribe(&self) -> broadcast::Receiver<MasterConfig> {
        self.tx.subscribe()
    }
}
