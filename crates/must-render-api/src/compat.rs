//! Strangler Routing & Local Legacy Fallback Rate (LFR) Tracker (`must-compat`)

use std::collections::HashMap;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reason {
    TransitoryWebKitBaseline,
    UnsupportedFeature(String),
    SiteCompatibilityMemory,
    ExternalWebContent,
}

impl Reason {
    pub fn as_str(&self) -> &str {
        match self {
            Self::TransitoryWebKitBaseline => "transitory-webkit-baseline",
            Self::UnsupportedFeature(s) => s.as_str(),
            Self::SiteCompatibilityMemory => "site-compat-memory",
            Self::ExternalWebContent => "external-web-content",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    Native,
    Legacy(Reason),
}

#[derive(Debug, Clone, Default)]
pub struct ResponseHead {
    pub url: String,
    pub content_type: Option<String>,
}

const MAX_LEGACY_SITE_ENTRIES: usize = 1024;

#[derive(Debug, Clone, Default)]
pub struct SiteMemory {
    legacy_sites: HashMap<String, String>,
}

impl SiteMemory {
    pub fn remember_legacy(&mut self, site_key: impl Into<String>, reason: impl Into<String>) {
        if self.legacy_sites.len() >= MAX_LEGACY_SITE_ENTRIES {
            if let Some(evict_key) = self.legacy_sites.keys().next().cloned() {
                self.legacy_sites.remove(&evict_key);
            }
        }
        self.legacy_sites.insert(site_key.into(), reason.into());
    }

    pub fn requires_legacy(&self, site_key: &str) -> bool {
        self.legacy_sites.contains_key(site_key)
    }

    pub fn len(&self) -> usize {
        self.legacy_sites.len()
    }

    pub fn is_empty(&self) -> bool {
        self.legacy_sites.is_empty()
    }
}

/// Classifies a navigation before paint.
/// In v1.1.0, `panda://` internal pages are classified as Native-ready internal UI,
/// while external web pages route through the transitory `WebKit2GTK` adapter unless
/// native rendering is enabled in later roadmap phases (D4+).
pub fn probe(head: &ResponseHead, prefix: &[u8], memory: &SiteMemory) -> Verdict {
    if head.url.starts_with("panda://") {
        return Verdict::Native;
    }
    if memory.requires_legacy(&head.url) {
        return Verdict::Legacy(Reason::SiteCompatibilityMemory);
    }
    if let Ok(text) = std::str::from_utf8(prefix) {
        if text.contains("<canvas") || text.contains("<video") || text.contains("type=\"module\"") {
            return Verdict::Legacy(Reason::UnsupportedFeature(
                "dynamic-web-feature".to_string(),
            ));
        }
    }
    Verdict::Legacy(Reason::TransitoryWebKitBaseline)
}

/// Strictly local Legacy Fallback Rate (LFR) counter (INV-6: zero telemetry, user-exportable).
#[derive(Debug, Default, Clone)]
pub struct LfrTracker {
    pub total_navigations: u64,
    pub native_navigations: u64,
    pub legacy_navigations: u64,
    pub last_verdict_label: String,
}

impl LfrTracker {
    pub fn new() -> Self {
        Self {
            total_navigations: 0,
            native_navigations: 0,
            legacy_navigations: 0,
            last_verdict_label: "WebKit2GTK (transitorio)".to_string(),
        }
    }

    pub fn record(&mut self, verdict: &Verdict) {
        self.total_navigations = self.total_navigations.saturating_add(1);
        match verdict {
            Verdict::Native => {
                self.native_navigations = self.native_navigations.saturating_add(1);
                self.last_verdict_label =
                    "panda:// (UI nativa HTML -> WebKit2GTK transitorio)".to_string();
            }
            Verdict::Legacy(reason) => {
                self.legacy_navigations = self.legacy_navigations.saturating_add(1);
                self.last_verdict_label = format!("WebKit2GTK ({})", reason.as_str());
            }
        }
    }

    pub fn lfr_percent(&self) -> f64 {
        if self.total_navigations == 0 {
            100.0
        } else {
            (self.legacy_navigations as f64 / self.total_navigations as f64) * 100.0
        }
    }

    pub fn export_local_json(&self) -> String {
        format!(
            "{{\"total_navigations\":{},\"native_navigations\":{},\"legacy_navigations\":{},\"lfr_percent\":{:.2}}}",
            self.total_navigations,
            self.native_navigations,
            self.legacy_navigations,
            self.lfr_percent()
        )
    }
}
