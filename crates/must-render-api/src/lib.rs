#![forbid(unsafe_code)]

//! `must-render-api` — Core Backend, Surface, Strangler Compat & DOM Arena Contracts
//!
//! Copyright (C) 2026 d4ruerk <https://github.com/d4ruerk/IlPanda>
//! Licensed under the GNU General Public License v3.0.

pub mod compat;
pub mod dom;

use std::collections::HashMap;
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TabId(pub u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BackendId {
    MustNative,
    LegacyWebKit,
    NullHeadless,
}

impl BackendId {
    pub fn display_name(&self) -> &'static str {
        match self {
            Self::MustNative => "Must Native",
            Self::LegacyWebKit => "WebKit2GTK (transitorio)",
            Self::NullHeadless => "NullBackend (Headless)",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rect {
    pub x: i32,
    pub y: i32,
    pub width: u32,
    pub height: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cursor {
    Default,
    Pointer,
    Text,
    Wait,
}

#[derive(Debug, Clone)]
pub struct FrameBuffer {
    pub width: u32,
    pub height: u32,
    pub stride: u32,
    pub rgba_pixels: Vec<u8>,
}

/// Host shell presentation contract (GTK3 today; native Wayland/Win32/Cocoa later).
pub trait Surface {
    fn size_px(&self) -> (u32, u32);
    fn scale_factor(&self) -> f32;
    fn present(&mut self, frame: &FrameBuffer, damage: &[Rect]);
    fn set_cursor(&mut self, cursor: Cursor);
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NavRequest {
    pub url: String,
    pub space_id: String,
    pub is_temporary_profile: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub enum InputEvent {
    PointerMove { x: f32, y: f32 },
    PointerDown { x: f32, y: f32, button: u8 },
    KeyPress { keyval: u32, modifiers: u32 },
    Scroll { dx: f32, dy: f32 },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TabSecurityPolicy {
    pub https_only: bool,
    pub anti_fingerprinting: bool,
    pub block_trackers: bool,
    pub webrtc_ip_protection: bool,
    pub sandbox_enabled: bool,
}

impl Default for TabSecurityPolicy {
    fn default() -> Self {
        Self {
            https_only: true,
            anti_fingerprinting: true,
            block_trackers: true,
            webrtc_ip_protection: true,
            sandbox_enabled: true,
        }
    }
}

pub type ReleasedBytes = usize;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TabStats {
    pub estimated_pss_bytes: usize,
    pub dom_nodes: usize,
    pub last_nav_ms: u32,
    pub suspended: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BackendEvent {
    TitleChanged {
        tab: TabId,
        title: String,
    },
    UrlChanged {
        tab: TabId,
        url: String,
    },
    NavigationCommitted {
        tab: TabId,
        url: String,
    },
    DownloadRequested {
        tab: TabId,
        url: String,
    },
    PermissionRequested {
        tab: TabId,
        origin: String,
        kind: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MustError {
    BackendUnavailable(String),
    NavigationRejected(String),
    UnknownTab(TabId),
    PolicyViolation(String),
}

impl fmt::Display for MustError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BackendUnavailable(s) => write!(f, "Backend unavailable: {}", s),
            Self::NavigationRejected(s) => write!(f, "Navigation rejected: {}", s),
            Self::UnknownTab(id) => write!(f, "Unknown tab {}", id.0),
            Self::PolicyViolation(s) => write!(f, "Policy violation: {}", s),
        }
    }
}

impl std::error::Error for MustError {}

/// Unified content backend contract (Must, Legacy WebKit2GTK, or headless NullBackend).
pub trait ContentBackend {
    fn id(&self) -> BackendId;
    fn navigate(&mut self, tab: TabId, req: NavRequest) -> Result<(), MustError>;
    fn input(&mut self, tab: TabId, ev: InputEvent);
    fn resize(&mut self, tab: TabId, w: u32, h: u32, scale: f32);
    fn apply_policy(&mut self, tab: TabId, policy: &TabSecurityPolicy);
    fn suspend(&mut self, tab: TabId) -> ReleasedBytes;
    fn resume(&mut self, tab: TabId) -> Result<(), MustError>;
    fn stats(&self, tab: TabId) -> TabStats;
    fn poll(&mut self) -> Vec<BackendEvent>;
}

#[derive(Debug, Clone)]
struct NullTabState {
    url: String,
    viewport: (u32, u32),
    scale: f32,
    policy: TabSecurityPolicy,
    stats: TabStats,
}

/// Deterministic headless `ContentBackend` allowing engine and router tests without GTK/WebKit.
#[derive(Debug, Default)]
pub struct NullBackend {
    tabs: HashMap<TabId, NullTabState>,
    events: Vec<BackendEvent>,
}

impl NullBackend {
    pub fn new() -> Self {
        Self::default()
    }
}

impl ContentBackend for NullBackend {
    fn id(&self) -> BackendId {
        BackendId::NullHeadless
    }

    fn navigate(&mut self, tab: TabId, req: NavRequest) -> Result<(), MustError> {
        if req.url.trim().is_empty() {
            return Err(MustError::NavigationRejected("Empty URL".to_string()));
        }
        let entry = self.tabs.entry(tab).or_insert_with(|| NullTabState {
            url: String::new(),
            viewport: (1280, 720),
            scale: 1.0,
            policy: TabSecurityPolicy::default(),
            stats: TabStats {
                estimated_pss_bytes: 24 * 1024 * 1024,
                dom_nodes: 32,
                last_nav_ms: 1,
                suspended: false,
            },
        });
        entry.url = req.url.clone();
        entry.stats.suspended = false;
        entry.stats.estimated_pss_bytes = 24 * 1024 * 1024;
        self.events.push(BackendEvent::UrlChanged {
            tab,
            url: req.url.clone(),
        });
        self.events
            .push(BackendEvent::NavigationCommitted { tab, url: req.url });
        Ok(())
    }

    fn input(&mut self, _tab: TabId, _ev: InputEvent) {}

    fn resize(&mut self, tab: TabId, w: u32, h: u32, scale: f32) {
        if let Some(st) = self.tabs.get_mut(&tab) {
            st.viewport = (w, h);
            st.scale = scale;
        }
    }

    fn apply_policy(&mut self, tab: TabId, policy: &TabSecurityPolicy) {
        if let Some(st) = self.tabs.get_mut(&tab) {
            st.policy = policy.clone();
        }
    }

    fn suspend(&mut self, tab: TabId) -> ReleasedBytes {
        if let Some(st) = self.tabs.get_mut(&tab) {
            if st.stats.suspended {
                return 0;
            }
            let prev = st.stats.estimated_pss_bytes;
            st.stats.suspended = true;
            st.stats.estimated_pss_bytes = 128 * 1024;
            return prev.saturating_sub(st.stats.estimated_pss_bytes);
        }
        0
    }

    fn resume(&mut self, tab: TabId) -> Result<(), MustError> {
        let st = self.tabs.get_mut(&tab).ok_or(MustError::UnknownTab(tab))?;
        st.stats.suspended = false;
        st.stats.estimated_pss_bytes = 24 * 1024 * 1024;
        Ok(())
    }

    fn stats(&self, tab: TabId) -> TabStats {
        self.tabs
            .get(&tab)
            .map(|s| s.stats.clone())
            .unwrap_or_default()
    }

    fn poll(&mut self) -> Vec<BackendEvent> {
        std::mem::take(&mut self.events)
    }
}
