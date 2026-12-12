//! IlPanda Must UI Engine — Adaptive Chromatic System, GTK Theme CSS & Internal Pages
//!
//! Copyright (C) 2026 d4ruerk <https://github.com/d4ruerk/IlPanda>
//! Licensed under the GNU General Public License v3.0.

use ilpanda_core::config::{
    MasterConfig, SandboxMode, SearchEngine, SidebarPosition, StartupBehavior, TabLayout,
    ThemeMode, VaultUnlockMode,
};
use ilpanda_core::downloads::{DownloadItem, DownloadKind, DownloadStatus};
use ilpanda_core::permissions::{PermissionState, PermissionType};
use ilpanda_core::workspace::WorkspaceStore;
use ilpanda_core::{version, APP_ID, AUTHOR, ENGINE_NAME, KOFI_URL, LICENSE_NAME, REPO_URL};
use must_extensions::{ExtensionSource, InstalledExtension};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

static REAL_ICON_PNG: &[u8] = include_bytes!("../../../assets/icons/ilpanda-128x128.png");

fn encode_base64(data: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 { TABLE[((n >> 6) & 63) as usize] as char } else { '=' });
        out.push(if chunk.len() > 2 { TABLE[(n & 63) as usize] as char } else { '=' });
    }
    out
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultEntryView {
    pub id: String,
    pub domain: String,
    pub username: String,
    pub password: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct RgbColor {
    pub r: u8,
    pub g: u8,
    pub b: u8,
}

impl RgbColor {
    pub fn new(r: u8, g: u8, b: u8) -> Self {
        Self { r, g, b }
    }

    pub fn from_hex(hex: &str) -> Option<Self> {
        let cleaned = hex.trim().trim_start_matches('#');
        if cleaned.len() == 6 {
            let r = u8::from_str_radix(&cleaned[0..2], 16).ok()?;
            let g = u8::from_str_radix(&cleaned[2..4], 16).ok()?;
            let b = u8::from_str_radix(&cleaned[4..6], 16).ok()?;
            Some(Self { r, g, b })
        } else if cleaned.len() == 3 {
            let r = u8::from_str_radix(&cleaned[0..1].repeat(2), 16).ok()?;
            let g = u8::from_str_radix(&cleaned[1..2].repeat(2), 16).ok()?;
            let b = u8::from_str_radix(&cleaned[2..3].repeat(2), 16).ok()?;
            Some(Self { r, g, b })
        } else {
            None
        }
    }

    pub fn to_hex(&self) -> String {
        format!("#{:02X}{:02X}{:02X}", self.r, self.g, self.b)
    }

    pub fn relative_luminance(&self) -> f64 {
        let linearize = |c: u8| -> f64 {
            let v = c as f64 / 255.0;
            if v <= 0.04045 {
                v / 12.92
            } else {
                ((v + 0.055) / 1.055).powf(2.4)
            }
        };
        0.2126 * linearize(self.r) + 0.7152 * linearize(self.g) + 0.0722 * linearize(self.b)
    }

    pub fn contrast_ratio(&self, other: &RgbColor) -> f64 {
        let l1 = self.relative_luminance();
        let l2 = other.relative_luminance();
        let lighter = l1.max(l2);
        let darker = l1.min(l2);
        (lighter + 0.05) / (darker + 0.05)
    }

    pub fn darken(&self, factor: f64) -> Self {
        let f = (1.0 - factor).clamp(0.0, 1.0);
        Self {
            r: (self.r as f64 * f).round().clamp(0.0, 255.0) as u8,
            g: (self.g as f64 * f).round().clamp(0.0, 255.0) as u8,
            b: (self.b as f64 * f).round().clamp(0.0, 255.0) as u8,
        }
    }

    pub fn lighten(&self, factor: f64) -> Self {
        let f = factor.clamp(0.0, 1.0);
        Self {
            r: (self.r as f64 + (255.0 - self.r as f64) * f).round().clamp(0.0, 255.0) as u8,
            g: (self.g as f64 + (255.0 - self.g as f64) * f).round().clamp(0.0, 255.0) as u8,
            b: (self.b as f64 + (255.0 - self.b as f64) * f).round().clamp(0.0, 255.0) as u8,
        }
    }

    pub fn blend(&self, other: &Self, t: f64) -> Self {
        let k = t.clamp(0.0, 1.0);
        Self {
            r: (self.r as f64 * (1.0 - k) + other.r as f64 * k).round().clamp(0.0, 255.0) as u8,
            g: (self.g as f64 * (1.0 - k) + other.g as f64 * k).round().clamp(0.0, 255.0) as u8,
            b: (self.b as f64 * (1.0 - k) + other.b as f64 * k).round().clamp(0.0, 255.0) as u8,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResolvedThemePalette {
    pub toolbar_bg: String,
    pub text_and_icon_color: String,
    pub contrast_ratio: f64,
    pub transition_css: String,
    pub mode_applied: String,
    pub sidebar_gradient_top: String,
    pub sidebar_gradient_bottom: String,
    pub accent_pill: String,
    pub accent_pill_text: String,
    pub card_border: String,
    pub omnibox_bg: String,
    pub tile_bg: String,
    pub muted_text: String,
    pub is_light_sidebar: bool,
}

impl ResolvedThemePalette {
    pub fn generate_gtk_css(&self) -> String {
        self.generate_gtk_css_with_radius(14)
    }

    pub fn generate_gtk_css_with_radius(&self, radius_px: u8) -> String {
        let base_rgb = RgbColor::from_hex(&self.toolbar_bg).unwrap_or(RgbColor::new(0x18, 0x1A, 0x22));
        let deep_slate = RgbColor::new(0x14, 0x15, 0x1B);
        let mid_slate = RgbColor::new(0x1B, 0x1D, 0x26);
        let soft_a = base_rgb.blend(&deep_slate, 0.78);
        let soft_b = base_rgb.blend(&mid_slate, 0.72);

        let hover_bg = if self.is_light_sidebar {
            "rgba(255, 255, 255, 0.34)"
        } else {
            "rgba(255, 255, 255, 0.09)"
        };
        let pill_border = if self.is_light_sidebar {
            "rgba(0, 0, 0, 0.10)"
        } else {
            "rgba(255, 255, 255, 0.09)"
        };
        let frame_bg = soft_a.to_hex();
        let topbar_bg = soft_a.to_hex();
        let topbar_bg_2 = soft_b.to_hex();
        let sidebar_bg = soft_a.to_hex();

        let sep_border = if self.is_light_sidebar {
            "rgba(0, 0, 0, 0.12)"
        } else {
            "rgba(255, 255, 255, 0.07)"
        };
        let address_bg = if self.is_light_sidebar {
            "rgba(255, 255, 255, 0.52)"
        } else {
            "#0D0E12"
        };

        format!(
            r#"/* IlPanda Must Browser — Damped Grain Borders, Slim Rounded Chrome & Popovers */
window, .must-window {{
    background-color: {frame_bg};
    background-image: repeating-linear-gradient(45deg, rgba(255, 255, 255, 0.014) 0px, rgba(255, 255, 255, 0.014) 1px, transparent 1px, transparent 3px), linear-gradient(135deg, {topbar_bg} 0%, {topbar_bg_2} 55%, {topbar_bg} 100%);
    color: {fg};
}}

/* Sleek Top Chrome Bar */
.must-topbar {{
    background-color: {topbar_bg};
    background-image: repeating-linear-gradient(135deg, rgba(255, 255, 255, 0.014) 0px, rgba(255, 255, 255, 0.014) 1px, transparent 1px, transparent 3px), linear-gradient(90deg, {topbar_bg} 0%, {topbar_bg_2} 50%, {topbar_bg} 100%);
    color: {fg};
    padding: 4px 8px;
    border-bottom: 1px solid {sep_border};
}}

.must-icon-btn {{
    background: transparent;
    background-image: none;
    border: 1px solid transparent;
    box-shadow: none;
    color: {fg};
    border-radius: 7px;
    padding: 4px 7px;
    min-width: 28px;
    min-height: 28px;
    font-size: 12.5px;
    font-weight: 600;
    transition: background-color 140ms ease, border-color 140ms ease;
}}
.must-icon-btn:hover {{
    background-color: {hover_bg};
}}
.must-icon-btn-active {{
    background-color: rgba(123, 140, 255, 0.18);
    border: 1px solid rgba(123, 140, 255, 0.45);
    color: {fg};
}}

/* Sleek URL Pill */
.must-url-pill {{
    background-color: {address_bg};
    background-image: none;
    color: {fg};
    border: 1px solid {pill_border};
    border-radius: 9px;
    padding: 5px 12px;
    min-height: 28px;
    font-size: 12.5px;
    box-shadow: none;
    transition: border-color 160ms ease, background-color 160ms ease;
}}
.must-url-pill:focus {{
    border-color: #7B8CFF;
}}

/* Edge hover sensor (8px strip for Auto-Hide mode) */
.must-edge-sensor {{
    background: transparent;
    border: none;
    min-width: 8px;
}}
.must-edge-pill {{
    background-color: rgba(255, 255, 255, 0.16);
    border-radius: 999px;
    min-width: 3px;
    min-height: 44px;
    transition: background-color 160ms ease;
}}
.must-edge-sensor:hover .must-edge-pill {{
    background-color: #7B8CFF;
}}

/* Sidebar (Docked when Pinned, Floating shadow when Auto-Hide) */
.must-sidebar {{
    background: {sidebar_bg};
    color: {fg};
    padding: 8px 8px 8px 8px;
    border-right: 1px solid {sep_border};
    box-shadow: 10px 0 30px rgba(0, 0, 0, 0.48);
    min-width: 248px;
}}

.must-section-header {{
    padding: 6px 4px 3px 6px;
}}
.must-section-label {{
    color: {muted};
    font-size: 11px;
    font-weight: 700;
    letter-spacing: 0.4px;
}}
.must-section-add-btn {{
    background: transparent;
    background-image: none;
    border: none;
    box-shadow: none;
    color: {muted};
    border-radius: 6px;
    padding: 2px 5px;
    min-width: 22px;
    min-height: 22px;
}}
.must-section-add-btn:hover {{
    background-color: {hover_bg};
    color: {fg};
}}

/* Navigation, Workspaces, Folders & Bookmarks inside Sidebar */
.must-nav-btn {{
    background: transparent;
    background-image: none;
    border: none;
    box-shadow: none;
    color: {fg};
    border-radius: 7px;
    padding: 4px 7px;
    min-width: 26px;
    min-height: 26px;
    font-size: 12.5px;
    font-weight: 500;
    transition: background-color 140ms ease, color 140ms ease;
}}
.must-nav-btn:hover {{
    background-color: {hover_bg};
}}
.must-nav-btn-pinned {{
    background-color: rgba(123, 140, 255, 0.18);
    border: 1px solid rgba(123, 140, 255, 0.45);
}}

.must-ws-btn, .must-folder-btn, .must-bm-btn {{
    background: transparent;
    background-image: none;
    border: none;
    box-shadow: none;
    color: {fg};
    border-radius: 7px;
    padding: 5px 8px;
    font-size: 12px;
    font-weight: 500;
}}
.must-ws-btn:hover, .must-folder-btn:hover, .must-bm-btn:hover {{
    background-color: {hover_bg};
}}
.must-ws-active {{
    background-color: rgba(123, 140, 255, 0.16);
    color: #E0E7FF;
    border-left: 2px solid #7B8CFF;
    font-weight: 700;
}}
.must-bm-btn {{
    color: {muted};
    padding: 4px 8px 4px 18px;
}}
.must-bm-btn:hover {{
    color: {fg};
}}

/* Active & Inactive Tab rows */
.must-tab-active {{
    background-color: #25262E;
    background-image: none;
    color: #FFFFFF;
    border: 1px solid rgba(255, 255, 255, 0.08);
    border-radius: 8px;
    padding: 6px 9px;
    font-size: 12.5px;
    font-weight: 600;
    box-shadow: none;
    transition: background-color 140ms ease;
}}
.must-tab-inactive {{
    background: transparent;
    background-image: none;
    color: {muted};
    border: 1px solid transparent;
    border-radius: 8px;
    padding: 5px 9px;
    font-size: 12.5px;
    font-weight: 500;
    box-shadow: none;
    transition: background-color 140ms ease, color 140ms ease;
}}
.must-tab-inactive:hover {{
    background-color: {hover_bg};
    color: {fg};
}}
.must-tab-close {{
    background: transparent;
    background-image: none;
    color: {muted};
    border: none;
    border-radius: 6px;
    padding: 2px 6px;
    font-size: 11.5px;
    box-shadow: none;
}}
.must-tab-close:hover {{
    background-color: rgba(239, 68, 68, 0.24);
    color: #f87171;
}}

.must-new-tab-btn {{
    background: transparent;
    background-image: none;
    color: {muted};
    border: none;
    border-radius: 8px;
    padding: 5px 8px;
    font-size: 12.5px;
    font-weight: 600;
    box-shadow: none;
}}
.must-new-tab-btn:hover {{
    background-color: {hover_bg};
    color: {fg};
}}

/* Profile Footer (Persistent + Temporary indicator) */
.must-profile-footer {{
    padding-top: 6px;
    border-top: 1px solid {sep_border};
}}
.must-profile-btn {{
    background-color: rgba(255, 255, 255, 0.05);
    background-image: none;
    color: {fg};
    border: 1px solid {sep_border};
    border-radius: 8px;
    padding: 5px 9px;
    font-size: 12px;
    font-weight: 600;
}}
.must-profile-btn:hover {{
    background-color: {hover_bg};
    border-color: rgba(255, 255, 255, 0.20);
}}
.must-profile-temp-badge {{
    background-color: rgba(245, 158, 11, 0.16);
    border: 1px solid rgba(245, 158, 11, 0.45);
    color: #FCD34D;
}}

/* Foto 4 Floating Top-Right Advanced Menu Popover */
.must-popover {{
    background-color: #1C1C22;
    color: #F3F4F6;
    border: 1px solid rgba(255, 255, 255, 0.12);
    border-radius: 12px;
    padding: 6px;
    box-shadow: 0 18px 46px rgba(0, 0, 0, 0.65);
}}
.must-menu-item {{
    background: transparent;
    background-image: none;
    border: none;
    box-shadow: none;
    color: #E5E7EB;
    border-radius: 7px;
    padding: 7px 10px;
    font-size: 12.5px;
    font-weight: 500;
}}
.must-menu-item:hover {{
    background-color: rgba(255, 255, 255, 0.09);
    color: #FFFFFF;
}}
.must-menu-shortcut {{
    color: #8E929F;
    font-size: 11px;
}}
.must-menu-sep {{
    background-color: rgba(255, 255, 255, 0.09);
    min-height: 1px;
    margin: 4px 6px;
}}
.must-seg-group {{
    background-color: #111216;
    border: 1px solid rgba(255, 255, 255, 0.08);
    border-radius: 7px;
    padding: 2px;
}}
.must-seg-btn {{
    background: transparent;
    background-image: none;
    border: none;
    box-shadow: none;
    color: #9CA3AF;
    border-radius: 5px;
    padding: 3px 8px;
    font-size: 11px;
    font-weight: 600;
}}
.must-seg-btn:hover {{
    color: #FFFFFF;
}}
.must-seg-active {{
    background-color: #7B8CFF;
    color: #FFFFFF;
}}
.must-zoom-label {{
    color: #E5E7EB;
    font-size: 12px;
    font-weight: 600;
    padding: 0 6px;
}}

/* Cohesive Soft Rounded Viewport Frame (Foto 2) */
.must-viewport-frame {{
    background-color: #111216;
    border-radius: {radius}px;
    border: 1px solid rgba(255, 255, 255, 0.07);
    margin: 3px 4px 4px 4px;
    box-shadow: none;
}}
.must-welcome-mode {{
    border-radius: 0px;
    border: none;
    margin: 0px;
}}
"#,
            frame_bg = frame_bg,
            topbar_bg = topbar_bg,
            topbar_bg_2 = topbar_bg_2,
            sidebar_bg = sidebar_bg,
            address_bg = address_bg,
            fg = self.text_and_icon_color,
            muted = self.muted_text,
            hover_bg = hover_bg,
            pill_border = pill_border,
            sep_border = sep_border,
            radius = radius_px,
        )
    }
}

pub struct AdaptiveChromaticEngine;

impl AdaptiveChromaticEngine {
    pub const WHITE: RgbColor = RgbColor { r: 255, g: 255, b: 255 };
    pub const DARK_CHARCOAL: RgbColor = RgbColor { r: 18, g: 18, b: 20 };

    pub fn extract_site_color(
        meta_theme_color: Option<&str>,
        dom_header_bg: Option<&str>,
        favicon_hex: Option<&str>,
    ) -> RgbColor {
        if let Some(c) = meta_theme_color.and_then(RgbColor::from_hex) {
            return c;
        }
        if let Some(c) = dom_header_bg.and_then(RgbColor::from_hex) {
            return c;
        }
        if let Some(c) = favicon_hex.and_then(RgbColor::from_hex) {
            return c;
        }
        RgbColor::new(0x1B, 0x1D, 0x24)
    }

    pub fn extract_site_color_from_url(url: &str) -> RgbColor {
        let lower = url.to_lowercase();
        if lower.starts_with("panda://") || lower.starts_with("about:") {
            return RgbColor::new(0x1B, 0x1D, 0x24);
        }
        if let Ok(parsed) = url::Url::parse(url) {
            if let Some(host) = parsed.host_str() {
                let h = host.trim_start_matches("www.");
                if h == "duckduckgo.com" {
                    return RgbColor::new(0xDE, 0x58, 0x33);
                } else if h == "google.com" || h.ends_with(".google.com") {
                    return RgbColor::new(0x2B, 0x4C, 0x7E);
                } else if h == "github.com" {
                    return RgbColor::new(0x21, 0x26, 0x2D);
                } else if h == "wikipedia.org" || h.ends_with(".wikipedia.org") {
                    return RgbColor::new(0x2F, 0x55, 0x97);
                } else if h == "youtube.com" {
                    return RgbColor::new(0x88, 0x18, 0x18);
                } else if h == "ko-fi.com" {
                    return RgbColor::new(0xE0, 0x4F, 0x50);
                }

                let mut hash: u32 = 5381;
                for b in h.bytes() {
                    hash = ((hash << 5).wrapping_add(hash)).wrapping_add(b as u32);
                }
                let hue = (hash % 360) as f64;
                return Self::hsl_to_rgb(hue, 0.36, 0.22);
            }
        }
        RgbColor::new(0x1B, 0x1D, 0x24)
    }

    fn hsl_to_rgb(h: f64, s: f64, l: f64) -> RgbColor {
        let c = (1.0 - (2.0 * l - 1.0).abs()) * s;
        let x = c * (1.0 - ((h / 60.0) % 2.0 - 1.0).abs());
        let m = l - c / 2.0;
        let (r1, g1, b1) = if h < 60.0 {
            (c, x, 0.0)
        } else if h < 120.0 {
            (x, c, 0.0)
        } else if h < 180.0 {
            (0.0, c, x)
        } else if h < 240.0 {
            (0.0, x, c)
        } else if h < 300.0 {
            (x, 0.0, c)
        } else {
            (c, 0.0, x)
        };
        RgbColor::new(
            ((r1 + m) * 255.0).round().clamp(0.0, 255.0) as u8,
            ((g1 + m) * 255.0).round().clamp(0.0, 255.0) as u8,
            ((b1 + m) * 255.0).round().clamp(0.0, 255.0) as u8,
        )
    }

    /// Resolves theme palette strictly satisfying WCAG AA (>= 4.5:1)
    pub fn resolve_theme(theme_mode: &ThemeMode, extracted_color: RgbColor) -> ResolvedThemePalette {
        let (raw_bg, mode_applied) = match theme_mode {
            ThemeMode::MustSlate => (RgbColor::new(0x1B, 0x1D, 0x24), "Must Slate".to_string()),
            ThemeMode::MustCoral => (RgbColor::new(0xF5, 0x8A, 0x8E), "Must Coral".to_string()),
            ThemeMode::Adaptive => (extracted_color, "Adaptive".to_string()),
            ThemeMode::StaticPandaDark => (RgbColor::new(0x1E, 0x1E, 0x24), "Panda Dark".to_string()),
            ThemeMode::StaticBambooGreen => (RgbColor::new(0x2D, 0x5A, 0x27), "Bamboo Green".to_string()),
            ThemeMode::StaticPureBlackOled => (RgbColor::new(0x00, 0x00, 0x00), "Pure Black OLED".to_string()),
            ThemeMode::StaticCustom(hex) => {
                let color = RgbColor::from_hex(hex).unwrap_or(RgbColor::new(0x1B, 0x1D, 0x24));
                (color, format!("Custom ({})", hex))
            }
        };

        let contrast_with_white = raw_bg.contrast_ratio(&Self::WHITE);
        let contrast_with_dark = raw_bg.contrast_ratio(&Self::DARK_CHARCOAL);

        let (chosen_text_color, initial_contrast, text_is_white) = if contrast_with_white >= contrast_with_dark {
            (Self::WHITE, contrast_with_white, true)
        } else {
            (Self::DARK_CHARCOAL, contrast_with_dark, false)
        };

        let (adjusted_bg, final_contrast) = if initial_contrast < 4.5 {
            let mut adjusted = raw_bg;
            for _ in 0..10 {
                adjusted = if text_is_white {
                    adjusted.darken(0.15)
                } else {
                    adjusted.lighten(0.15)
                };
                if adjusted.contrast_ratio(&chosen_text_color) >= 4.5 {
                    break;
                }
            }
            let c = adjusted.contrast_ratio(&chosen_text_color);
            (adjusted, c)
        } else {
            (raw_bg, initial_contrast)
        };

        let is_light_sidebar = !text_is_white;
        let grad_top = adjusted_bg.to_hex();
        let grad_bottom = if is_light_sidebar {
            adjusted_bg.darken(0.06).to_hex()
        } else {
            adjusted_bg.darken(0.18).to_hex()
        };
        let card_border = if is_light_sidebar {
            "rgba(0, 0, 0, 0.14)".to_string()
        } else {
            "rgba(255, 255, 255, 0.09)".to_string()
        };

        let (accent_pill, accent_pill_text, omnibox_bg, tile_bg, muted_text) = if is_light_sidebar {
            (
                "#FFFFFF".to_string(),
                "#18181B".to_string(),
                "rgba(255, 255, 255, 0.45)".to_string(),
                "rgba(255, 255, 255, 0.36)".to_string(),
                "rgba(18, 18, 20, 0.72)".to_string(),
            )
        } else {
            (
                "#2E313B".to_string(),
                "#FFFFFF".to_string(),
                "rgba(255, 255, 255, 0.07)".to_string(),
                "rgba(255, 255, 255, 0.06)".to_string(),
                "#9CA3AF".to_string(),
            )
        };

        ResolvedThemePalette {
            toolbar_bg: adjusted_bg.to_hex(),
            text_and_icon_color: chosen_text_color.to_hex(),
            contrast_ratio: final_contrast,
            transition_css: "transition: background-color 180ms ease-out, color 180ms ease-out;".to_string(),
            mode_applied,
            sidebar_gradient_top: grad_top,
            sidebar_gradient_bottom: grad_bottom,
            accent_pill,
            accent_pill_text,
            card_border,
            omnibox_bg,
            tile_bg,
            muted_text,
            is_light_sidebar,
        }
    }
}

/// Internal `panda://` Pages Renderer
pub struct InternalPagesRenderer;

impl InternalPagesRenderer {
    pub fn render_page(uri: &str) -> String {
        let cfg = MasterConfig::default();
        Self::render_page_with_context(uri, &cfg, &[], 0)
    }

    pub fn render_page_with_context(
        uri: &str,
        config: &MasterConfig,
        extensions: &[InstalledExtension],
        active_containers: usize,
    ) -> String {
        Self::render_full_context(uri, config, extensions, active_containers, &HashMap::new(), false, &[])
    }

    pub fn render_full_context(
        uri: &str,
        config: &MasterConfig,
        extensions: &[InstalledExtension],
        active_containers: usize,
        permissions_map: &HashMap<String, HashMap<PermissionType, PermissionState>>,
        vault_unlocked: bool,
        vault_entries: &[VaultEntryView],
    ) -> String {
        let default_ws = WorkspaceStore::default_store();
        Self::render_full_context_with_workspace(
            uri,
            config,
            extensions,
            active_containers,
            permissions_map,
            vault_unlocked,
            vault_entries,
            &default_ws,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn render_full_context_with_workspace(
        uri: &str,
        config: &MasterConfig,
        extensions: &[InstalledExtension],
        active_containers: usize,
        permissions_map: &HashMap<String, HashMap<PermissionType, PermissionState>>,
        vault_unlocked: bool,
        vault_entries: &[VaultEntryView],
        workspace: &WorkspaceStore,
    ) -> String {
        Self::render_full_context_full(
            uri,
            config,
            extensions,
            active_containers,
            permissions_map,
            vault_unlocked,
            vault_entries,
            workspace,
            &[],
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn render_full_context_full(
        uri: &str,
        config: &MasterConfig,
        extensions: &[InstalledExtension],
        active_containers: usize,
        permissions_map: &HashMap<String, HashMap<PermissionType, PermissionState>>,
        vault_unlocked: bool,
        vault_entries: &[VaultEntryView],
        workspace: &WorkspaceStore,
        downloads: &[DownloadItem],
    ) -> String {
        let (path, query) = match uri.trim_start_matches("panda://").split_once('?') {
            Some((p, q)) => (p, q),
            None => (uri.trim_start_matches("panda://"), ""),
        };
        let active_tab = query
            .split('&')
            .find_map(|pair| pair.strip_prefix("tab="))
            .unwrap_or("generale");

        match path {
            "welcome" => Self::render_welcome(config, workspace),
            "newtab" | "" => Self::render_newtab(config, workspace, extensions.len()),
            "settings" => Self::render_settings(config, extensions, workspace, active_tab),
            "profiles" => Self::render_profiles(config, workspace),
            "downloads" => Self::render_downloads(config, downloads),
            "extensions" => Self::render_extensions(config, extensions),
            "about" => Self::render_about(config, active_containers),
            "shield" | "security" => Self::render_security(config, active_containers),
            "permissions" => Self::render_permissions_with_data(config, extensions, permissions_map, workspace),
            "vault" => Self::render_vault_with_data(config, vault_unlocked, vault_entries),
            _ => Self::render_newtab(config, workspace, extensions.len()),
        }
    }

    pub fn render_must_browser_shell(
        tab_layout: &TabLayout,
        active_title: &str,
        active_url: &str,
        theme: &ResolvedThemePalette,
    ) -> String {
        let layout_class = match tab_layout {
            TabLayout::Vertical => "must-vertical-layout",
            TabLayout::Horizontal => "must-horizontal-layout",
        };
        format!(
            r#"<!DOCTYPE html>
<html lang="it">
<head><meta charset="UTF-8"><title>{title} - IlPanda</title></head>
<body class="{layout_class}" style="background:{bg};color:{fg};">
  <aside class="must-sidebar">
    <div class="must-url-pill">{url}</div>
  </aside>
  <main class="must-viewport-frame">{title}</main>
</body>
</html>"#,
            title = escape_html(active_title),
            url = escape_html(active_url),
            layout_class = layout_class,
            bg = theme.toolbar_bg,
            fg = theme.text_and_icon_color,
        )
    }

    fn base_styles(config: &MasterConfig) -> String {
        let (bg, card, input_bg, border, text, muted, accent) = match config.appearance.theme_mode {
            ThemeMode::MustCoral => ("#fdf5f6", "#ffffff", "#f5e9eb", "#ecd5d8", "#18181b", "#6b7280", "#e11d48"),
            ThemeMode::StaticPureBlackOled => ("#000000", "#0b0b0e", "#141419", "#202028", "#f4f4f5", "#9ca3af", "#10b981"),
            ThemeMode::StaticBambooGreen => ("#0e1713", "#15221c", "#1b2c24", "#243a30", "#ecfdf5", "#9ca3af", "#22c55e"),
            _ => ("#111216", "#191b22", "#22252f", "#2a2e3b", "#f3f4f6", "#9ca3af", "#10b981"),
        };
        let is_light = matches!(config.appearance.theme_mode, ThemeMode::MustCoral);
        let chevron_stroke = if is_light { "%2318181b" } else { "%23e5e7eb" };

        format!(
            r##"<style>
  :root {{
    --bg: {bg}; --card: {card}; --input-bg: {input_bg}; --border: {border};
    --text: {text}; --muted: {muted}; --accent: {accent};
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0; font-family: 'Inter', system-ui, -apple-system, 'Segoe UI', Roboto, sans-serif;
    background: var(--bg); color: var(--text);
    font-size: {font}px; line-height: 1.55;
    -webkit-font-smoothing: antialiased;
  }}
  a {{ color: var(--accent); text-decoration: none; }}
  @keyframes fadeSlideUp {{
    from {{ opacity: 0; transform: translateY(8px); }}
    to {{ opacity: 1; transform: translateY(0); }}
  }}
  .container {{ max-width: 960px; margin: 0 auto; padding: 34px 28px; animation: fadeSlideUp 240ms cubic-bezier(0.16, 1, 0.3, 1); }}
  .card {{
    background: var(--card); border: 1px solid var(--border);
    border-radius: 14px; padding: 20px 22px; margin-bottom: 16px;
    transition: border-color 180ms ease;
  }}
  .row {{
    display: flex; align-items: center; justify-content: space-between;
    gap: 18px; padding: 13px 0; border-bottom: 1px solid var(--border);
  }}
  .row:last-child {{ border-bottom: none; padding-bottom: 0; }}
  .row:first-child {{ padding-top: 0; }}
  .label {{ font-weight: 600; font-size: 0.96em; }}
  .desc {{ font-size: 0.85em; color: var(--muted); margin-top: 2px; }}

  /* Buttons */
  .btn {{
    display: inline-flex; align-items: center; gap: 7px;
    padding: 8px 15px; border-radius: 9px; border: 1px solid var(--border);
    background: var(--input-bg); color: var(--text); font-weight: 600; font-size: 0.87em;
    cursor: pointer; text-decoration: none;
    transition: transform 140ms ease, border-color 150ms ease, background-color 150ms ease;
  }}
  .btn:hover {{ border-color: var(--accent); transform: translateY(-1px); }}
  .btn:active {{ transform: translateY(0); }}
  .btn-primary {{ background: var(--accent); color: #ffffff; border-color: var(--accent); }}
  .btn-danger {{ background: rgba(239,68,68,0.14); color: #f87171; border-color: rgba(239,68,68,0.35); }}

  .pill {{
    display: inline-flex; align-items: center; gap: 6px;
    padding: 3px 10px; border-radius: 999px;
    font-size: 0.77em; font-weight: 700; letter-spacing: 0.01em;
    background: rgba(16,185,129,0.14); color: var(--accent);
  }}

  /* Custom Dark/Theme-Matched Select (overrides WebKitGTK native white box) */
  select {{
    -webkit-appearance: none;
    appearance: none;
    background-color: var(--input-bg);
    background-image: url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='14' height='14' viewBox='0 0 24 24' fill='none' stroke='{chevron}' stroke-width='2.2' stroke-linecap='round' stroke-linejoin='round'%3E%3Cpolyline points='6 9 12 15 18 9'%3E%3C/polyline%3E%3C/svg%3E");
    background-repeat: no-repeat;
    background-position: right 11px center;
    color: var(--text);
    border: 1px solid var(--border);
    border-radius: 9px;
    padding: 8px 34px 8px 12px;
    font-size: 0.88em;
    font-weight: 500;
    cursor: pointer;
    outline: none;
    min-width: 210px;
    transition: border-color 160ms ease, box-shadow 160ms ease;
  }}
  select:hover {{ border-color: var(--accent); }}
  select:focus {{ border-color: var(--accent); box-shadow: 0 0 0 3px rgba(16,185,129,0.18); }}
  select option {{ background-color: var(--card); color: var(--text); }}

  input[type="text"], input[type="number"], input[type="password"] {{
    background: var(--input-bg); color: var(--text); border: 1px solid var(--border);
    border-radius: 9px; padding: 8px 12px; font-size: 0.88em; outline: none;
    transition: border-color 160ms ease, box-shadow 160ms ease;
  }}
  input[type="text"]:focus, input[type="number"]:focus, input[type="password"]:focus {{
    border-color: var(--accent); box-shadow: 0 0 0 3px rgba(16,185,129,0.18);
  }}
  input[type="color"] {{
    -webkit-appearance: none; appearance: none;
    width: 44px; height: 32px; border: 1px solid var(--border);
    border-radius: 8px; padding: 2px; background: var(--input-bg); cursor: pointer;
  }}

  /* Animated Pill Toggle Switch */
  .switch {{ position: relative; display: inline-block; width: 44px; height: 24px; flex-shrink: 0; }}
  .switch input {{ opacity: 0; width: 0; height: 0; }}
  .slider {{
    position: absolute; cursor: pointer; inset: 0;
    background-color: var(--input-bg); border: 1px solid var(--border);
    border-radius: 999px; transition: background-color 200ms ease, border-color 200ms ease;
  }}
  .slider::before {{
    position: absolute; content: ""; height: 18px; width: 18px; left: 2px; top: 2px;
    background-color: #d1d5db; border-radius: 50%;
    transition: transform 220ms cubic-bezier(0.2, 0.9, 0.3, 1), background-color 200ms ease;
  }}
  .switch input:checked + .slider {{
    background-color: var(--accent); border-color: var(--accent);
  }}
  .switch input:checked + .slider::before {{
    transform: translateX(20px); background-color: #ffffff;
  }}

  .kofi-btn {{
    display: inline-flex; align-items: center; gap: 8px;
    background: #ff5e5b; color: #fff; font-weight: 700;
    padding: 9px 16px; border-radius: 10px;
    transition: transform 140ms ease, opacity 140ms ease;
  }}
  .kofi-btn:hover {{ transform: translateY(-1px); opacity: 0.94; }}
</style>"##,
            bg = bg,
            card = card,
            input_bg = input_bg,
            border = border,
            text = text,
            muted = muted,
            accent = accent,
            chevron = chevron_stroke,
            font = config.appearance.font_size_px,
        )
    }

    fn browser_icon_data_uri() -> String {
        format!("data:image/png;base64,{}", encode_base64(REAL_ICON_PNG))
    }

    fn svg_icon(name: &str) -> &'static str {
        match name {
            "home" => r#"<svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><path d="M3 10.5L12 3l9 7.5"/><path d="M5 9.5V20a1 1 0 0 0 1 1h4.5v-6h3v6H18a1 1 0 0 0 1-1V9.5"/></svg>"#,
            "palette" => r#"<svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><circle cx="13.5" cy="6.5" r=".75" fill="currentColor"/><circle cx="17.5" cy="10.5" r=".75" fill="currentColor"/><circle cx="8.5" cy="7.5" r=".75" fill="currentColor"/><circle cx="6.5" cy="12.5" r=".75" fill="currentColor"/><path d="M12 2C6.5 2 2 6.5 2 12s4.5 10 10 10c.93 0 1.65-.75 1.65-1.69 0-.44-.18-.84-.44-1.13a1.64 1.64 0 0 1 1.23-2.78h2c3.05 0 5.56-2.5 5.56-5.55C22 6.01 17.46 2 12 2z"/></svg>"#,
            "search" => r#"<svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><circle cx="11" cy="11" r="7.5"/><line x1="20.5" y1="20.5" x2="16.3" y2="16.3"/></svg>"#,
            "shield" => r#"<svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="m9 12 2 2 4-4"/></svg>"#,
            "bolt" => r#"<svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2"/></svg>"#,
            "puzzle" => r#"<svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><path d="M19.44 7.85c-.05.32.06.65.29.88l1.57 1.57a2.4 2.4 0 0 1 0 3.4l-1.61 1.61a.98.98 0 0 1-.84.28c-.47-.07-.8-.48-.97-.93a2.5 2.5 0 1 0-3.21 3.21c.45.17.85.5.93.97a.98.98 0 0 1-.28.84l-1.61 1.61a2.4 2.4 0 0 1-3.41 0l-1.57-1.57c-.23-.23-.55-.34-.88-.29-.49.07-.84.5-1.02.97a2.5 2.5 0 1 1-3.24-3.24c.46-.18.89-.53.97-1.02.05-.32-.06-.65-.29-.88L2.7 13.7a2.4 2.4 0 0 1 0-3.4l1.53-1.53c.24-.24.58-.35.92-.3.51.08.88.53 1.07 1.01a2.5 2.5 0 1 0 3.26-3.26c-.48-.2-.93-.56-1.01-1.07-.05-.34.06-.68.3-.92L10.3 2.7a2.4 2.4 0 0 1 3.4 0l1.57 1.57c.23.23.56.34.88.29.49-.07.84-.5 1.02-.97a2.5 2.5 0 1 1 3.24 3.24c-.46.18-.89.53-.97 1.02Z"/></svg>"#,
            "info" => r#"<svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9.5"/><line x1="12" y1="16" x2="12" y2="11.5"/><circle cx="12" cy="8" r="0.7" fill="currentColor"/></svg>"#,
            "lock" => r#"<svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><rect x="4" y="11" width="16" height="10" rx="2.5"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/></svg>"#,
            "sliders" => r#"<svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><line x1="4" y1="21" x2="4" y2="14"/><line x1="4" y1="10" x2="4" y2="3"/><line x1="12" y1="21" x2="12" y2="12"/><line x1="12" y1="8" x2="12" y2="3"/><line x1="20" y1="21" x2="20" y2="16"/><line x1="20" y1="12" x2="20" y2="3"/><line x1="1.5" y1="14" x2="6.5" y2="14"/><line x1="9.5" y1="8" x2="14.5" y2="8"/><line x1="17.5" y1="16" x2="22.5" y2="16"/></svg>"#,
            "user" => r#"<svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><path d="M19.5 21v-1.5a4.5 4.5 0 0 0-4.5-4.5H9a4.5 4.5 0 0 0-4.5 4.5V21"/><circle cx="12" cy="7" r="4"/></svg>"#,
            "globe" => r#"<svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9.5"/><line x1="2.5" y1="12" x2="21.5" y2="12"/><path d="M12 2.5a14.5 14.5 0 0 1 3.8 9.5 14.5 14.5 0 0 1-3.8 9.5A14.5 14.5 0 0 1 8.2 12 14.5 14.5 0 0 1 12 2.5z"/></svg>"#,
            "rocket" => r#"<svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><path d="M4.5 16.5c-1.5 1.26-2 5-2 5s3.74-.5 5-2c.71-.84.7-2.13-.09-2.91a2.18 2.18 0 0 0-2.91-.09z"/><path d="m12 15-3-3a22 22 0 0 1 2-3.95A12.88 12.88 0 0 1 22 2c0 2.72-.78 7.5-6 11a22.35 22.35 0 0 1-4 2z"/><path d="M9 12H4s.55-3.03 2-4c1.62-1.08 5 0 5 0"/><path d="M12 15v5s3.03-.55 4-2c1.08-1.62 0-5 0-5"/></svg>"#,
            "gear" => r#"<svg width="19" height="19" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z"/></svg>"#,
            "download" => r#"<svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/></svg>"#,
            "plus" => r#"<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="12" y1="5" x2="12" y2="19"/><line x1="5" y1="12" x2="19" y2="12"/></svg>"#,
            "chevron" => r#"<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round"><polyline points="9 18 15 12 9 6"/></svg>"#,
            _ => "",
        }
    }

    fn toggle_switch(checked: bool, onchange_js: &str) -> String {
        let chk = if checked { "checked" } else { "" };
        format!(
            r#"<label class="switch"><input type="checkbox" {chk} onchange="{js}"><span class="slider"></span></label>"#,
            chk = chk,
            js = onchange_js,
        )
    }

    fn render_newtab(config: &MasterConfig, workspace: &WorkspaceStore, _ext_count: usize) -> String {
        // Curated catalog of royalty-free scenic nature photographs (CC0 / Free License),
        // rotated pseudo-randomly once every calendar day.
        struct DailyPhoto {
            url: &'static str,
            credit: &'static str,
        }
        const PHOTOS: &[DailyPhoto] = &[
            DailyPhoto {
                url: "https://images.unsplash.com/photo-1511497584788-876760111969?auto=format&fit=crop&w=1920&q=82",
                credit: "Sergei Akulich",
            },
            DailyPhoto {
                url: "https://images.unsplash.com/photo-1448375240586-882707db888b?auto=format&fit=crop&w=1920&q=82",
                credit: "Sebastian Unrau",
            },
            DailyPhoto {
                url: "https://images.unsplash.com/photo-1470071459604-3b5ec3a7fe05?auto=format&fit=crop&w=1920&q=82",
                credit: "Lukasz Szmigiel",
            },
            DailyPhoto {
                url: "https://images.unsplash.com/photo-1506744038136-46273834b3fb?auto=format&fit=crop&w=1920&q=82",
                credit: "Bailey Zindel",
            },
            DailyPhoto {
                url: "https://images.unsplash.com/photo-1464822759023-fed622ff2c3b?auto=format&fit=crop&w=1920&q=82",
                credit: "Kalen Emsley",
            },
            DailyPhoto {
                url: "https://images.unsplash.com/photo-1501854140801-50d01698950b?auto=format&fit=crop&w=1920&q=82",
                credit: "Qingbao Meng",
            },
            DailyPhoto {
                url: "https://images.unsplash.com/photo-1441974231531-c6227db76b6e?auto=format&fit=crop&w=1920&q=82",
                credit: "Filip Zrnzevic",
            },
            DailyPhoto {
                url: "https://images.unsplash.com/photo-1519681393784-d120267933ba?auto=format&fit=crop&w=1920&q=82",
                credit: "Benjamin Voros",
            },
            DailyPhoto {
                url: "https://images.unsplash.com/photo-1472214103451-9374bd1c798e?auto=format&fit=crop&w=1920&q=82",
                credit: "Robert Lukeman",
            },
            DailyPhoto {
                url: "https://images.unsplash.com/photo-1433086966358-54859d0ed716?auto=format&fit=crop&w=1920&q=82",
                credit: "Blake Verdoorn",
            },
            DailyPhoto {
                url: "https://images.unsplash.com/photo-1500534314209-a25ddb2bd429?auto=format&fit=crop&w=1920&q=82",
                credit: "Paul Gilmore",
            },
            DailyPhoto {
                url: "https://images.unsplash.com/photo-1469474968028-56623f02e42e?auto=format&fit=crop&w=1920&q=82",
                credit: "David Marcu",
            },
        ];

        let unix_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let day_index = unix_secs / 86_400;
        let pseudo_rand = day_index
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407)
            >> 32;
        let photo = &PHOTOS[(pseudo_rand as usize) % PHOTOS.len()];

        // Top shortcuts from user's pinned shortcuts + real visited sites only (zero pre-configured URLs)
        let mut tiles_html = String::new();
        let mut shown_urls: Vec<String> = Vec::new();
        let tile_colors = [
            "#EF4444", "#3B82F6", "#10B981", "#22C55E", "#F59E0B", "#8B5CF6", "#06B6D4", "#EC4899",
        ];

        if let Some(prof) = workspace.active_profile() {
            for (idx, sc) in prof.pinned_shortcuts.iter().take(8).enumerate() {
                shown_urls.push(sc.url.clone());
                let initial = sc.title.chars().next().unwrap_or('S').to_uppercase().to_string();
                let color = tile_colors[idx % tile_colors.len()];
                tiles_html.push_str(&format!(
                    r##"<a class="nt-tile" href="{url}" title="{title}">
  <button class="nt-del" title="Rimuovi scorciatoia" onclick="event.preventDefault();event.stopPropagation();location.href='panda://action/shortcut-remove?id={id}';">&times;</button>
  <div class="nt-icon" style="--badge:{color};"><span>{initial}</span></div>
  <div class="nt-label">{title}</div>
</a>"##,
                    url = escape_html(&sc.url),
                    title = escape_html(&sc.title),
                    id = url_encode(&sc.id),
                    color = color,
                    initial = escape_html(&initial),
                ));
            }
            for (idx, vs) in prof.visited_sites.iter().enumerate() {
                if shown_urls.len() >= 8 {
                    break;
                }
                if shown_urls.iter().any(|u| u.starts_with(&vs.origin)) {
                    continue;
                }
                shown_urls.push(vs.origin.clone());
                let host = vs
                    .origin
                    .trim_start_matches("https://")
                    .trim_start_matches("http://")
                    .trim_start_matches("www.");
                let label = host.split('.').next().unwrap_or(host);
                let cap_label = {
                    let mut chars = label.chars();
                    match chars.next() {
                        Some(c) => format!("{}{}", c.to_uppercase(), chars.as_str()),
                        None => host.to_string(),
                    }
                };
                let initial = cap_label.chars().next().unwrap_or('W').to_string();
                let color = tile_colors[(idx + 3) % tile_colors.len()];
                tiles_html.push_str(&format!(
                    r##"<a class="nt-tile" href="{url}" title="{host}">
  <div class="nt-icon" style="--badge:{color};"><span>{initial}</span></div>
  <div class="nt-label">{label}</div>
</a>"##,
                    url = escape_html(&vs.origin),
                    host = escape_html(host),
                    color = color,
                    initial = escape_html(&initial),
                    label = escape_html(&cap_label),
                ));
            }
        }

        let (blocked_count, bw_label, time_label) = match workspace.active_profile() {
            Some(prof) => {
                let b = prof.stats.ads_trackers_blocked;
                let bytes = prof.stats.bandwidth_saved_bytes;
                let bw = if bytes >= 1_073_741_824 {
                    format!("{:.2} <small>GB</small>", bytes as f64 / 1_073_741_824.0)
                } else if bytes >= 1_048_576 {
                    format!("{:.1} <small>MB</small>", bytes as f64 / 1_048_576.0)
                } else {
                    format!("{} <small>KB</small>", bytes / 1024)
                };
                let mins = prof.stats.time_saved_secs / 60;
                let tm = if mins > 0 {
                    format!("{} <small>Minuti</small>", mins)
                } else {
                    format!("{} <small>Sec</small>", prof.stats.time_saved_secs)
                };
                (b.to_string(), bw, tm)
            }
            None => (
                "0".to_string(),
                "0 <small>MB</small>".to_string(),
                "0 <small>Minuti</small>".to_string(),
            ),
        };

        format!(
            r##"<!DOCTYPE html>
<html lang="it">
<head>
  <meta charset="UTF-8">
  <title>Nuova Scheda — IlPanda</title>
  {styles}
  <style>
    body {{
      margin: 0; height: 100vh; overflow: hidden;
      background-color: #0d1613;
      background-image:
        linear-gradient(180deg, rgba(8,12,11,0.52) 0%, rgba(8,12,11,0.14) 36%, rgba(8,12,11,0.18) 68%, rgba(8,12,11,0.68) 100%),
        url('{photo_url}'),
        radial-gradient(ellipse at 50% 42%, rgba(214, 152, 78, 0.42) 0%, rgba(28, 60, 44, 0.78) 46%, #0b1310 100%);
      background-size: cover;
      background-position: center;
      color: #FFFFFF;
      display: flex; flex-direction: column; justify-content: space-between;
      user-select: none;
    }}
    .nt-top {{
      display: grid; grid-template-columns: 190px 1fr 190px; align-items: start;
      padding: 20px 26px; gap: 16px;
    }}
    .nt-clock {{
      font-size: 46px; font-weight: 300; letter-spacing: -0.02em; line-height: 1;
      text-shadow: 0 2px 14px rgba(0,0,0,0.45);
      font-variant-numeric: tabular-nums;
    }}
    .nt-tiles {{
      display: flex; flex-wrap: wrap; justify-content: center; gap: 10px;
      padding-top: 2px;
    }}
    .nt-tile {{
      position: relative; width: 68px; display: flex; flex-direction: column;
      align-items: center; gap: 6px; color: #FFFFFF; text-decoration: none;
      cursor: pointer; background: none; border: none; padding: 0; font: inherit;
      transition: transform 140ms ease;
    }}
    .nt-tile:hover {{ transform: translateY(-2px); }}
    .nt-icon {{
      width: 48px; height: 48px; border-radius: 11px;
      background: rgba(255,255,255,0.20);
      backdrop-filter: blur(14px); -webkit-backdrop-filter: blur(14px);
      border: 1px solid rgba(255,255,255,0.22);
      box-shadow: 0 4px 16px rgba(0,0,0,0.24);
      display: flex; align-items: center; justify-content: center;
    }}
    .nt-icon span {{
      width: 28px; height: 28px; border-radius: 8px;
      background: var(--badge, rgba(255,255,255,0.25));
      display: flex; align-items: center; justify-content: center;
      font-size: 14px; font-weight: 800; color: #FFFFFF;
      box-shadow: 0 2px 8px rgba(0,0,0,0.28);
    }}
    .nt-icon.nt-add-ico {{ color: #FFFFFF; }}
    .nt-label {{
      font-size: 11px; font-weight: 500; color: rgba(255,255,255,0.92);
      text-shadow: 0 1px 6px rgba(0,0,0,0.65);
      max-width: 68px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis;
      text-align: center;
    }}
    .nt-del {{
      position: absolute; top: -5px; right: 4px; width: 17px; height: 17px;
      border-radius: 50%; border: none; background: rgba(15,18,24,0.85); color: #F87171;
      font-size: 12px; line-height: 1; display: none; align-items: center; justify-content: center;
      cursor: pointer; z-index: 2;
    }}
    .nt-tile:hover .nt-del {{ display: flex; }}
    .nt-top-right {{ display: flex; justify-content: flex-end; }}
    .nt-gear {{
      width: 34px; height: 34px; border-radius: 9px;
      background: rgba(20, 24, 30, 0.36);
      backdrop-filter: blur(10px); border: 1px solid rgba(255,255,255,0.12);
      color: rgba(255,255,255,0.88);
      display: inline-flex; align-items: center; justify-content: center;
      transition: background-color 140ms ease, color 140ms ease;
    }}
    .nt-gear:hover {{ background: rgba(255,255,255,0.20); color: #FFFFFF; }}

    .nt-bottom {{
      display: grid; grid-template-columns: 1fr auto 1fr; align-items: end;
      padding: 18px 24px 20px 24px;
    }}
    .nt-credit {{
      font-size: 11.5px; color: rgba(255,255,255,0.72);
      text-shadow: 0 1px 6px rgba(0,0,0,0.65);
    }}
    .nt-stats {{
      background: rgba(15, 18, 22, 0.68);
      backdrop-filter: blur(18px); -webkit-backdrop-filter: blur(18px);
      border: 1px solid rgba(255,255,255,0.10);
      border-radius: 13px; padding: 13px 24px 15px 24px;
      box-shadow: 0 12px 34px rgba(0,0,0,0.42);
      min-width: 470px;
    }}
    .nt-stats-title {{
      font-size: 10px; font-weight: 700; letter-spacing: 0.11em;
      color: rgba(255,255,255,0.75); margin-bottom: 8px;
    }}
    .nt-stats-grid {{
      display: grid; grid-template-columns: repeat(3, 1fr); gap: 24px;
    }}
    .nt-stat-val {{
      font-size: 20px; font-weight: 600; line-height: 1.15;
    }}
    .nt-stat-val small {{ font-size: 12px; font-weight: 500; }}
    .nt-stat-sub {{
      font-size: 11px; color: rgba(255,255,255,0.76); margin-top: 3px;
    }}

    .nt-modal-bg {{
      position: fixed; inset: 0; background: rgba(0,0,0,0.58);
      backdrop-filter: blur(6px); display: none; align-items: center; justify-content: center;
      z-index: 99;
    }}
    .nt-modal-bg.open {{ display: flex; }}
    .nt-modal {{
      width: 360px; background: #191B22; border: 1px solid rgba(255,255,255,0.12);
      border-radius: 14px; padding: 20px; box-shadow: 0 18px 44px rgba(0,0,0,0.55);
      display: flex; flex-direction: column; gap: 12px;
    }}
    .nt-modal h3 {{ margin: 0; font-size: 1.05em; }}
  </style>
</head>
<body>
  <div class="nt-top">
    <div id="nt-clock" class="nt-clock">--:--</div>
    <div class="nt-tiles">
      {tiles_html}
      <button class="nt-tile" onclick="openAddShortcut()">
        <div class="nt-icon nt-add-ico">{ico_plus}</div>
        <div class="nt-label">Aggiungi</div>
      </button>
    </div>
    <div class="nt-top-right">
      <a class="nt-gear" href="panda://settings" title="Personalizza e Impostazioni">{ico_gear}</a>
    </div>
  </div>

  <div class="nt-bottom">
    <div class="nt-credit">Foto di {photo_credit}</div>
    <div class="nt-stats">
      <div class="nt-stats-title">STATISTICHE</div>
      <div class="nt-stats-grid">
        <div>
          <div class="nt-stat-val" style="color:#FF6B4A;">{blocked_count}</div>
          <div class="nt-stat-sub">Indicatori &amp; annunci bloccati</div>
        </div>
        <div>
          <div class="nt-stat-val" style="color:#60A5FA;">{bw_label}</div>
          <div class="nt-stat-sub">Larghezza di banda risparmiata</div>
        </div>
        <div>
          <div class="nt-stat-val" style="color:#F8FAFC;">{time_label}</div>
          <div class="nt-stat-sub">Tempo risparmiato</div>
        </div>
      </div>
    </div>
    <div></div>
  </div>

  <div id="scModal" class="nt-modal-bg" onclick="if(event.target===this)closeAddShortcut()">
    <div class="nt-modal">
      <h3>Aggiungi scorciatoia</h3>
      <input id="scTitle" type="text" placeholder="Nome (es. Documentazione)" />
      <input id="scUrl" type="text" placeholder="Indirizzo web (es. https://...)" />
      <div style="display:flex;justify-content:flex-end;gap:8px;margin-top:4px;">
        <button class="btn" onclick="closeAddShortcut()">Annulla</button>
        <button class="btn btn-primary" onclick="saveShortcut()">Salva</button>
      </div>
    </div>
  </div>

  <script>
    function updateClock() {{
      const d = new Date();
      const hh = String(d.getHours()).padStart(2, '0');
      const mm = String(d.getMinutes()).padStart(2, '0');
      const el = document.getElementById('nt-clock');
      if (el) el.textContent = hh + ':' + mm;
    }}
    updateClock();
    setInterval(updateClock, 10000);
    function openAddShortcut() {{
      document.getElementById('scModal').classList.add('open');
      setTimeout(() => document.getElementById('scTitle').focus(), 20);
    }}
    function closeAddShortcut() {{
      document.getElementById('scModal').classList.remove('open');
    }}
    function saveShortcut() {{
      const t = document.getElementById('scTitle').value.trim();
      const u = document.getElementById('scUrl').value.trim();
      if (u) {{
        window.location.href = 'panda://action/shortcut-add?title=' + encodeURIComponent(t) + '&url=' + encodeURIComponent(u);
      }}
    }}
  </script>
</body>
</html>"##,
            styles = Self::base_styles(config),
            photo_url = photo.url,
            tiles_html = tiles_html,
            ico_plus = Self::svg_icon("plus"),
            ico_gear = Self::svg_icon("gear"),
            photo_credit = escape_html(photo.credit),
            blocked_count = blocked_count,
            bw_label = bw_label,
            time_label = time_label,
        )
    }

    fn render_settings(
        config: &MasterConfig,
        extensions: &[InstalledExtension],
        workspace: &WorkspaceStore,
        active_tab: &str,
    ) -> String {
        let sel = |cond: bool| if cond { "selected" } else { "" };
        let chk_radio = |cond: bool| if cond { "checked" } else { "" };
        let startup_val = match config.general.startup_behavior {
            StartupBehavior::NewTab => "newtab",
            StartupBehavior::RestoreSession => "restore",
            StartupBehavior::CustomUrl(_) => "custom",
        };
        let (theme_val, custom_hex) = match &config.appearance.theme_mode {
            ThemeMode::Adaptive => ("adaptive", "#1B1D24"),
            ThemeMode::MustSlate => ("must_slate", "#1B1D24"),
            ThemeMode::MustCoral => ("must_coral", "#F58A8E"),
            ThemeMode::StaticPandaDark => ("panda_dark", "#1E1E24"),
            ThemeMode::StaticBambooGreen => ("bamboo", "#2D5A27"),
            ThemeMode::StaticPureBlackOled => ("oled", "#000000"),
            ThemeMode::StaticCustom(hex) => ("custom", hex.as_str()),
        };
        let engine_val = match config.search.default_engine {
            SearchEngine::DuckDuckGo => "duckduckgo",
            SearchEngine::Startpage => "startpage",
            SearchEngine::Qwant => "qwant",
            SearchEngine::BraveSearch => "bravesearch",
            SearchEngine::Ecosia => "ecosia",
            SearchEngine::Google => "google",
            SearchEngine::Custom(_) => "duckduckgo",
        };
        let normalized_tab = match active_tab {
            "come-iniziare" => "generale",
            other => other,
        };
        let nav_cls = |id: &str| if normalized_tab == id { "nav-item active" } else { "nav-item" };
        let sec_cls = |id: &str| if normalized_tab == id { "panel active" } else { "panel" };
        let (prof_name, prof_is_temp) = workspace
            .active_profile()
            .map(|p| (p.name.as_str(), p.is_temporary))
            .unwrap_or(("Nessun profilo attivo", false));
        let ico_panda_img = format!(
            r#"<img src="{}" alt="IlPanda" style="width:24px;height:24px;border-radius:6px;" />"#,
            Self::browser_icon_data_uri()
        );

        format!(
            r##"<!DOCTYPE html>
<html lang="it">
<head>
  <meta charset="UTF-8">
  <title>Impostazioni — IlPanda</title>
  {styles}
  <style>
    :root {{ --accent: #7B8CFF; }}
    body {{ background: #111216; color: #F3F4F6; }}
    .settings-shell {{
      display: grid; grid-template-columns: 244px 1fr; min-height: 100vh;
    }}
    .settings-nav {{
      background: #141418; border-right: 1px solid rgba(255,255,255,0.07);
      padding: 18px 12px; display: flex; flex-direction: column; gap: 2px;
      position: sticky; top: 0; height: 100vh; overflow-y: auto;
    }}
    .nav-brand {{
      display: flex; align-items: center; gap: 10px;
      padding: 4px 10px 16px 10px; font-size: 1.18em; font-weight: 700; color: #F3F4F6;
    }}
    .nav-item {{
      display: flex; align-items: center; gap: 11px;
      padding: 9px 12px; border-radius: 8px; border: none;
      background: transparent; color: #A1A6B3; font-weight: 500; font-size: 0.90em;
      cursor: pointer; text-align: left; width: 100%;
      transition: background-color 140ms ease, color 140ms ease;
    }}
    .nav-item:hover {{ background: rgba(255,255,255,0.06); color: #F3F4F6; }}
    .nav-item.active {{
      background: rgba(123, 140, 255, 0.14); color: #A5B4FC; font-weight: 600;
    }}
    .nav-sep {{ height: 1px; background: rgba(255,255,255,0.08); margin: 10px 8px; }}
    .nav-bottom {{ margin-top: auto; padding-top: 10px; border-top: 1px solid rgba(255,255,255,0.07); }}
    .nav-ver {{ font-size: 0.78em; color: #717684; padding: 2px 12px 0 40px; }}

    .settings-main-wrap {{ padding: 20px 36px 56px 36px; }}
    .search-bar-wrap {{
      max-width: 720px; margin: 0 auto 28px auto;
      display: flex; align-items: center; gap: 10px;
      background: #1C1C22; border: 1.5px solid #2D2F3A;
      border-radius: 10px; padding: 9px 14px;
      transition: border-color 150ms ease, box-shadow 150ms ease;
    }}
    .search-bar-wrap:focus-within {{
      border-color: #7B8CFF; box-shadow: 0 0 0 3px rgba(123, 140, 255, 0.18);
    }}
    .search-bar-wrap input {{
      flex: 1; background: transparent; border: none; color: #F3F4F6;
      font-size: 0.94em; padding: 0; outline: none; box-shadow: none;
    }}
    .search-bar-wrap input:focus {{ box-shadow: none; }}

    .settings-col {{ max-width: 720px; margin: 0 auto; }}
    .panel {{ display: none; }}
    .panel.active {{ display: block; animation: fadeSlideUp 180ms cubic-bezier(0.16, 1, 0.3, 1); }}
    .sec-title {{
      font-size: 0.96em; font-weight: 600; color: #E5E7EB; margin: 22px 0 10px 4px;
    }}
    .sec-title:first-child {{ margin-top: 0; }}
    .b-card {{
      background: #1C1C22; border: 1px solid #2A2A34;
      border-radius: 10px; overflow: hidden; margin-bottom: 18px;
    }}
    .b-row {{
      display: flex; align-items: center; justify-content: space-between; gap: 16px;
      padding: 14px 18px; border-bottom: 1px solid #272833;
      color: inherit; text-decoration: none;
    }}
    .b-row:last-child {{ border-bottom: none; }}
    a.b-row:hover {{ background: rgba(255,255,255,0.04); }}
    .b-row-col {{ display: flex; flex-direction: column; gap: 10px; padding: 14px 18px; border-bottom: 1px solid #272833; }}
    .b-row-col:last-child {{ border-bottom: none; }}
    .radio-opt {{
      display: flex; align-items: center; gap: 10px; cursor: pointer; font-size: 0.92em; color: #E5E7EB;
    }}
    .radio-opt input[type="radio"] {{
      accent-color: #7B8CFF; width: 16px; height: 16px; cursor: pointer;
    }}
    @media (max-width: 780px) {{
      .settings-shell {{ grid-template-columns: 1fr; }}
      .settings-nav {{ position: static; height: auto; border-right: none; border-bottom: 1px solid rgba(255,255,255,0.08); }}
    }}
  </style>
  <script>
    let currentTab = "{active_tab}";
    function showSection(id) {{
      currentTab = id;
      const q = document.getElementById('settings-search');
      if (q && q.value.trim() !== '') {{ q.value = ''; }}
      document.querySelectorAll('.b-row, .b-row-col').forEach(r => r.style.display = '');
      document.querySelectorAll('.panel').forEach(p => p.classList.remove('active'));
      document.querySelectorAll('.nav-item').forEach(b => b.classList.remove('active'));
      const p = document.getElementById('sec-' + id);
      const b = document.getElementById('nav-' + id);
      if (p) p.classList.add('active');
      if (b) b.classList.add('active');
    }}
    function filterSettings(query) {{
      const q = (query || '').trim().toLowerCase();
      const panels = document.querySelectorAll('.panel');
      if (!q) {{
        showSection(currentTab);
        return;
      }}
      panels.forEach(p => {{
        let anyVisible = false;
        p.querySelectorAll('.b-row, .b-row-col').forEach(r => {{
          const match = r.innerText.toLowerCase().includes(q);
          r.style.display = match ? '' : 'none';
          if (match) anyVisible = true;
        }});
        p.classList.toggle('active', anyVisible);
      }});
    }}
    function applySetting(key, val) {{
      window.location.href = 'panda://action/set?key=' + encodeURIComponent(key) + '&val=' + encodeURIComponent(val) + '&tab=' + encodeURIComponent(currentTab);
    }}
  </script>
</head>
<body>
  <div class="settings-shell">
    <nav class="settings-nav">
      <div class="nav-brand">{ico_panda}<span>Impostazioni</span></div>
      <button id="nav-generale" class="{n_gen}" onclick="showSection('generale')">{ico_rocket}<span>Come iniziare</span></button>
      <button id="nav-aspetto" class="{n_asp}" onclick="showSection('aspetto')">{ico_pal}<span>Aspetto</span></button>
      <button id="nav-profili" class="{n_prf}" onclick="showSection('profili')">{ico_user}<span>Profili &amp; Spazi</span></button>
      <button id="nav-privacy" class="{n_pri}" onclick="showSection('privacy')">{ico_shd}<span>Protezioni &amp; Privacy</span></button>
      <button id="nav-ricerca" class="{n_ric}" onclick="showSection('ricerca')">{ico_src}<span>Motore di ricerca</span></button>
      <button id="nav-estensioni" class="{n_est}" onclick="showSection('estensioni')">{ico_puz}<span>Estensioni ({ext_len})</span></button>
      <div class="nav-sep"></div>
      <button id="nav-vault" class="{n_vlt}" onclick="showSection('vault')">{ico_lock}<span>Password e cassaforte</span></button>
      <button id="nav-permessi" class="{n_prm}" onclick="showSection('permessi')">{ico_sld}<span>Permessi siti</span></button>
      <button id="nav-prestazioni" class="{n_pre}" onclick="showSection('prestazioni')">{ico_blt}<span>Prestazioni</span></button>
      <button id="nav-lingue" class="{n_lng}" onclick="showSection('lingue')">{ico_glb}<span>Lingue &amp; Download</span></button>
      <div class="nav-bottom">
        <button id="nav-info" class="{n_inf}" onclick="showSection('info')">{ico_inf}<span>Informazioni su IlPanda</span></button>
        <div class="nav-ver">v {app_ver} &bull; {engine}</div>
      </div>
    </nav>

    <div class="settings-main-wrap">
      <div class="search-bar-wrap">
        <span style="color:#8E929F;display:flex;">{ico_src}</span>
        <input id="settings-search" type="text" placeholder="Cerca nelle impostazioni" oninput="filterSettings(this.value)" />
      </div>

      <main class="settings-col">
        <section id="sec-generale" class="{s_gen}">
          <div class="sec-title">Come iniziare</div>
          <div class="b-card">
            <a class="b-row" href="panda://profiles">
              <div><div class="label">Nome del profilo e spazi di lavoro</div><div class="desc">Attivo: <strong>{prof_name}</strong> ({prof_kind})</div></div>
              <span style="color:#8E929F;">{ico_chev}</span>
            </a>
            <div class="b-row">
              <div><div class="label">IlPanda &egrave; configurato con architettura proprietaria {engine}</div><div class="desc">App ID: <code>{app_id}</code></div></div>
              <span class="pill">ATTIVO</span>
            </div>
            <div class="b-row-col">
              <div class="label">All'avvio</div>
              <label class="radio-opt"><input type="radio" name="startup" value="newtab" {r_new} onchange="applySetting('general.startup', 'newtab')" /> Apri la pagina Nuova scheda</label>
              <label class="radio-opt"><input type="radio" name="startup" value="restore" {r_res} onchange="applySetting('general.startup', 'restore')" /> Continua dal punto in cui avevi interrotto</label>
            </div>
          </div>

          <div class="sec-title">Nuova pagina e collegamenti</div>
          <div class="b-card">
            <div class="b-row">
              <div><div class="label">Pagina iniziale (Home)</div><div class="desc">Attuale: {homepage}</div></div>
              <input type="text" value="{homepage}" onchange="applySetting('general.homepage', this.value)" />
            </div>
            <div class="b-row">
              <div><div class="label">Mostra preferiti e cartelle nella barra laterale</div><div class="desc">Visualizza sezioni di lavoro, cartelle e segnalibri nel pannello sinistro.</div></div>
              {sw_bkm}
            </div>
          </div>
        </section>

        <section id="sec-aspetto" class="{s_asp}">
          <div class="sec-title">Aspetto &amp; Tema Adattivo</div>
          <div class="b-card">
            <div class="b-row">
              <div><div class="label">Tema interfaccia</div><div class="desc">Adattivo segue i colori del sito visitato; oppure imposta un tema statico.</div></div>
              <select onchange="applySetting('appearance.theme', this.value)">
                <option value="adaptive" {t_adp}>Adattivo al Sito Web (Predefinito)</option>
                <option value="must_slate" {t_slt}>Statico: Must Slate</option>
                <option value="must_coral" {t_crl}>Statico: Must Coral</option>
                <option value="panda_dark" {t_pdk}>Statico: Panda Dark</option>
                <option value="bamboo" {t_bam}>Statico: Bamboo Green</option>
                <option value="oled" {t_oled}>Statico: Pure Black OLED</option>
                <option value="custom" {t_cust}>Statico: Colore Personalizzato</option>
              </select>
            </div>
            <div class="b-row">
              <div><div class="label">Colore statico personalizzato</div><div class="desc">Colore fisso attuale: {custom_hex}</div></div>
              <input type="color" value="{custom_hex}" onchange="applySetting('appearance.custom_color', this.value)" />
            </div>
            <div class="b-row">
              <div><div class="label">Posizione barra laterale</div><div class="desc">Scegli il lato della barra laterale bloccabile o a scomparsa.</div></div>
              <select onchange="applySetting('appearance.sidebar_position', this.value)">
                <option value="left" {sp_l}>Sinistra</option>
                <option value="right" {sp_r}>Destra</option>
              </select>
            </div>
            <div class="b-row">
              <div><div class="label">Dimensione carattere (px)</div><div class="desc">Dimensione testo delle pagine interne.</div></div>
              <input type="number" min="11" max="24" value="{font_sz}" onchange="applySetting('appearance.font_size', this.value)" />
            </div>
            <div class="b-row">
              <div><div class="label">Zoom pagina predefinito (%)</div><div class="desc">Livello di zoom applicato alle schede web.</div></div>
              <input type="number" min="50" max="200" step="10" value="{zoom}" onchange="applySetting('appearance.zoom', this.value)" />
            </div>
            <div class="b-row">
              <div><div class="label">Smart Dark Mode Universale (Senza sbavature)</div><div class="desc">Rende scuri i siti web chiari preservando immagini e video ed evitando i siti gi&agrave; dark.</div></div>
              {sw_sdark}
            </div>
          </div>
        </section>

        <section id="sec-profili" class="{s_prf}">
          <div class="sec-title">Profili, Sessioni Temporanee &amp; Spazi di Lavoro</div>
          <div class="b-card">
            <a class="b-row" href="panda://profiles">
              <div><div class="label">Gestione Profili &amp; Sessioni Temporanee</div><div class="desc">Profilo attivo: <strong>{prof_name}</strong> ({prof_kind}) &bull; {prof_cnt} profili attivi.</div></div>
              <span style="color:#8E929F;">{ico_chev}</span>
            </a>
            <div class="b-row">
              <div><div class="label">Crea un nuovo profilo persistente</div><div class="desc">Spazi di lavoro, cartelle e segnalibri salvati localmente.</div></div>
              <a class="btn btn-primary" href="panda://profiles">+ Nuovo Profilo</a>
            </div>
            <div class="b-row">
              <div><div class="label">Avvia profilo temporaneo (Solo RAM)</div><div class="desc">Sessione effimera isolata che si auto-distrugge alla chiusura senza lasciare tracce.</div></div>
              <a class="btn" href="panda://action/profile-create?name=Sessione%20Temporanea&temp=1">+ Sessione Temporanea</a>
            </div>
          </div>
        </section>

        <section id="sec-privacy" class="{s_pri}">
          <div class="sec-title">Must Shield &amp; Privacy Fortezza</div>
          <div class="b-card">
            <a class="b-row" href="panda://shield">
              <div><div class="label">Must Shield Nativo (100% Rust — d4ruerk)</div><div class="desc">Circuito proprietario anti-annunci, anti-telemetry e sandbox container per scheda.</div></div>
              <span class="pill">ATTIVO v{shield_ver}</span>
            </a>
            <div class="b-row">
              <div><div class="label">Isolamento Sandbox tra le pagine</div><div class="desc">Contenitori isolati stile Docker per ogni scheda + Landlock LSM + trappole Canary.</div></div>
              <select onchange="applySetting('privacy.sandbox_mode', this.value)">
                <option value="strict" {sb_str}>Strict Containers (Consigliato)</option>
                <option value="standard" {sb_std}>Standard</option>
              </select>
            </div>
            <div class="b-row">
              <div><div class="label">Modalit&agrave; Solo HTTPS (HTTPS-Only)</div><div class="desc">Aggiorna automaticamente ogni connessione HTTP a HTTPS cifrato.</div></div>
              {sw_https}
            </div>
            <div class="b-row">
              <div><div class="label">Anti-Fingerprinting Fortezza</div><div class="desc">Protegge Canvas, WebGL, SpeechSynthesis, Battery API e MediaDevices.</div></div>
              {sw_afp}
            </div>
            <div class="b-row">
              <div><div class="label">Normalizza User-Agent &amp; Client Hints</div><div class="desc">Nasconde OS e distro dietro un User-Agent standardizzato anti-tracciamento.</div></div>
              {sw_ua}
            </div>
            <div class="b-row">
              <div><div class="label">Scudo AudioContext silente</div><div class="desc">Neutralizza il fingerprinting basato su audio muto.</div></div>
              {sw_aud}
            </div>
            <div class="b-row">
              <div><div class="label">Blocca cookie di terze parti</div><div class="desc">Isolamento completo dei cookie per sito.</div></div>
              {sw_ck}
            </div>
            <div class="b-row">
              <div><div class="label">Protezione leak IP WebRTC</div><div class="desc">Forza relay ICE per evitare l'esposizione dell'IP locale.</div></div>
              {sw_wrtc}
            </div>
            <div class="b-row">
              <div><div class="label">Cancella dati e cache alla chiusura</div><div class="desc">Svuota cache WebKit e compatta heap all'uscita dal browser.</div></div>
              {sw_clr}
            </div>
          </div>
        </section>

        <section id="sec-ricerca" class="{s_ric}">
          <div class="sec-title">Motore di Ricerca</div>
          <div class="b-card">
            <div class="b-row">
              <div><div class="label">Motore di ricerca predefinito</div><div class="desc">Usato dalla barra indirizzi e dalla pagina Nuova scheda.</div></div>
              <select onchange="applySetting('search.engine', this.value)">
                <option value="duckduckgo" {e_ddg}>DuckDuckGo (Privacy)</option>
                <option value="startpage" {e_sp}>Startpage</option>
                <option value="qwant" {e_qw}>Qwant</option>
                <option value="bravesearch" {e_br}>Brave Search</option>
                <option value="ecosia" {e_ec}>Ecosia</option>
                <option value="google" {e_gg}>Google</option>
              </select>
            </div>
            <div class="b-row">
              <div><div class="label">Rimuovi parametri di tracciamento dagli URL</div><div class="desc">Elimina utm_*, fbclid, gclid, spm e igshid prima della navigazione.</div></div>
              {sw_strip}
            </div>
          </div>
        </section>

        <section id="sec-estensioni" class="{s_est}">
          <div class="sec-title">Estensioni Native (Chrome .crx &amp; Firefox .xpi)</div>
          <div class="b-card">
            <a class="b-row" href="panda://extensions">
              <div><div class="label">Gestore Estensioni WebExtension ({ext_len} attive)</div><div class="desc">Installa pacchetti .crx (MV2/MV3) e .xpi con sandbox dedicata.</div></div>
              <span style="color:#8E929F;">{ico_chev}</span>
            </a>
          </div>
        </section>

        <section id="sec-vault" class="{s_vlt}">
          <div class="sec-title">Password e Cassaforte Cifrata</div>
          <div class="b-card">
            <div class="b-row">
              <div><div class="label">Modalit&agrave; di sblocco Cassaforte</div><div class="desc">Scegli come autorizzare la decifratura ChaCha20-Poly1305.</div></div>
              <select onchange="applySetting('vault.unlock_mode', this.value)">
                <option value="master_password" {v_pw}>Richiedi Master Password (Predefinito)</option>
                <option value="explicit_approval" {v_ap}>Autorizzazione Esplicita con Clic</option>
              </select>
            </div>
            <a class="b-row" href="panda://vault">
              <div><div class="label">Apri Cassaforte Password</div><div class="desc">Cifratura RFC 8439 ChaCha20-Poly1305 + PBKDF2-HMAC-SHA256.</div></div>
              <span style="color:#8E929F;">{ico_chev}</span>
            </a>
          </div>
        </section>

        <section id="sec-permessi" class="{s_prm}">
          <div class="sec-title">Permessi Siti &amp; Estensioni</div>
          <div class="b-card">
            <a class="b-row" href="panda://permissions">
              <div><div class="label">Gestore Permessi a 4 Stati (Stile Android)</div><div class="desc">Consenti sempre, Solo una volta, Nega o Simula dati falsi senza rompere i siti.</div></div>
              <span style="color:#8E929F;">{ico_chev}</span>
            </a>
          </div>
        </section>

        <section id="sec-prestazioni" class="{s_pre}">
          <div class="sec-title">Prestazioni &amp; Risparmio RAM Automatici</div>
          <div class="b-card">
            <div class="b-row">
              <div><div class="label">Risparmio RAM Automatico (Must Memory Saver)</div><div class="desc">Sospende automaticamente le schede inattive, applica il budget RAM e compatta l'heap ogni 30s e alla chiusura schede.</div></div>
              <span class="pill">AUTOMATICO &bull; ATTIVO</span>
            </div>
            <div class="b-row">
              <div><div class="label">Accelerazione Pagine Automatica</div><div class="desc">DNS prefetching proattivo, lazy-loading immagini/iframe fuori schermo, pre-risoluzione link e accelerazione GPU adattiva.</div></div>
              <span class="pill">AUTOMATICO &bull; ATTIVO</span>
            </div>
            <div class="b-row">
              <div><div class="label">Ottimizzazione Cache &amp; Rete Continua</div><div class="desc">Adatta automaticamente la cache WebKit al numero di schede, disattiva hyperlink auditing e blocca tracker con Must Shield.</div></div>
              <span class="pill">AUTOMATICO &bull; ATTIVO</span>
            </div>
            <div class="b-row">
              <div><div class="label">Timeout sospensione schede (minuti)</div><div class="desc">Soglia automatica di inattivit&agrave; prima del congelamento in background.</div></div>
              <input type="number" min="1" max="120" value="{susp_min}" onchange="applySetting('performance.suspension_timeout', this.value)" />
            </div>
            <div class="b-row">
              <div><div class="label">Limite RAM massimo per container scheda (MB)</div><div class="desc">Budget applicato automaticamente per prevenire picchi di memoria.</div></div>
              <input type="number" min="64" max="2048" step="32" value="{max_ram}" onchange="applySetting('performance.max_ram_mb', this.value)" />
            </div>
          </div>
        </section>

        <section id="sec-lingue" class="{s_lng}">
          <div class="sec-title">Lingue e Download</div>
          <div class="b-card">
            <div class="b-row">
              <div><div class="label">Lingua interfaccia</div><div class="desc">Lingua predefinita per pagine interne ed estensioni.</div></div>
              <select onchange="applySetting('general.language', this.value)">
                <option value="it" {l_it}>Italiano</option>
                <option value="en" {l_en}>English</option>
              </select>
            </div>
            <div class="b-row">
              <div><div class="label">Chiedi dove salvare ogni file</div><div class="desc">Cartella predefinita: {dl_dir}</div></div>
              {sw_ask_dl}
            </div>
          </div>
        </section>

        <section id="sec-info" class="{s_inf}">
          <div class="sec-title">Informazioni su IlPanda</div>
          <div class="b-card">
            <div class="b-row">
              <div><div class="label">IlPanda Browser &bull; v{app_ver} ({engine})</div><div class="desc">Autore: <strong>{author}</strong> &bull; Licenza: <strong>{license}</strong></div></div>
              <a class="kofi-btn" href="{kofi}">Dona su Ko-fi</a>
            </div>
            <div class="b-row">
              <div><div class="label">Codice Sorgente</div><div class="desc">{repo}</div></div>
              <a class="btn" href="{repo}">GitHub</a>
            </div>
          </div>
        </section>
      </main>
    </div>
  </div>
</body>
</html>"##,
            styles = Self::base_styles(config),
            active_tab = escape_html(normalized_tab),
            n_gen = nav_cls("generale"),
            n_asp = nav_cls("aspetto"),
            n_prf = nav_cls("profili"),
            n_pri = nav_cls("privacy"),
            n_ric = nav_cls("ricerca"),
            n_est = nav_cls("estensioni"),
            n_vlt = nav_cls("vault"),
            n_prm = nav_cls("permessi"),
            n_pre = nav_cls("prestazioni"),
            n_lng = nav_cls("lingue"),
            n_inf = nav_cls("info"),
            s_gen = sec_cls("generale"),
            s_asp = sec_cls("aspetto"),
            s_prf = sec_cls("profili"),
            s_pri = sec_cls("privacy"),
            s_ric = sec_cls("ricerca"),
            s_est = sec_cls("estensioni"),
            s_vlt = sec_cls("vault"),
            s_prm = sec_cls("permessi"),
            s_pre = sec_cls("prestazioni"),
            s_lng = sec_cls("lingue"),
            s_inf = sec_cls("info"),
            ico_panda = ico_panda_img,
            ico_rocket = Self::svg_icon("rocket"),
            ico_pal = Self::svg_icon("palette"),
            ico_user = Self::svg_icon("user"),
            ico_shd = Self::svg_icon("shield"),
            ico_src = Self::svg_icon("search"),
            ico_puz = Self::svg_icon("puzzle"),
            ico_lock = Self::svg_icon("lock"),
            ico_sld = Self::svg_icon("sliders"),
            ico_blt = Self::svg_icon("bolt"),
            ico_glb = Self::svg_icon("globe"),
            ico_inf = Self::svg_icon("info"),
            ico_chev = Self::svg_icon("chevron"),
            ext_len = extensions.len(),
            app_ver = version(),
            engine = ENGINE_NAME,
            app_id = APP_ID,
            prof_name = escape_html(prof_name),
            prof_kind = if prof_is_temp { "Temporaneo in RAM" } else { "Persistente" },
            prof_cnt = workspace.profiles.len(),
            r_new = chk_radio(startup_val == "newtab"),
            r_res = chk_radio(startup_val == "restore"),
            homepage = escape_html(&config.general.homepage_url),
            sw_bkm = Self::toggle_switch(config.general.bookmarks_bar_visible, "applySetting('general.bookmarks_bar', this.checked)"),
            t_adp = sel(theme_val == "adaptive"),
            t_slt = sel(theme_val == "must_slate"),
            t_crl = sel(theme_val == "must_coral"),
            t_pdk = sel(theme_val == "panda_dark"),
            t_bam = sel(theme_val == "bamboo"),
            t_oled = sel(theme_val == "oled"),
            t_cust = sel(theme_val == "custom"),
            custom_hex = escape_html(custom_hex),
            sp_l = sel(config.appearance.sidebar_position == SidebarPosition::Left),
            sp_r = sel(config.appearance.sidebar_position == SidebarPosition::Right),
            font_sz = config.appearance.font_size_px,
            zoom = config.appearance.page_zoom_percent,
            sw_sdark = Self::toggle_switch(config.appearance.force_smart_dark_mode, "applySetting('appearance.smart_dark_mode', this.checked)"),
            shield_ver = escape_html(&config.privacy.must_shield_version),
            sb_str = sel(config.privacy.sandbox_mode == SandboxMode::StrictContainers),
            sb_std = sel(config.privacy.sandbox_mode == SandboxMode::Standard),
            sw_https = Self::toggle_switch(config.privacy.https_only_mode, "applySetting('privacy.https_only', this.checked)"),
            sw_afp = Self::toggle_switch(config.privacy.anti_fingerprinting, "applySetting('privacy.anti_fingerprinting', this.checked)"),
            sw_ua = Self::toggle_switch(config.privacy.normalize_user_agent, "applySetting('privacy.normalize_user_agent', this.checked)"),
            sw_aud = Self::toggle_switch(config.privacy.anti_audio_fingerprint, "applySetting('privacy.anti_audio_fingerprint', this.checked)"),
            sw_ck = Self::toggle_switch(config.privacy.block_third_party_cookies, "applySetting('privacy.block_third_party_cookies', this.checked)"),
            sw_wrtc = Self::toggle_switch(config.privacy.webrtc_ip_leak_protection, "applySetting('privacy.webrtc_protection', this.checked)"),
            sw_clr = Self::toggle_switch(config.privacy.clear_on_exit, "applySetting('privacy.clear_on_exit', this.checked)"),
            e_ddg = sel(engine_val == "duckduckgo"),
            e_sp = sel(engine_val == "startpage"),
            e_qw = sel(engine_val == "qwant"),
            e_br = sel(engine_val == "bravesearch"),
            e_ec = sel(engine_val == "ecosia"),
            e_gg = sel(engine_val == "google"),
            sw_strip = Self::toggle_switch(config.search.strip_tracking_params, "applySetting('search.strip_tracking', this.checked)"),
            v_pw = sel(config.vault.unlock_mode == VaultUnlockMode::MasterPassword),
            v_ap = sel(config.vault.unlock_mode == VaultUnlockMode::ExplicitUserApproval),
            susp_min = config.performance.tab_suspension_timeout_minutes,
            max_ram = config.performance.max_ram_mb_per_tab,
            l_it = sel(config.general.language == "it"),
            l_en = sel(config.general.language == "en"),
            dl_dir = escape_html(&config.general.download_dir),
            sw_ask_dl = Self::toggle_switch(config.general.ask_before_download, "applySetting('general.ask_before_download', this.checked)"),
            author = AUTHOR,
            license = LICENSE_NAME,
            kofi = KOFI_URL,
            repo = REPO_URL,
        )
    }

    fn render_profiles(config: &MasterConfig, workspace: &WorkspaceStore) -> String {
        let mut cards = String::new();
        for p in &workspace.profiles {
            let is_active = p.id == workspace.active_profile_id;
            let badge = if p.is_temporary {
                r#"<span class="pill" style="background:rgba(245,158,11,0.16);color:#FCD34D;">TEMPORANEO (RAM)</span>"#
            } else {
                r#"<span class="pill">PERSISTENTE</span>"#
            };
            let active_badge = if is_active {
                r#"<span class="pill" style="background:rgba(123,140,255,0.18);color:#A5B4FC;">ATTIVO</span>"#
            } else {
                ""
            };
            let del_btn = format!(
                r#"<a class="btn btn-danger" href="panda://action/profile-delete?id={id}">Elimina</a>"#,
                id = url_encode(&p.id)
            );
            let switch_btn = if !is_active {
                format!(
                    r#"<a class="btn btn-primary" href="panda://action/profile-switch?id={id}">Attiva</a>"#,
                    id = url_encode(&p.id)
                )
            } else {
                String::new()
            };
            let total_bm: usize = p.folders.iter().map(|f| f.bookmarks.len()).sum();
            cards.push_str(&format!(
                r#"<div class="row">
  <div>
    <div class="label" style="display:flex;align-items:center;gap:8px;">
      <span style="display:inline-block;width:10px;height:10px;border-radius:50%;background:{accent};"></span>
      {name} {active_badge} {badge}
    </div>
    <div class="desc">{ws_cnt} sezioni di lavoro &bull; {fld_cnt} cartelle &bull; {bm_cnt} segnalibri</div>
  </div>
  <div style="display:flex;gap:8px;">{switch_btn} {del_btn}</div>
</div>"#,
                accent = escape_html(&p.accent_color),
                name = escape_html(&p.name),
                active_badge = active_badge,
                badge = badge,
                ws_cnt = p.workspaces.len(),
                fld_cnt = p.folders.len(),
                bm_cnt = total_bm,
                switch_btn = switch_btn,
                del_btn = del_btn,
            ));
        }

        if cards.is_empty() {
            cards = r#"<div class="row"><div class="desc">Nessun profilo utente salvato. Crea un profilo persistente oppure avvia una sessione temporanea (Solo RAM).</div></div>"#.to_string();
        }

        format!(
            r##"<!DOCTYPE html>
<html lang="it">
<head>
  <meta charset="UTF-8">
  <title>Profili &amp; Sessioni — IlPanda</title>
  {styles}
  <script>
    function createProfile(isTemp) {{
      const inp = document.getElementById('prof-name');
      const name = (inp ? inp.value.trim() : '') || (isTemp ? 'Sessione Temporanea' : 'Nuovo Profilo');
      window.location.href = 'panda://action/profile-create?name=' + encodeURIComponent(name) + '&temp=' + (isTemp ? '1' : '0');
    }}
  </script>
</head>
<body>
  <div class="container">
    <div class="card">
      <h1 style="margin-top:0;display:flex;align-items:center;gap:10px;">{ico_user} Profili, Sessioni Temporanee &amp; Spazi</h1>
      <p style="color:var(--muted);">Ogni profilo ha le proprie sezioni di lavoro, cartelle e segnalibri. I profili <strong>Temporanei (Solo RAM)</strong> non vengono mai salvati su disco e svaniscono alla chiusura.</p>
      <div style="display:flex;gap:10px;flex-wrap:wrap;margin-top:14px;">
        <input id="prof-name" type="text" placeholder="Nome profilo (es. Lavoro, Dev, Guest)" style="flex:1;min-width:220px;" />
        <button class="btn btn-primary" onclick="createProfile(false)">+ Crea Profilo Persistente</button>
        <button class="btn" onclick="createProfile(true)">+ Crea Profilo Temporaneo (RAM)</button>
      </div>
    </div>
    <div class="card">
      {cards}
    </div>
  </div>
</body>
</html>"##,
            styles = Self::base_styles(config),
            ico_user = Self::svg_icon("user"),
            cards = cards,
        )
    }

    fn render_downloads(config: &MasterConfig, downloads: &[DownloadItem]) -> String {
        let mut rows = String::new();
        for dl in downloads {
            let kind_badge = match &dl.kind {
                DownloadKind::HttpSegmented { connections } => {
                    format!(r#"<span class="pill" style="background:rgba(123,140,255,0.16);color:#A5B4FC;">HTTP &bull; {} connessioni</span>"#, connections)
                }
                DownloadKind::TorrentMagnet { peers_discovered, .. } => {
                    format!(r#"<span class="pill" style="background:rgba(16,185,129,0.16);color:#34D399;">Torrent/Magnet &bull; {} peer</span>"#, peers_discovered)
                }
            };
            let status_badge = match &dl.status {
                DownloadStatus::Queued => r#"<span class="pill">In coda</span>"#.to_string(),
                DownloadStatus::Downloading => r#"<span class="pill" style="background:rgba(56,189,248,0.16);color:#38BDF8;">Scaricamento...</span>"#.to_string(),
                DownloadStatus::Completed => r#"<span class="pill" style="background:rgba(16,185,129,0.18);color:#34D399;">Completato</span>"#.to_string(),
                DownloadStatus::Failed(err) => format!(r#"<span class="pill" style="background:rgba(239,68,68,0.16);color:#F87171;">Errore: {}</span>"#, escape_html(err)),
            };
            let pct = if dl.total_bytes > 0 {
                ((dl.downloaded_bytes as f64 / dl.total_bytes as f64) * 100.0).clamp(0.0, 100.0) as u32
            } else if matches!(dl.status, DownloadStatus::Completed) {
                100
            } else {
                25
            };
            let size_label = if dl.total_bytes > 0 {
                format!("{:.2} / {:.2} MB", dl.downloaded_bytes as f64 / 1_048_576.0, dl.total_bytes as f64 / 1_048_576.0)
            } else {
                format!("{:.2} MB", dl.downloaded_bytes as f64 / 1_048_576.0)
            };

            rows.push_str(&format!(
                r##"<div class="card">
  <div class="row" style="border-bottom:none;padding:0;">
    <div style="flex:1;min-width:0;">
      <div class="label" style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
        {name} {kind_badge} {status_badge}
      </div>
      <div class="desc">{note} &bull; {size_label} &bull; Salvato in <code>{dest}</code></div>
      <div style="margin-top:8px;height:6px;background:#111216;border-radius:999px;overflow:hidden;">
        <div style="height:100%;width:{pct}%;background:linear-gradient(90deg,#7B8CFF,#10B981);"></div>
      </div>
    </div>
    <div style="display:flex;gap:8px;align-items:center;">
      <a class="btn btn-danger" href="panda://action/download-remove?id={id}">Rimuovi</a>
    </div>
  </div>
</div>"##,
                name = escape_html(&dl.filename),
                kind_badge = kind_badge,
                status_badge = status_badge,
                note = escape_html(&dl.detail_note),
                size_label = size_label,
                dest = escape_html(&dl.dest_path),
                pct = pct,
                id = url_encode(&dl.id),
            ));
        }

        if rows.is_empty() {
            rows = r#"<div class="card" style="text-align:center;color:var(--muted);">Nessun download attivo. Avvia un link HTTP multiconnessione, un collegamento <code>magnet:?</code> o carica un file <code>.torrent</code>.</div>"#.to_string();
        }

        format!(
            r##"<!DOCTYPE html>
<html lang="it">
<head>
  <meta charset="UTF-8">
  <title>Download — IlPanda</title>
  {styles}
  <script>
    function startDownload() {{
      const u = document.getElementById('dlUrl').value.trim();
      const c = document.getElementById('dlConns').value;
      if (u) {{
        window.location.href = 'panda://action/download-start?url=' + encodeURIComponent(u) + '&conns=' + encodeURIComponent(c);
      }}
    }}
  </script>
</head>
<body>
  <div class="container">
    <div class="card">
      <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:12px;">
        <div>
          <h1 style="margin:0;">Gestore Download (HTTP Multiconnessione &amp; Torrent/Magnet)</h1>
          <p style="color:var(--muted);margin:4px 0 0 0;">Cartella predefinita: <code>{dl_dir}</code> &bull; Accelerazione parallela fino a 16 connessioni.</p>
        </div>
        <div style="display:flex;gap:8px;">
          <a class="btn" href="panda://action/download-torrent-file">+ Apri .torrent</a>
          <a class="btn" href="panda://downloads">Aggiorna stato</a>
          <a class="btn btn-danger" href="panda://action/download-clear">Pulisci completati</a>
        </div>
      </div>
      <div style="display:flex;gap:10px;flex-wrap:wrap;margin-top:16px;">
        <input id="dlUrl" type="text" placeholder="Incolla URL file https://... oppure magnet:?xt=urn:btih:..." style="flex:1;min-width:260px;" />
        <select id="dlConns" style="min-width:165px;">
          <option value="8" selected>8 connessioni</option>
          <option value="16">16 connessioni</option>
          <option value="4">4 connessioni</option>
          <option value="2">2 connessioni</option>
        </select>
        <button class="btn btn-primary" onclick="startDownload()">Avvia Download</button>
      </div>
    </div>
    {rows}
  </div>
</body>
</html>"##,
            styles = Self::base_styles(config),
            dl_dir = escape_html(&config.general.download_dir),
            rows = rows,
        )
    }

    fn render_welcome(config: &MasterConfig, workspace: &WorkspaceStore) -> String {
        let mut prof_cards = String::new();
        let gradients = [
            "linear-gradient(135deg, #EC4899 0%, #8B5CF6 55%, #3B82F6 100%)",
            "linear-gradient(135deg, #10B981 0%, #0EA5E9 100%)",
            "linear-gradient(135deg, #F59E0B 0%, #EF4444 100%)",
            "linear-gradient(135deg, #6366F1 0%, #06B6D4 100%)",
        ];
        for (i, p) in workspace.profiles.iter().filter(|p| !p.is_temporary).enumerate() {
            let grad = gradients[i % gradients.len()];
            let initial = p
                .name
                .chars()
                .next()
                .unwrap_or('U')
                .to_uppercase()
                .to_string();
            let del_html = format!(
                r#"<a class="w-card-dots" title="Elimina profilo" href="panda://action/profile-delete?id={id}" onclick="event.stopPropagation();">&times;</a>"#,
                id = url_encode(&p.id)
            );
            prof_cards.push_str(&format!(
                r##"<a class="w-card" href="panda://action/profile-select-start?id={id}">
  {del_html}
  <div class="w-title">{name}</div>
  <div class="w-avatar" style="background:{grad};"><span>{initial}</span></div>
</a>"##,
                id = url_encode(&p.id),
                del_html = del_html,
                name = escape_html(&p.name),
                grad = grad,
                initial = escape_html(&initial),
            ));
        }
        let chk = if config.general.show_profile_picker_on_startup {
            "checked"
        } else {
            ""
        };
        let empty_hint = if workspace.profiles.iter().all(|p| p.is_temporary) {
            r#"<div style="margin-top:18px;font-size:0.86em;color:#9CA3AF;">Nessun utente configurato: crea il tuo profilo con <strong>+ Aggiungi</strong> oppure avvia in <strong>Modalit&agrave; ospite (Solo RAM)</strong>.</div>"#
        } else {
            ""
        };

        format!(
            r##"<!DOCTYPE html>
<html lang="it">
<head>
  <meta charset="UTF-8">
  <title>Chi usa IlPanda?</title>
  {styles}
  <style>
    body {{
      background: #18181D; color: #F3F4F6; min-height: 100vh;
      display: flex; flex-direction: column; justify-content: space-between;
    }}
    .w-center {{
      flex: 1; display: flex; flex-direction: column; align-items: center; justify-content: center;
      padding: 40px 24px 20px 24px; text-align: center;
      animation: fadeSlideUp 220ms cubic-bezier(0.16, 1, 0.3, 1);
    }}
    .w-emblem {{ display: flex; align-items: center; justify-content: center; }}
    .w-emblem img {{ width: 60px; height: 60px; border-radius: 15px; box-shadow: 0 8px 24px rgba(0,0,0,0.48); }}
    .w-center h1 {{ margin: 16px 0 10px 0; font-size: 1.75em; font-weight: 700; letter-spacing: -0.02em; }}
    .w-sub {{
      max-width: 470px; margin: 0 auto 36px auto;
      color: #9CA3AF; font-size: 0.92em; line-height: 1.5;
    }}
    .w-grid {{
      display: flex; flex-wrap: wrap; justify-content: center; gap: 18px;
      max-width: 860px;
    }}
    .w-card, .w-add-card {{
      position: relative; width: 170px; height: 196px;
      background: #202128; border: 1px solid rgba(255,255,255,0.08);
      border-radius: 12px; display: flex; flex-direction: column;
      align-items: center; justify-content: center; gap: 18px;
      color: #F3F4F6; cursor: pointer; text-decoration: none;
      transition: transform 150ms ease, border-color 150ms ease, background-color 150ms ease;
    }}
    .w-card:hover, .w-add-card:hover {{
      transform: translateY(-3px); border-color: #7B8CFF; background: #262730;
    }}
    .w-add-card {{ background: transparent; border: 1px dashed rgba(255,255,255,0.22); }}
    .w-card-dots {{
      position: absolute; top: 8px; right: 10px; color: #8E929F;
      font-size: 15px; line-height: 1; padding: 2px 6px; border-radius: 6px;
    }}
    .w-card-dots:hover {{ background: rgba(239,68,68,0.22); color: #F87171; }}
    .w-title {{ font-size: 0.96em; font-weight: 600; max-width: 144px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }}
    .w-avatar {{
      width: 78px; height: 78px; border-radius: 50%;
      display: flex; align-items: center; justify-content: center;
      box-shadow: 0 8px 22px rgba(0,0,0,0.35);
      font-size: 1.65em; font-weight: 800; color: #FFFFFF;
    }}
    .w-plus {{
      width: 74px; height: 74px; border-radius: 50%;
      background: rgba(255,255,255,0.16); display: flex; align-items: center; justify-content: center;
      color: #E5E7EB;
    }}
    .w-bottom {{
      display: flex; align-items: center; justify-content: space-between;
      padding: 20px 36px; font-size: 0.88em; color: #D1D5DB;
    }}
    .w-guest {{
      display: inline-flex; align-items: center; gap: 8px;
      color: #D1D5DB; padding: 7px 12px; border-radius: 8px; font-weight: 500;
    }}
    .w-guest:hover {{ background: rgba(255,255,255,0.07); color: #FFFFFF; }}
    .w-check {{ display: inline-flex; align-items: center; gap: 8px; cursor: pointer; }}
    .w-check input {{ accent-color: #7B8CFF; width: 16px; height: 16px; cursor: pointer; }}
    .w-modal-bg {{
      position: fixed; inset: 0; background: rgba(0,0,0,0.62); backdrop-filter: blur(6px);
      display: none; align-items: center; justify-content: center; z-index: 99;
    }}
    .w-modal-bg.open {{ display: flex; }}
    .w-modal {{
      width: 340px; background: #1E2028; border: 1px solid rgba(255,255,255,0.12);
      border-radius: 14px; padding: 20px; text-align: left;
      box-shadow: 0 18px 44px rgba(0,0,0,0.55); display: flex; flex-direction: column; gap: 12px;
    }}
    .w-modal h3 {{ margin: 0; font-size: 1.05em; }}
  </style>
  <script>
    function openNewProfileModal() {{
      document.getElementById('wModal').classList.add('open');
      setTimeout(() => document.getElementById('wProfName').focus(), 20);
    }}
    function closeNewProfileModal() {{
      document.getElementById('wModal').classList.remove('open');
    }}
    function submitNewProfile() {{
      const inp = document.getElementById('wProfName');
      const name = (inp ? inp.value.trim() : '') || 'Utente';
      window.location.href = 'panda://action/profile-create?name=' + encodeURIComponent(name) + '&temp=0&start=1';
    }}
    function toggleStartupPicker(checked) {{
      window.location.href = 'panda://action/set?key=general.show_profile_picker&val=' + (checked ? 'true' : 'false') + '&return=welcome';
    }}
  </script>
</head>
<body>
  <div class="w-center">
    <div class="w-emblem"><img src="{icon_uri}" alt="IlPanda" /></div>
    <h1>Chi usa IlPanda?</h1>
    <p class="w-sub">Con i profili IlPanda puoi separare spazi di lavoro, segnalibri, cookie e sessioni temporanee per lavoro, studio o svago.</p>
    <div class="w-grid">
      <a class="w-card" href="panda://action/profile-select-start?temp=1">
        <div class="w-title">Guest</div>
        <div class="w-avatar" style="background:linear-gradient(135deg,#374151 0%,#111827 100%);"><span>G</span></div>
      </a>
      {prof_cards}
      <button class="w-add-card" onclick="openNewProfileModal()">
        <div class="w-title">Aggiungi</div>
        <div class="w-plus">{ico_plus}</div>
      </button>
    </div>
    {empty_hint}
  </div>
  <div class="w-bottom">
    <a class="w-guest" href="panda://action/profile-select-start?temp=1">{ico_user} <span>Modalit&agrave; ospite (Solo RAM)</span></a>
    <label class="w-check"><input type="checkbox" {chk} onchange="toggleStartupPicker(this.checked)" /> <span>Mostra all'avvio</span></label>
  </div>
  <div id="wModal" class="w-modal-bg" onclick="if(event.target===this)closeNewProfileModal()">
    <div class="w-modal">
      <h3>Nuovo profilo utente</h3>
      <input id="wProfName" type="text" placeholder="Nome profilo (es. Personale, Lavoro)" onkeydown="if(event.key==='Enter')submitNewProfile()" />
      <div style="display:flex;justify-content:flex-end;gap:8px;">
        <button class="btn" onclick="closeNewProfileModal()">Annulla</button>
        <button class="btn btn-primary" onclick="submitNewProfile()">Crea ed entra</button>
      </div>
    </div>
  </div>
</body>
</html>"##,
            styles = Self::base_styles(config),
            icon_uri = Self::browser_icon_data_uri(),
            ico_plus = Self::svg_icon("plus"),
            ico_user = Self::svg_icon("user"),
            prof_cards = prof_cards,
            empty_hint = empty_hint,
            chk = chk,
        )
    }

    fn render_extensions(config: &MasterConfig, extensions: &[InstalledExtension]) -> String {
        let mut cards = String::new();
        for ext in extensions {
            let badge = match ext.source {
                ExtensionSource::ChromeCrx => "Chrome .crx",
                ExtensionSource::FirefoxXpi => "Firefox .xpi",
                ExtensionSource::Unpacked => "Unpacked",
                ExtensionSource::NativeSystem => "Circuito Nativo",
            };
            let initial = ext.name.chars().next().unwrap_or('E').to_uppercase().to_string();
            let toggle_html = if ext.immutable {
                r#"<span class="pill">PROTETTA</span>"#.to_string()
            } else {
                let target_url = format!(
                    "panda://action/toggle-extension?id={id}&enabled={en}",
                    id = url_encode(&ext.id),
                    en = if ext.enabled { "false" } else { "true" }
                );
                Self::toggle_switch(ext.enabled, &format!("window.location.href='{}'", target_url))
            };
            let actions_left = if ext.immutable {
                r#"<a class="ext-pill-btn" href="panda://shield">Dettagli</a>"#.to_string()
            } else {
                format!(
                    r#"<a class="ext-pill-btn" href="panda://permissions">Permessi</a><a class="ext-pill-btn ext-pill-danger" href="panda://action/remove-extension?id={id}">Rimuovi</a>"#,
                    id = url_encode(&ext.id)
                )
            };

            cards.push_str(&format!(
                r#"<div class="ext-card" data-search="{search_key}">
  <div class="ext-card-top">
    <div class="ext-icon">{initial}</div>
    <div class="ext-meta">
      <div class="ext-title">{name} <span class="ext-ver">{ver}</span></div>
      <div class="ext-desc">{desc}</div>
      <div class="ext-id">ID: <code>{id}</code> &bull; {badge} (MV{mv})</div>
    </div>
  </div>
  <div class="ext-card-foot">
    <div style="display:flex;gap:8px;align-items:center;">{actions_left}</div>
    <div>{toggle_html}</div>
  </div>
</div>"#,
                search_key = escape_html(&format!("{} {} {}", ext.name, ext.description, ext.id).to_lowercase()),
                initial = escape_html(&initial),
                name = escape_html(&ext.name),
                ver = escape_html(&ext.version),
                desc = escape_html(&ext.description),
                id = escape_html(&ext.id),
                badge = badge,
                mv = ext.manifest_version,
                actions_left = actions_left,
                toggle_html = toggle_html,
            ));
        }

        format!(
            r##"<!DOCTYPE html>
<html lang="it">
<head>
  <meta charset="UTF-8">
  <title>Estensioni — IlPanda</title>
  {styles}
  <style>
    :root {{ --accent: #7B8CFF; }}
    body {{ background: #141418; color: #F3F4F6; }}
    .ext-shell {{ max-width: 1180px; margin: 0 auto; padding: 20px 28px 48px 28px; animation: fadeSlideUp 180ms cubic-bezier(0.16, 1, 0.3, 1); }}
    .ext-header {{
      display: grid; grid-template-columns: 220px 1fr 220px; align-items: center; gap: 16px;
      margin-bottom: 18px;
    }}
    .ext-brand {{ display: flex; align-items: center; gap: 10px; font-size: 1.25em; font-weight: 700; }}
    .ext-search-box {{
      display: flex; align-items: center; gap: 10px;
      background: #1C1C22; border: 1.5px solid #2D2F3A; border-radius: 10px; padding: 8px 14px;
    }}
    .ext-search-box:focus-within {{ border-color: #7B8CFF; box-shadow: 0 0 0 3px rgba(123,140,255,0.16); }}
    .ext-search-box input {{ flex: 1; background: transparent; border: none; color: #F3F4F6; padding: 0; outline: none; box-shadow: none; }}
    .ext-search-box input:focus {{ box-shadow: none; }}
    .ext-dev {{ display: flex; align-items: center; justify-content: flex-end; gap: 10px; font-size: 0.88em; color: #D1D5DB; }}
    .ext-toolbar {{
      display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 10px;
      padding: 12px 16px; background: #1A1B21; border: 1px solid #292B36; border-radius: 12px; margin-bottom: 24px;
    }}
    .store-pill {{
      display: inline-flex; align-items: center; gap: 7px; padding: 7px 14px; border-radius: 999px;
      border: 1px solid #353846; background: #22232B; color: #E5E7EB; font-size: 0.84em; font-weight: 600; cursor: pointer;
    }}
    .store-pill:hover {{ border-color: #7B8CFF; color: #FFFFFF; }}
    .store-pill-accent {{ background: rgba(123,140,255,0.16); border-color: rgba(123,140,255,0.45); color: #C7D2FE; }}
    .ext-url-bar {{ display: flex; gap: 8px; flex: 1; min-width: 280px; }}
    .ext-url-bar input {{ flex: 1; border-radius: 999px; padding: 7px 14px; }}
    .ext-grid {{
      display: grid; grid-template-columns: repeat(auto-fill, minmax(320px, 1fr)); gap: 16px;
    }}
    .ext-card {{
      background: #1C1C22; border: 1px solid #2A2B36; border-radius: 12px; padding: 16px;
      display: flex; flex-direction: column; justify-content: space-between; gap: 14px;
      transition: border-color 150ms ease;
    }}
    .ext-card:hover {{ border-color: rgba(123,140,255,0.42); }}
    .ext-card-top {{ display: flex; gap: 14px; align-items: flex-start; }}
    .ext-icon {{
      width: 42px; height: 42px; border-radius: 10px; flex-shrink: 0;
      background: linear-gradient(135deg, #7B8CFF 0%, #4F46E5 100%);
      display: flex; align-items: center; justify-content: center;
      font-weight: 800; font-size: 1.15em; color: #FFFFFF;
    }}
    .ext-meta {{ min-width: 0; flex: 1; }}
    .ext-title {{ font-weight: 700; font-size: 0.96em; color: #F9FAFB; }}
    .ext-ver {{ font-weight: 400; color: #9CA3AF; font-size: 0.88em; margin-left: 4px; }}
    .ext-desc {{ font-size: 0.83em; color: #9CA3AF; margin-top: 4px; line-height: 1.4; }}
    .ext-id {{ font-size: 0.75em; color: #717684; margin-top: 6px; word-break: break-all; }}
    .ext-card-foot {{ display: flex; align-items: center; justify-content: space-between; padding-top: 10px; border-top: 1px solid #272833; }}
    .ext-pill-btn {{
      padding: 5px 13px; border-radius: 999px; border: 1px solid #353846;
      color: #E5E7EB; font-size: 0.80em; font-weight: 600;
    }}
    .ext-pill-btn:hover {{ border-color: #7B8CFF; color: #FFFFFF; }}
    .ext-pill-danger:hover {{ border-color: #F87171; color: #F87171; }}
    @media (max-width: 820px) {{ .ext-header {{ grid-template-columns: 1fr; }} }}
  </style>
  <script>
    function filterExts(q) {{
      const s = (q || '').trim().toLowerCase();
      document.querySelectorAll('.ext-card').forEach(c => {{
        const txt = c.getAttribute('data-search') || '';
        c.style.display = (!s || txt.includes(s)) ? '' : 'none';
      }});
    }}
    function installFromStoreUrl() {{
      const val = document.getElementById('storeUrlInput').value.trim();
      if (val) {{
        window.location.href = 'panda://action/install-store?url=' + encodeURIComponent(val);
      }}
    }}
  </script>
</head>
<body>
  <div class="ext-shell">
    <div class="ext-header">
      <div class="ext-brand">{ico_puz}<span>Estensioni</span></div>
      <div class="ext-search-box">
        <span style="color:#8E929F;display:flex;">{ico_src}</span>
        <input type="text" placeholder="Cerca tra le estensioni" oninput="filterExts(this.value)" />
      </div>
      <div class="ext-dev">
        <span>Modalit&agrave; sviluppatore</span>
        {sw_dev}
      </div>
    </div>

    <div class="ext-toolbar">
      <div style="display:flex;gap:8px;flex-wrap:wrap;">
        <a class="store-pill store-pill-accent" href="https://chromewebstore.google.com/">Chrome Web Store</a>
        <a class="store-pill store-pill-accent" href="https://addons.mozilla.org/">Firefox Add-ons</a>
        <a class="store-pill" href="panda://action/install-extension">+ Carica .crx / .xpi</a>
      </div>
      <div class="ext-url-bar">
        <input id="storeUrlInput" type="text" placeholder="Incolla link Chrome Web Store o addons.mozilla.org..." />
        <button class="store-pill store-pill-accent" onclick="installFromStoreUrl()">Installa</button>
      </div>
    </div>

    <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:14px;">
      <span style="font-size:0.95em;font-weight:600;color:#E5E7EB;">Tutte le estensioni ({ext_count})</span>
      <span style="font-size:0.82em;color:#9CA3AF;">Apri uno Store qui sopra: comparir&agrave; il tasto &laquo;+ Aggiungi a IlPanda&raquo;</span>
    </div>

    <div class="ext-grid">
      {cards}
    </div>
  </div>
</body>
</html>"##,
            styles = Self::base_styles(config),
            ico_puz = Self::svg_icon("puzzle"),
            ico_src = Self::svg_icon("search"),
            sw_dev = Self::toggle_switch(true, ""),
            ext_count = extensions.len(),
            cards = cards,
        )
    }

    fn render_about(config: &MasterConfig, active_containers: usize) -> String {
        format!(
            r#"<!DOCTYPE html>
<html lang="it">
<head><meta charset="UTF-8"><title>Informazioni — IlPanda</title>{styles}</head>
<body>
  <div class="container">
    <div class="card">
      <div class="pill">Architettura {engine} v1.0.0 &bull; 100% Rust</div>
      <h1 style="margin:12px 0 6px 0;">IlPanda Browser</h1>
      <p style="color:var(--muted);">
        Progettato da <strong>{author}</strong> sotto licenza <strong>{license}</strong>.<br>
        <strong>Identificativo App (Flatpak):</strong> <code>{app_id}</code><br>
        <strong>Container Sandbox Attivi:</strong> {active_containers}
      </p>
      <p>
        L'architettura originale <strong>Must</strong> unisce isolamento per origine e sospensione delle schede,
        motore filtri first-party <strong>Must Shield</strong> e scudo anti-fingerprinting in Rust con impronta RAM minima.
      </p>
      <div style="display:flex;gap:12px;flex-wrap:wrap;margin-top:16px;">
        <a class="kofi-btn" href="{kofi}">Supporta {author} su Ko-fi</a>
        <a class="btn" href="{repo}">Repository GitHub</a>
        <a class="btn" href="panda://settings">Impostazioni</a>
      </div>
    </div>
  </div>
</body>
</html>"#,
            styles = Self::base_styles(config),
            engine = ENGINE_NAME,
            author = AUTHOR,
            license = LICENSE_NAME,
            app_id = APP_ID,
            active_containers = active_containers,
            kofi = KOFI_URL,
            repo = REPO_URL,
        )
    }

    fn render_security(config: &MasterConfig, active_containers: usize) -> String {
        format!(
            r#"<!DOCTYPE html>
<html lang="it">
<head><meta charset="UTF-8"><title>Sicurezza &amp; Must Shield — IlPanda</title>{styles}</head>
<body>
  <div class="container">
    <div class="card">
      <h1 style="margin:0 0 8px 0;display:flex;align-items:center;gap:10px;">{ico_shd} Sicurezza Container &amp; Must Shield</h1>
      <p style="color:var(--muted);">Must Shield (Circuito originale 100% Rust di {author} / {license}) &bull; Architettura {engine} Zero-Trust.</p>
      <div class="row"><div><div class="label">Container per scheda attivi</div><div class="desc">Isolamento stile Docker (Landlock LSM + VFS effimero + rlimit + PR_SET_NO_NEW_PRIVS + Canary inotify).</div></div><span class="pill">{active_containers} attivi</span></div>
      <div class="row"><div><div class="label">Must Shield Nativo</div><div class="desc">Versione v{shield_ver} (blocco domini traccianti, filtri cosmetici CSS e neutralizzazione telemetria).</div></div><span class="pill">PROTETTO</span></div>
      <div class="row"><div><div class="label">Anti-Fingerprinting &amp; HTTPS-Only</div><div class="desc">Protezione attiva contro tracciamento passivo, AudioContext silente e downgrade HTTP.</div></div><span class="pill">ATTIVO</span></div>
    </div>
  </div>
</body>
</html>"#,
            styles = Self::base_styles(config),
            ico_shd = Self::svg_icon("shield"),
            author = AUTHOR,
            license = LICENSE_NAME,
            engine = ENGINE_NAME,
            active_containers = active_containers,
            shield_ver = escape_html(&config.privacy.must_shield_version),
        )
    }

    fn render_permissions_with_data(
        config: &MasterConfig,
        extensions: &[InstalledExtension],
        permissions_map: &HashMap<String, HashMap<PermissionType, PermissionState>>,
        workspace: &WorkspaceStore,
    ) -> String {
        struct PermSubject {
            subject: String,
            kind: &'static str,
            visits: u64,
            has_custom: bool,
        }

        let mut subjects: Vec<PermSubject> = Vec::new();
        if let Some(prof) = workspace.active_profile() {
            for vs in &prof.visited_sites {
                let has_custom = permissions_map.contains_key(&vs.origin);
                subjects.push(PermSubject {
                    subject: vs.origin.clone(),
                    kind: "Sito visitato",
                    visits: vs.visit_count,
                    has_custom,
                });
            }
        }
        for k in permissions_map.keys() {
            if !subjects.iter().any(|s| s.subject == *k) {
                let kind = if k.starts_with("ext:") { "Estensione" } else { "Personalizzato" };
                subjects.push(PermSubject {
                    subject: k.clone(),
                    kind,
                    visits: 0,
                    has_custom: true,
                });
            }
        }
        for ext in extensions {
            if !ext.immutable {
                let ek = format!("ext:{}", ext.id);
                if !subjects.iter().any(|s| s.subject == ek) {
                    subjects.push(PermSubject {
                        subject: ek,
                        kind: "Estensione",
                        visits: 0,
                        has_custom: false,
                    });
                }
            }
        }
        if subjects.is_empty() {
            if let Some(prof) = workspace.active_profile() {
                for fld in &prof.folders {
                    for bm in &fld.bookmarks {
                        if let Ok(u) = url::Url::parse(&bm.url) {
                            if let Some(h) = u.host_str() {
                                let origin = format!("{}://{}", u.scheme(), h);
                                if !subjects.iter().any(|s| s.subject == origin) {
                                    subjects.push(PermSubject {
                                        subject: origin,
                                        kind: "Preferito",
                                        visits: 0,
                                        has_custom: false,
                                    });
                                }
                            }
                        }
                    }
                }
            }
        }

        let mut blocks = String::new();
        for (idx, item) in subjects.iter().enumerate() {
            let perms = permissions_map.get(&item.subject);
            let configured_count = perms.map(|m| m.len()).unwrap_or(0);
            let mut rows = String::new();
            for p in PermissionType::all_user_facing() {
                let cur = perms
                    .and_then(|m| m.get(p))
                    .map(|s| s.key())
                    .unwrap_or("simulated_fake");
                let sel = |k: &str| if cur == k { "selected" } else { "" };
                rows.push_str(&format!(
                    r##"<div class="perm-cell">
  <span class="perm-name">{label}</span>
  <select onchange="setPerm('{subj_js}', '{pkey}', this.value)">
    <option value="always_allow" {sa}>Consenti sempre</option>
    <option value="allow_once" {so}>Consenti solo una volta</option>
    <option value="always_deny" {sd}>Non consentire</option>
    <option value="simulated_fake" {sf}>Simula (Dati falsi coerenti)</option>
  </select>
</div>"##,
                    label = p.label_it(),
                    subj_js = escape_html(&escape_js_single_quoted(&item.subject)),
                    pkey = p.key(),
                    sa = sel("always_allow"),
                    so = sel("allow_once"),
                    sd = sel("always_deny"),
                    sf = sel("simulated_fake"),
                ));
            }

            let open_attr = if idx < 2 { "open" } else { "" };
            let visit_badge = if item.visits > 0 {
                format!(r#"<span class="pill" style="background:rgba(123,140,255,0.14);color:#A5B4FC;">{} visite</span>"#, item.visits)
            } else {
                String::new()
            };
            let custom_badge = if configured_count > 0 {
                format!(r#"<span class="pill">{} personalizzati</span>"#, configured_count)
            } else {
                r#"<span class="pill" style="background:rgba(255,255,255,0.06);color:#9CA3AF;">Simula (Predefinito)</span>"#.to_string()
            };
            let filter_tag = if item.kind == "Estensione" {
                "ext"
            } else if item.has_custom {
                "custom"
            } else {
                "recent"
            };

            blocks.push_str(&format!(
                r#"<details class="perm-acc" data-filter="{filter_tag}" data-search="{search_key}" {open_attr}>
  <summary class="perm-summary">
    <div style="display:flex;align-items:center;gap:10px;min-width:0;">
      <strong style="overflow:hidden;text-overflow:ellipsis;">{subj}</strong>
      <span class="pill">{kind}</span>
      {visit_badge}
    </div>
    <div style="display:flex;align-items:center;gap:8px;">{custom_badge}</div>
  </summary>
  <div class="perm-grid">{rows}</div>
</details>"#,
                filter_tag = filter_tag,
                search_key = escape_html(&item.subject.to_lowercase()),
                open_attr = open_attr,
                subj = escape_html(&item.subject),
                kind = item.kind,
                visit_badge = visit_badge,
                custom_badge = custom_badge,
                rows = rows,
            ));
        }

        if blocks.is_empty() {
            blocks = r#"<div class="card" style="text-align:center;color:var(--muted);">Nessun sito visitato ancora in questo profilo. Naviga su un sito web oppure aggiungilo qui sopra per personalizzarne i permessi.</div>"#.to_string();
        }

        format!(
            r##"<!DOCTYPE html>
<html lang="it">
<head>
  <meta charset="UTF-8">
  <title>Permessi — IlPanda</title>
  {styles}
  <style>
    :root {{ --accent: #7B8CFF; }}
    body {{ background: #141418; }}
    .perm-top {{
      display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 12px;
      margin-bottom: 18px;
    }}
    .perm-filters {{ display: flex; gap: 8px; flex-wrap: wrap; margin-bottom: 18px; align-items: center; }}
    .f-pill {{
      padding: 6px 14px; border-radius: 999px; border: 1px solid #2E303D; background: #1C1C22;
      color: #9CA3AF; font-size: 0.84em; font-weight: 600; cursor: pointer;
    }}
    .f-pill.active, .f-pill:hover {{ border-color: #7B8CFF; color: #FFFFFF; background: rgba(123,140,255,0.14); }}
    .perm-acc {{
      background: #1C1C22; border: 1px solid #2A2B36; border-radius: 11px; margin-bottom: 10px;
      overflow: hidden;
    }}
    .perm-summary {{
      list-style: none; cursor: pointer; padding: 14px 18px;
      display: flex; align-items: center; justify-content: space-between; gap: 12px;
    }}
    .perm-summary:hover {{ background: rgba(255,255,255,0.03); }}
    .perm-grid {{
      display: grid; grid-template-columns: repeat(auto-fit, minmax(310px, 1fr)); gap: 10px;
      padding: 4px 18px 16px 18px; border-top: 1px solid #272833;
    }}
    .perm-cell {{
      display: flex; align-items: center; justify-content: space-between; gap: 10px;
      padding: 8px 10px; border-radius: 8px; background: #15161B; border: 1px solid #262730;
    }}
    .perm-name {{ font-size: 0.86em; font-weight: 600; color: #E5E7EB; }}
  </style>
  <script>
    let activeFilter = 'all';
    function setPerm(subj, perm, state) {{
      window.location.href = 'panda://action/perm?subject=' + encodeURIComponent(subj) + '&perm=' + encodeURIComponent(perm) + '&state=' + encodeURIComponent(state);
    }}
    function addSitePerm() {{
      const val = document.getElementById('newSite').value.trim();
      if (val) setPerm(val, 'geolocation', 'simulated_fake');
    }}
    function applyFilter(kind, btn) {{
      activeFilter = kind;
      document.querySelectorAll('.f-pill').forEach(b => b.classList.remove('active'));
      if (btn) btn.classList.add('active');
      filterPerms();
    }}
    function filterPerms() {{
      const q = (document.getElementById('permSearch').value || '').trim().toLowerCase();
      document.querySelectorAll('.perm-acc').forEach(el => {{
        const tag = el.getAttribute('data-filter');
        const txt = el.getAttribute('data-search') || '';
        const okKind = (activeFilter === 'all') || (tag === activeFilter);
        const okText = !q || txt.includes(q);
        el.style.display = (okKind && okText) ? '' : 'none';
      }});
    }}
  </script>
</head>
<body>
  <div class="container">
    <div class="perm-top">
      <div>
        <h1 style="margin:0;display:flex;align-items:center;gap:10px;">{ico_sliders} Gestore Permessi (Siti &amp; Estensioni)</h1>
        <p style="color:var(--muted);margin:4px 0 0 0;">Siti visitati di recente, frequenti e personalizzati. Modalit&agrave; predefinita: <strong>Simula (Dati falsi coerenti)</strong>.</p>
      </div>
      <div style="display:flex;gap:8px;">
        <input id="newSite" type="text" placeholder="https://esempio.com" />
        <button class="btn btn-primary" onclick="addSitePerm()">+ Aggiungi Sito</button>
      </div>
    </div>

    <div class="perm-filters">
      <input id="permSearch" type="text" placeholder="Cerca siti o permessi..." oninput="filterPerms()" style="flex:1;min-width:220px;" />
      <button class="f-pill active" onclick="applyFilter('all', this)">Tutti</button>
      <button class="f-pill" onclick="applyFilter('recent', this)">Recenti &amp; Frequenti</button>
      <button class="f-pill" onclick="applyFilter('custom', this)">Personalizzati</button>
      <button class="f-pill" onclick="applyFilter('ext', this)">Estensioni</button>
    </div>

    {blocks}
  </div>
</body>
</html>"##,
            styles = Self::base_styles(config),
            ico_sliders = Self::svg_icon("sliders"),
            blocks = blocks,
        )
    }

    fn render_vault_with_data(
        config: &MasterConfig,
        unlocked: bool,
        entries: &[VaultEntryView],
    ) -> String {
        let body = if !unlocked {
            let unlock_ui = match config.vault.unlock_mode {
                VaultUnlockMode::MasterPassword => {
                    r##"<p style="color:var(--muted);">La cassaforte è cifrata con <strong>ChaCha20-Poly1305 (RFC 8439)</strong> e <strong>PBKDF2-HMAC-SHA256</strong>. Inserisci la Master Password (al primo avvio imposta la tua password).</p>
<div style="display:flex;gap:10px;margin-top:14px;">
  <input id="mpw" type="password" placeholder="Master Password..." style="flex:1;" />
  <button class="btn btn-primary" onclick="unlockVault()">Sblocca Cassaforte</button>
</div>"##
                }
                VaultUnlockMode::ExplicitUserApproval => {
                    r##"<p style="color:var(--muted);">Modalità <strong>Autorizzazione Esplicita</strong> attiva. Le password rimangono cifrate su disco fino al tuo clic di conferma.</p>
<button class="btn btn-primary" onclick="window.location.href='panda://action/vault-unlock?approve=1'">Autorizza e Sblocca Ora</button>"##
                }
            };
            format!(
                r#"<div class="card"><h1 style="display:flex;align-items:center;gap:10px;">{} Cassaforte Password Bloccata</h1>{}</div>"#,
                Self::svg_icon("lock"),
                unlock_ui
            )
        } else {
            let mut rows = String::new();
            for e in entries {
                rows.push_str(&format!(
                    r#"<div class="row">
  <div><div class="label">{dom}</div><div class="desc">Utente: <code>{usr}</code> &bull; Password: <code>{pwd}</code></div></div>
  <span class="pill">ChaCha20-Poly1305</span>
</div>"#,
                    dom = escape_html(&e.domain),
                    usr = escape_html(&e.username),
                    pwd = escape_html(&e.password),
                ));
            }
            if rows.is_empty() {
                rows = "<p style=\"color:var(--muted);\">Nessuna password salvata nella cassaforte.</p>".to_string();
            }
            format!(
                r##"<div class="card">
  <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:14px;">
    <h1 style="margin:0;display:flex;align-items:center;gap:10px;">{ico_lock} Cassaforte Sbloccata</h1>
    <a class="btn btn-danger" href="panda://action/vault-lock">Blocca &amp; Pulisci RAM</a>
  </div>
  <div style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:16px;">
    <input id="vdom" type="text" placeholder="Sito (es. github.com)" />
    <input id="vusr" type="text" placeholder="Username / Email" />
    <input id="vpwd" type="password" placeholder="Password" />
    <button class="btn btn-primary" onclick="addCred()">+ Salva Password</button>
  </div>
  {rows}
</div>"##,
                ico_lock = Self::svg_icon("lock"),
                rows = rows
            )
        };

        format!(
            r##"<!DOCTYPE html>
<html lang="it">
<head>
  <meta charset="UTF-8">
  <title>Cassaforte Password — IlPanda</title>
  {styles}
  <script>
    function unlockVault() {{
      const p = document.getElementById('mpw').value;
      window.location.href = 'panda://action/vault-unlock?password=' + encodeURIComponent(p);
    }}
    function addCred() {{
      const d = document.getElementById('vdom').value.trim();
      const u = document.getElementById('vusr').value.trim();
      const p = document.getElementById('vpwd').value;
      if (d && u && p) {{
        window.location.href = 'panda://action/vault-add?domain=' + encodeURIComponent(d) + '&user=' + encodeURIComponent(u) + '&pass=' + encodeURIComponent(p);
      }}
    }}
  </script>
</head>
<body><div class="container">{body}</div></body>
</html>"##,
            styles = Self::base_styles(config),
            body = body,
        )
    }
}

fn escape_html(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#x27;")
}

fn escape_js_single_quoted(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('\'', "\\'")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
        .replace('\r', "\\r")
        .replace('<', "\\x3c")
        .replace('>', "\\x3e")
}

fn url_encode(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}
