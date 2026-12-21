#![forbid(unsafe_code)]

//! IlPanda Must UI Engine — Adaptive Chromatic System, GTK Theme CSS & Internal Pages
//!
//! Copyright (C) 2026 d4ruerk <https://github.com/d4ruerk/IlPanda>
//! Licensed under the GNU General Public License v3.0.

use ilpanda_core::config::{
    MasterConfig, SandboxMode, SearchEngine, SidebarPosition, StartupBehavior, TabLayout,
    ThemeMode, VaultUnlockMode, WebSecurityProfile,
};
use ilpanda_core::downloads::{DownloadItem, DownloadStatus};
use ilpanda_core::news::{NewsItem, NEWS_CATEGORIES, NEWS_LANGUAGES};
use ilpanda_core::permissions::{PermissionState, PermissionType};
use ilpanda_core::translator::LanguagePackInfo;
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
        out.push(if chunk.len() > 1 {
            TABLE[((n >> 6) & 63) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(n & 63) as usize] as char
        } else {
            '='
        });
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebAppView {
    pub id: String,
    pub name: String,
    pub start_url: String,
    pub isolated: bool,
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
        if !cleaned.is_ascii() || !cleaned.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        if cleaned.len() == 6 || cleaned.len() == 8 {
            let r = u8::from_str_radix(&cleaned[0..2], 16).ok()?;
            let g = u8::from_str_radix(&cleaned[2..4], 16).ok()?;
            let b = u8::from_str_radix(&cleaned[4..6], 16).ok()?;
            Some(Self { r, g, b })
        } else if cleaned.len() == 3 || cleaned.len() == 4 {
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
            r: (self.r as f64 + (255.0 - self.r as f64) * f)
                .round()
                .clamp(0.0, 255.0) as u8,
            g: (self.g as f64 + (255.0 - self.g as f64) * f)
                .round()
                .clamp(0.0, 255.0) as u8,
            b: (self.b as f64 + (255.0 - self.b as f64) * f)
                .round()
                .clamp(0.0, 255.0) as u8,
        }
    }

    pub fn blend(&self, other: &Self, t: f64) -> Self {
        let k = t.clamp(0.0, 1.0);
        Self {
            r: (self.r as f64 * (1.0 - k) + other.r as f64 * k)
                .round()
                .clamp(0.0, 255.0) as u8,
            g: (self.g as f64 * (1.0 - k) + other.g as f64 * k)
                .round()
                .clamp(0.0, 255.0) as u8,
            b: (self.b as f64 * (1.0 - k) + other.b as f64 * k)
                .round()
                .clamp(0.0, 255.0) as u8,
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
        self.generate_gtk_css_with_options(14, true)
    }

    pub fn generate_gtk_css_with_radius(&self, radius_px: u8) -> String {
        self.generate_gtk_css_with_options(radius_px, true)
    }

    pub fn generate_gtk_css_with_options(&self, _radius_px: u8, liquid_glass: bool) -> String {
        let base_rgb =
            RgbColor::from_hex(&self.toolbar_bg).unwrap_or(RgbColor::new(0x16, 0x19, 0x24));
        let deep_slate = RgbColor::new(0x10, 0x12, 0x19);
        let soft_a = base_rgb.blend(&deep_slate, if liquid_glass { 0.45 } else { 0.68 });

        let hover_bg = if self.is_light_sidebar {
            "rgba(255, 255, 255, 0.42)"
        } else if liquid_glass {
            "rgba(255, 255, 255, 0.14)"
        } else {
            "rgba(255, 255, 255, 0.10)"
        };
        let pill_border = if self.is_light_sidebar {
            "rgba(0, 0, 0, 0.12)"
        } else if liquid_glass {
            "rgba(255, 255, 255, 0.22)"
        } else {
            "rgba(255, 255, 255, 0.10)"
        };
        let frame_bg = soft_a.to_hex();
        let topbar_bg = if liquid_glass {
            format!("rgba({}, {}, {}, 0.86)", soft_a.r, soft_a.g, soft_a.b)
        } else {
            soft_a.to_hex()
        };
        let sidebar_rgb = if self.is_light_sidebar {
            RgbColor::new(0xFC, 0xF5, 0xF7)
        } else {
            base_rgb.blend(&RgbColor::new(0x12, 0x15, 0x1E), 0.78)
        };
        let sidebar_bg = if self.is_light_sidebar {
            "rgba(252, 245, 247, 0.97)".to_string()
        } else if liquid_glass {
            format!(
                "rgba({}, {}, {}, 0.96)",
                sidebar_rgb.r, sidebar_rgb.g, sidebar_rgb.b
            )
        } else {
            sidebar_rgb.to_hex()
        };
        let sidebar_fg = if self.is_light_sidebar {
            "#18181B"
        } else {
            "#F3F5FC"
        };
        let sidebar_muted = if self.is_light_sidebar {
            "#4B5563"
        } else {
            "#B4BCD0"
        };
        let topbar_radius = if liquid_glass { "10px" } else { "0px" };
        let topbar_margin = if liquid_glass {
            "2px 6px 3px 6px"
        } else {
            "0px"
        };
        let topbar_border = if liquid_glass {
            "1px solid rgba(255, 255, 255, 0.20)"
        } else {
            "none"
        };
        let topbar_shadow = if liquid_glass {
            "0 8px 28px rgba(0, 0, 0, 0.34), inset 0 1px 0 rgba(255, 255, 255, 0.22)"
        } else {
            "none"
        };

        let sep_border = if self.is_light_sidebar {
            "rgba(0, 0, 0, 0.12)"
        } else if liquid_glass {
            "rgba(255, 255, 255, 0.16)"
        } else {
            "rgba(255, 255, 255, 0.08)"
        };
        let address_bg = if self.is_light_sidebar {
            "rgba(255, 255, 255, 0.58)"
        } else if liquid_glass {
            "rgba(10, 12, 18, 0.42)"
        } else {
            "rgba(10, 12, 18, 0.72)"
        };

        format!(
            r#"/* IlPanda Must Browser — v1.2.0 Aether Fluid & Dynamic Adaptive Chrome */
window, .must-window {{
    background-color: {frame_bg};
    color: {fg};
    font-family: "Inter", "Cantarell", "Noto Sans", sans-serif;
}}

/* Compact Floating Liquid Glass Top Chrome Bar */
.must-topbar {{
    background-color: {topbar_bg};
    color: {fg};
    padding: 3px 8px;
    margin: {topbar_margin};
    border-radius: {topbar_radius};
    border: {topbar_border};
    border-bottom: 1px solid {sep_border};
    box-shadow: {topbar_shadow};
    transition: background-color 220ms ease, border-color 220ms ease;
}}

.must-icon-btn {{
    background: transparent;
    background-image: none;
    border: 1px solid transparent;
    box-shadow: none;
    color: {fg};
    border-radius: 8px;
    padding: 2px 6px;
    min-width: 26px;
    min-height: 26px;
    font-size: 12px;
    font-weight: 600;
    transition: background-color 140ms ease, border-color 140ms ease;
}}
.must-icon-btn:hover {{
    background-color: {hover_bg};
    border-color: rgba(255, 255, 255, 0.14);
}}
.must-icon-btn-active {{
    background-color: rgba(123, 140, 255, 0.22);
    border: 1px solid rgba(123, 140, 255, 0.36);
    color: #FFFFFF;
}}

/* Unified Compact Liquid Glass URL Pill Container */
.must-url-container {{
    background-color: {address_bg};
    border: 1px solid {pill_border};
    border-radius: 999px;
    padding: 1px 8px;
    min-height: 28px;
    box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.10);
    transition: border-color 160ms ease, background-color 160ms ease, box-shadow 160ms ease;
}}
.must-url-container:focus-within {{
    border-color: rgba(139, 156, 255, 0.85);
    box-shadow: 0 0 0 3px rgba(123, 140, 255, 0.22), inset 0 1px 0 rgba(255, 255, 255, 0.14);
}}
.must-url-lock-btn, .must-url-action-btn {{
    background: transparent;
    background-image: none;
    border: none;
    box-shadow: none;
    color: {muted};
    border-radius: 999px;
    padding: 3px 7px;
    min-width: 26px;
    min-height: 26px;
    transition: background-color 130ms ease, color 130ms ease;
}}
.must-url-lock-btn:hover, .must-url-action-btn:hover {{
    background-color: {hover_bg};
    color: {fg};
}}
.must-url-entry {{
    background: transparent;
    background-image: none;
    color: {fg};
    border: none;
    border-radius: 0px;
    padding: 4px 8px;
    min-height: 28px;
    font-size: 13px;
    font-weight: 500;
    box-shadow: none;
}}
.must-url-entry:focus {{
    border: none;
    box-shadow: none;
}}

/* Fallback/Shell URL Pill */
.must-url-pill {{
    background-color: {address_bg};
    background-image: none;
    color: {fg};
    border: 1px solid {pill_border};
    border-radius: 999px;
    padding: 5px 14px;
    min-height: 30px;
    font-size: 13px;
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

/* Sidebar (High-opacity frosted surface for guaranteed legibility over any page) */
.must-sidebar {{
    background-color: {sidebar_bg};
    color: {sidebar_fg};
    padding: 8px;
    border-right: 1px solid {sep_border};
    box-shadow: 6px 0 24px rgba(0, 0, 0, 0.42);
    min-width: 248px;
}}

.must-section-header {{
    padding: 6px 4px 3px 6px;
}}
.must-section-label {{
    color: {sidebar_muted};
    font-size: 11px;
    font-weight: 700;
    letter-spacing: 0.4px;
}}
.must-section-add-btn {{
    background: transparent;
    background-image: none;
    border: none;
    box-shadow: none;
    color: {sidebar_muted};
    border-radius: 6px;
    padding: 2px 5px;
    min-width: 22px;
    min-height: 22px;
}}
.must-section-add-btn:hover {{
    background-color: {hover_bg};
    color: {sidebar_fg};
}}

/* Navigation, Workspaces, Folders & Bookmarks inside Sidebar */
.must-nav-btn {{
    background: transparent;
    background-image: none;
    border: none;
    box-shadow: none;
    color: {sidebar_fg};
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
    background-color: rgba(123, 140, 255, 0.22);
    border: 1px solid rgba(123, 140, 255, 0.50);
}}

.must-ws-btn, .must-folder-btn, .must-bm-btn {{
    background: transparent;
    background-image: none;
    border: none;
    box-shadow: none;
    color: {sidebar_fg};
    border-radius: 7px;
    padding: 5px 8px;
    font-size: 12px;
    font-weight: 500;
}}
.must-ws-btn:hover, .must-folder-btn:hover, .must-bm-btn:hover {{
    background-color: {hover_bg};
}}
.must-ws-active {{
    background-color: rgba(123, 140, 255, 0.20);
    color: {sidebar_fg};
    border-left: 2px solid #7B8CFF;
    font-weight: 700;
}}
.must-bm-btn {{
    color: {sidebar_muted};
    padding: 4px 8px 4px 18px;
}}
.must-bm-btn:hover {{
    color: {sidebar_fg};
}}

/* Active & Inactive Tab rows */
.must-tab-active {{
    background-color: #25262E;
    background-image: none;
    color: #FFFFFF;
    border: 1px solid rgba(255, 255, 255, 0.12);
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
    color: {sidebar_muted};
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

/* Top-Right Menu Popover (Flat hardware-friendly surface) */
.must-popover {{
    background-color: #191A20;
    color: #F3F4F6;
    border: 1px solid rgba(255, 255, 255, 0.10);
    border-radius: 12px;
    padding: 6px;
    box-shadow: none;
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
.must-top-tabbar {{
    background-color: {topbar_bg};
    border-bottom: 1px solid {sep_border};
    padding: 4px 10px;
}}
.must-update-banner {{
    background-color: rgba(24, 30, 52, 0.88);
    border: 1px solid rgba(139, 156, 255, 0.42);
    border-radius: 14px;
    margin: 4px 10px 4px 10px;
    padding: 7px 14px;
    color: #F4F6FC;
    box-shadow: 0 8px 24px rgba(0, 0, 0, 0.32), inset 0 1px 0 rgba(255, 255, 255, 0.16);
}}
.must-site-popover {{
    background-color: rgba(20, 23, 34, 0.90);
    color: #F3F4F6;
    border: 1px solid rgba(255, 255, 255, 0.18);
    border-radius: 18px;
    padding: 14px 16px;
    box-shadow: 0 16px 40px rgba(0, 0, 0, 0.46), inset 0 1px 0 rgba(255, 255, 255, 0.16);
}}
.must-site-title {{
    color: #FFFFFF;
    font-size: 14px;
    font-weight: 700;
}}
.must-site-sub {{
    color: #9CA3AF;
    font-size: 11.5px;
}}
.must-site-pill-btn {{
    background-color: rgba(255, 255, 255, 0.04);
    background-image: none;
    color: #93A4FF;
    border: 1px solid rgba(255, 255, 255, 0.14);
    border-radius: 999px;
    padding: 6px 14px;
    font-size: 12px;
    font-weight: 600;
    box-shadow: none;
}}
.must-site-pill-btn:hover {{
    background-color: rgba(123, 140, 255, 0.14);
    color: #FFFFFF;
}}

/* Rounded Viewport Frame (paired with 4-corner lightweight radial masks inside viewport) */
.must-viewport-frame {{
    background-color: #111216;
    border-radius: 10px;
    border: 1px solid rgba(255, 255, 255, 0.08);
    margin: 0px 6px 6px 6px;
    box-shadow: none;
}}
.must-welcome-mode {{
    border-radius: 0px;
    border: none;
    margin: 0px;
    box-shadow: none;
}}

/* Unified Liquid Glass Theme for Popovers, Menus & Dialogs (eliminates grey/white system popups) */
popover, popover.background, .popover {{
    background-color: rgba(20, 23, 34, 0.94);
    color: {fg};
    border: 1px solid rgba(255, 255, 255, 0.18);
    border-radius: 16px;
    box-shadow: 0 16px 40px rgba(0, 0, 0, 0.48), inset 0 1px 0 rgba(255, 255, 255, 0.16);
}}
dialog, messagedialog, .must-dialog {{
    background-color: #161924;
    color: {fg};
    border: 1px solid rgba(255, 255, 255, 0.16);
    border-radius: 16px;
}}
dialog .dialog-vbox, .must-dialog box {{
    padding: 10px 14px;
    color: {fg};
}}
dialog label, messagedialog label, .must-dialog label {{
    color: {fg};
    font-size: 13px;
}}
dialog entry, .must-dialog entry, .must-dialog-entry {{
    background-color: rgba(10, 12, 18, 0.72);
    color: {fg};
    border: 1px solid rgba(255, 255, 255, 0.18);
    border-radius: 10px;
    padding: 8px 11px;
    min-height: 34px;
    font-size: 13px;
    box-shadow: none;
}}
dialog entry:focus, .must-dialog entry:focus, .must-dialog-entry:focus {{
    border-color: #8B9CFF;
    box-shadow: 0 0 0 2px rgba(139, 156, 255, 0.25);
}}
dialog button, messagedialog button, .must-dialog button, .must-dialog-btn {{
    background-color: rgba(255, 255, 255, 0.08);
    background-image: none;
    color: {fg};
    border: 1px solid rgba(255, 255, 255, 0.14);
    border-radius: 10px;
    padding: 6px 14px;
    font-size: 12.5px;
    font-weight: 600;
    box-shadow: none;
}}
dialog button:hover, messagedialog button:hover, .must-dialog button:hover {{
    background-color: rgba(255, 255, 255, 0.15);
}}
dialog button.suggested-action, .must-dialog-btn-primary {{
    background-color: #7B8CFF;
    border-color: #8B9CFF;
    color: #FFFFFF;
}}
dialog button.suggested-action:hover, .must-dialog-btn-primary:hover {{
    background-color: #6B7EF5;
}}
.must-dialog-field-lbl {{
    color: {muted};
    font-size: 11.5px;
    font-weight: 700;
    margin-top: 6px;
    margin-bottom: 2px;
}}
.must-top-sensor {{
    background: transparent;
}}
.must-profile-popover {{
    background-color: #1F2026;
    color: #F3F5FC;
    border: 1px solid rgba(255, 255, 255, 0.12);
    border-radius: 16px;
    padding: 12px;
    box-shadow: 0 18px 42px rgba(0, 0, 0, 0.55);
}}
.must-profile-hero-card {{
    background-color: #2A2C35;
    border: 1px solid rgba(255, 255, 255, 0.08);
    border-radius: 12px;
    padding: 20px 16px 16px 16px;
    margin-bottom: 10px;
}}
.must-profile-hero-name {{
    color: #FFFFFF;
    font-size: 15px;
    font-weight: 700;
    margin-top: 8px;
}}
.must-profile-avatar-lg {{
    border-radius: 999px;
    background-image: linear-gradient(135deg, #EC4899, #7B8CFF);
    color: #FFFFFF;
    font-size: 24px;
    font-weight: 700;
    min-width: 64px;
    min-height: 64px;
}}
.must-profile-avatar-sm {{
    border-radius: 999px;
    background-image: linear-gradient(135deg, #64748B, #334155);
    color: #FFFFFF;
    font-size: 12px;
    font-weight: 700;
    min-width: 24px;
    min-height: 24px;
}}
.must-profile-section-lbl {{
    color: #E5E7EB;
    font-size: 12px;
    font-weight: 700;
    padding: 4px 8px 6px 8px;
}}
.must-profile-row {{
    background: transparent;
    background-image: none;
    border: none;
    box-shadow: none;
    color: #E5E7EB;
    border-radius: 8px;
    padding: 8px 10px;
    font-size: 13px;
    font-weight: 500;
}}
.must-profile-row:hover {{
    background-color: rgba(255, 255, 255, 0.09);
    color: #FFFFFF;
}}
.must-profile-sep {{
    background-color: rgba(255, 255, 255, 0.10);
    min-height: 1px;
    margin: 8px 2px;
}}
/* Minimal Windows 11-inspired CSD Titlebar */
.must-titlebar {{
    background-color: {frame_bg};
    background-image: none;
    color: {fg};
    border: none;
    border-bottom: 1px solid rgba(255, 255, 255, 0.06);
    min-height: 30px;
    padding: 0 2px 0 10px;
    box-shadow: none;
}}
.must-titlebar-lbl {{
    color: {muted};
    font-size: 12px;
    font-weight: 600;
}}
.must-win-btn {{
    background: transparent;
    background-image: none;
    border: none;
    box-shadow: none;
    border-radius: 6px;
    color: {fg};
    min-width: 34px;
    min-height: 24px;
    padding: 0 6px;
    font-size: 12px;
    font-weight: 400;
}}
.must-win-btn:hover {{
    background-color: rgba(255, 255, 255, 0.10);
}}
.must-win-close:hover {{
    background-color: #E81123;
    color: #FFFFFF;
}}
/* Native Must Shield Popover */
.must-shield-popover {{
    background-color: #1A1B24;
    color: #F3F5FC;
    border: 1px solid rgba(255, 255, 255, 0.12);
    border-radius: 16px;
    padding: 14px;
    box-shadow: 0 18px 44px rgba(0, 0, 0, 0.56);
}}
.must-shield-domain {{
    color: #FFFFFF;
    font-size: 14px;
    font-weight: 700;
}}
.must-shield-card {{
    background-color: #232531;
    border: 1px solid rgba(255, 255, 255, 0.08);
    border-radius: 12px;
    padding: 8px 12px;
}}
.must-shield-badge {{
    background-color: rgba(123, 140, 255, 0.24);
    color: #DCE2FF;
    border-radius: 8px;
    padding: 2px 8px;
    font-size: 11px;
    font-weight: 700;
    min-width: 24px;
}}
.must-shield-badge-zero {{
    background-color: rgba(16, 185, 129, 0.20);
    color: #6EE7B7;
}}
.must-shield-seg {{
    background-color: #14151D;
    border: 1px solid rgba(255, 255, 255, 0.10);
    border-radius: 10px;
    padding: 2px;
}}
.must-shield-seg-btn {{
    background: transparent;
    background-image: none;
    border: none;
    box-shadow: none;
    color: #A5AEC4;
    border-radius: 8px;
    padding: 5px 10px;
    font-size: 11.5px;
    font-weight: 600;
}}
.must-shield-seg-btn:hover {{
    color: #FFFFFF;
}}
.must-shield-seg-active {{
    background-color: #5C6CFA;
    color: #FFFFFF;
}}
.must-shield-row-btn {{
    background: transparent;
    background-image: none;
    border: none;
    box-shadow: none;
    color: #E5E7EB;
    border-radius: 8px;
    padding: 7px 8px;
    font-size: 12.5px;
    font-weight: 500;
}}
.must-shield-row-btn:hover {{
    background-color: rgba(255, 255, 255, 0.08);
    color: #FFFFFF;
}}
"#,
            frame_bg = frame_bg,
            topbar_bg = topbar_bg,
            topbar_radius = topbar_radius,
            topbar_margin = topbar_margin,
            topbar_border = topbar_border,
            topbar_shadow = topbar_shadow,
            sidebar_bg = sidebar_bg,
            sidebar_fg = sidebar_fg,
            sidebar_muted = sidebar_muted,
            address_bg = address_bg,
            fg = self.text_and_icon_color,
            muted = self.muted_text,
            hover_bg = hover_bg,
            pill_border = pill_border,
            sep_border = sep_border,
        )
    }
}

pub struct AdaptiveChromaticEngine;

impl AdaptiveChromaticEngine {
    pub const WHITE: RgbColor = RgbColor {
        r: 255,
        g: 255,
        b: 255,
    };
    pub const DARK_CHARCOAL: RgbColor = RgbColor {
        r: 18,
        g: 18,
        b: 20,
    };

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
    pub fn resolve_theme(
        theme_mode: &ThemeMode,
        extracted_color: RgbColor,
    ) -> ResolvedThemePalette {
        let (raw_bg, mode_applied) = match theme_mode {
            ThemeMode::MustSlate => (RgbColor::new(0x1B, 0x1D, 0x24), "Must Slate".to_string()),
            ThemeMode::MustCoral => (RgbColor::new(0xF5, 0x8A, 0x8E), "Must Coral".to_string()),
            ThemeMode::Adaptive => (extracted_color, "Adaptive".to_string()),
            ThemeMode::StaticPandaDark => {
                (RgbColor::new(0x1E, 0x1E, 0x24), "Panda Dark".to_string())
            }
            ThemeMode::StaticBambooGreen => {
                (RgbColor::new(0x2D, 0x5A, 0x27), "Bamboo Green".to_string())
            }
            ThemeMode::StaticPureBlackOled => (
                RgbColor::new(0x00, 0x00, 0x00),
                "Pure Black OLED".to_string(),
            ),
            ThemeMode::StaticCustom(hex) => {
                let color = RgbColor::from_hex(hex).unwrap_or(RgbColor::new(0x1B, 0x1D, 0x24));
                (color, format!("Custom ({})", hex))
            }
        };

        let contrast_with_white = raw_bg.contrast_ratio(&Self::WHITE);
        let contrast_with_dark = raw_bg.contrast_ratio(&Self::DARK_CHARCOAL);

        let (chosen_text_color, initial_contrast, text_is_white) =
            if contrast_with_white >= contrast_with_dark {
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
            transition_css: "transition: background-color 180ms ease-out, color 180ms ease-out;"
                .to_string(),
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

/// Live runtime security and backend routing snapshot surfaced on `panda://shield` and `panda://about`.
#[derive(Debug, Clone)]
pub struct RuntimeStatusSnapshot {
    pub backend_label: String,
    pub sandbox_status: String,
    pub sandbox_warning: Option<String>,
    pub lfr_percent: f64,
}

impl Default for RuntimeStatusSnapshot {
    fn default() -> Self {
        Self {
            backend_label: "WebKit2GTK (transitorio — Router Must Compat attivo)".to_string(),
            sandbox_status:
                "Isolamento per origine schemeful attivo (verifica sandbox WebKitGTK a runtime)"
                    .to_string(),
            sandbox_warning: None,
            lfr_percent: 100.0,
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
        Self::render_page_with_context_and_token(uri, config, extensions, active_containers, "")
    }

    pub fn render_page_with_context_and_token(
        uri: &str,
        config: &MasterConfig,
        extensions: &[InstalledExtension],
        active_containers: usize,
        action_token: &str,
    ) -> String {
        let default_ws = WorkspaceStore::default_store();
        let default_status = RuntimeStatusSnapshot::default();
        Self::render_full_context_v4(
            uri,
            config,
            extensions,
            active_containers,
            &HashMap::new(),
            config.vault.configured,
            false,
            &[],
            None,
            &default_ws,
            &[],
            &default_status,
            &[],
            &[],
            &[],
            action_token,
        )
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
        Self::render_full_context_with_status(
            uri,
            config,
            extensions,
            active_containers,
            permissions_map,
            vault_unlocked,
            vault_entries,
            workspace,
            downloads,
            &RuntimeStatusSnapshot::default(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn render_full_context_with_status(
        uri: &str,
        config: &MasterConfig,
        extensions: &[InstalledExtension],
        active_containers: usize,
        permissions_map: &HashMap<String, HashMap<PermissionType, PermissionState>>,
        vault_unlocked: bool,
        vault_entries: &[VaultEntryView],
        workspace: &WorkspaceStore,
        downloads: &[DownloadItem],
        runtime_status: &RuntimeStatusSnapshot,
    ) -> String {
        Self::render_full_context_with_apps(
            uri,
            config,
            extensions,
            active_containers,
            permissions_map,
            vault_unlocked,
            vault_entries,
            workspace,
            downloads,
            runtime_status,
            &[],
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn render_full_context_with_apps(
        uri: &str,
        config: &MasterConfig,
        extensions: &[InstalledExtension],
        active_containers: usize,
        permissions_map: &HashMap<String, HashMap<PermissionType, PermissionState>>,
        vault_unlocked: bool,
        vault_entries: &[VaultEntryView],
        workspace: &WorkspaceStore,
        downloads: &[DownloadItem],
        runtime_status: &RuntimeStatusSnapshot,
        webapps: &[WebAppView],
    ) -> String {
        Self::render_full_context_v2(
            uri,
            config,
            extensions,
            active_containers,
            permissions_map,
            vault_unlocked,
            vault_entries,
            workspace,
            downloads,
            runtime_status,
            webapps,
            &[],
            &[],
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn render_full_context_v2(
        uri: &str,
        config: &MasterConfig,
        extensions: &[InstalledExtension],
        active_containers: usize,
        permissions_map: &HashMap<String, HashMap<PermissionType, PermissionState>>,
        vault_unlocked: bool,
        vault_entries: &[VaultEntryView],
        workspace: &WorkspaceStore,
        downloads: &[DownloadItem],
        runtime_status: &RuntimeStatusSnapshot,
        webapps: &[WebAppView],
        news_items: &[NewsItem],
        lang_packs: &[LanguagePackInfo],
    ) -> String {
        Self::render_full_context_v3(
            uri,
            config,
            extensions,
            active_containers,
            permissions_map,
            config.vault.configured,
            vault_unlocked,
            vault_entries,
            None,
            workspace,
            downloads,
            runtime_status,
            webapps,
            news_items,
            lang_packs,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn render_full_context_v3(
        uri: &str,
        config: &MasterConfig,
        extensions: &[InstalledExtension],
        active_containers: usize,
        permissions_map: &HashMap<String, HashMap<PermissionType, PermissionState>>,
        vault_configured: bool,
        vault_unlocked: bool,
        vault_entries: &[VaultEntryView],
        vault_error: Option<&str>,
        workspace: &WorkspaceStore,
        downloads: &[DownloadItem],
        runtime_status: &RuntimeStatusSnapshot,
        webapps: &[WebAppView],
        news_items: &[NewsItem],
        lang_packs: &[LanguagePackInfo],
    ) -> String {
        Self::render_full_context_v4(
            uri,
            config,
            extensions,
            active_containers,
            permissions_map,
            vault_configured,
            vault_unlocked,
            vault_entries,
            vault_error,
            workspace,
            downloads,
            runtime_status,
            webapps,
            news_items,
            lang_packs,
            "",
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn render_full_context_v4(
        uri: &str,
        config: &MasterConfig,
        extensions: &[InstalledExtension],
        active_containers: usize,
        permissions_map: &HashMap<String, HashMap<PermissionType, PermissionState>>,
        vault_configured: bool,
        vault_unlocked: bool,
        vault_entries: &[VaultEntryView],
        vault_error: Option<&str>,
        workspace: &WorkspaceStore,
        downloads: &[DownloadItem],
        runtime_status: &RuntimeStatusSnapshot,
        webapps: &[WebAppView],
        news_items: &[NewsItem],
        lang_packs: &[LanguagePackInfo],
        action_token: &str,
    ) -> String {
        let (path, query) = match uri.trim_start_matches("panda://").split_once('?') {
            Some((p, q)) => (p, q),
            None => (uri.trim_start_matches("panda://"), ""),
        };
        let active_tab = query
            .split('&')
            .find_map(|pair| pair.strip_prefix("tab="))
            .unwrap_or("generale");

        let raw_html = match path {
            "welcome" => Self::render_welcome(config, workspace),
            "onboarding" => Self::render_onboarding(config),
            "newtab" | "" => Self::render_newtab(config, workspace, extensions.len(), news_items),
            "settings" => Self::render_settings(
                config, extensions, workspace, webapps, lang_packs, active_tab,
            ),
            "profiles" => Self::render_profiles(config, workspace),
            "downloads" => Self::render_downloads(config, downloads),
            "extensions" => Self::render_extensions(config, extensions),
            "about" => Self::render_about(config, active_containers, runtime_status),
            "history" => Self::render_history(config, workspace),
            "bookmarks" => Self::render_bookmarks(config, workspace),
            "adblock" | "shield" | "security" => {
                Self::render_security(config, active_containers, runtime_status)
            }
            "permissions" => {
                Self::render_permissions_with_data(config, extensions, permissions_map, workspace)
            }
            "vault" => Self::render_vault_with_status(
                config,
                vault_configured,
                vault_unlocked,
                vault_entries,
                vault_error,
            ),
            "webapps" => Self::render_webapps(config, webapps),
            _ => Self::render_newtab(config, workspace, extensions.len(), news_items),
        };
        Self::inject_action_token_into_html(raw_html, action_token)
    }

    fn inject_action_token_into_html(html: String, token: &str) -> String {
        if token.is_empty() {
            return html;
        }
        let clean_tok: String = token
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
            .collect();
        if clean_tok.is_empty() {
            return html;
        }
        let script = format!(
            r#"<script>(function(){{var T="{tok}";window.__pandaTok=T;window.__pandaActionUrl=function(u){{if(!u||u.indexOf("panda://action/")!==0||u.indexOf("_tok=")!==-1)return u;return u+(u.indexOf("?")===-1?"?":"&")+"_tok="+T;}};window.__pandaGo=function(u){{window.location.href=window.__pandaActionUrl(u);}};document.addEventListener("click",function(e){{var a=e.target&&e.target.closest?e.target.closest("a[href]"):null;if(!a)return;var h=a.getAttribute("href")||"";if(h.indexOf("panda://action/")===0&&h.indexOf("_tok=")===-1){{a.setAttribute("href",window.__pandaActionUrl(h));}}}},true);}})();</script>"#,
            tok = clean_tok
        );
        if let Some(pos) = html.find("</head>") {
            let mut out = String::with_capacity(html.len() + script.len());
            out.push_str(&html[..pos]);
            out.push_str(&script);
            out.push_str(&html[pos..]);
            out
        } else {
            format!("{}{}", script, html)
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
        let glass = config.appearance.liquid_glass_enabled;
        let (bg, card, surface, input_bg, border, text, muted, accent) = match config
            .appearance
            .theme_mode
        {
            ThemeMode::MustCoral => (
                if glass {
                    "linear-gradient(155deg, #fff5f6 0%, #faeef1 55%, #f5e6ea 100%)"
                } else {
                    "#fdf5f6"
                },
                if glass {
                    "rgba(255,255,255,0.78)"
                } else {
                    "#ffffff"
                },
                if glass {
                    "rgba(250,240,242,0.74)"
                } else {
                    "#faf0f2"
                },
                if glass {
                    "rgba(245,233,235,0.82)"
                } else {
                    "#f5e9eb"
                },
                "#ecd5d8",
                "#18181b",
                "#6b7280",
                "#e11d48",
            ),
            ThemeMode::StaticPureBlackOled => (
                "#000000",
                if glass {
                    "rgba(12,13,18,0.82)"
                } else {
                    "#0b0b0e"
                },
                if glass {
                    "rgba(18,20,28,0.78)"
                } else {
                    "#101014"
                },
                "#141419",
                "rgba(255,255,255,0.10)",
                "#f4f4f5",
                "#9ca3af",
                "#8B9CFF",
            ),
            ThemeMode::StaticBambooGreen => (
                if glass {
                    "radial-gradient(circle at 18% 12%, rgba(52,211,153,0.14), transparent 45%), #0c1410"
                } else {
                    "#0d1511"
                },
                if glass {
                    "rgba(20,34,27,0.74)"
                } else {
                    "#14201b"
                },
                if glass {
                    "rgba(16,28,22,0.72)"
                } else {
                    "#101a16"
                },
                "#192822",
                "rgba(255,255,255,0.11)",
                "#ecfdf5",
                "#9ca3af",
                "#34d399",
            ),
            _ => (
                if glass {
                    "radial-gradient(circle at 16% 10%, rgba(123,140,255,0.16), transparent 42%), radial-gradient(circle at 86% 84%, rgba(16,185,129,0.10), transparent 46%), #101218"
                } else {
                    "#131418"
                },
                if glass {
                    "rgba(24,27,38,0.72)"
                } else {
                    "#191A20"
                },
                if glass {
                    "rgba(20,22,32,0.70)"
                } else {
                    "#15161B"
                },
                if glass {
                    "rgba(28,31,44,0.78)"
                } else {
                    "#1B1C22"
                },
                if glass {
                    "rgba(255,255,255,0.13)"
                } else {
                    "rgba(255,255,255,0.08)"
                },
                "#F3F4F6",
                "#9CA3AF",
                "#8B9CFF",
            ),
        };
        // Translucent layered surfaces without per-card backdrop-filter blur
        // so scrolling stays locked at 120-160fps on 4K displays without WebProcess GPU stalls.
        let glass_blur = "";
        let is_light = matches!(config.appearance.theme_mode, ThemeMode::MustCoral);
        let chevron_stroke = if is_light { "%2318181b" } else { "%239ca3af" };

        let motion_css = if config.appearance.reduced_motion {
            "*, *::before, *::after { animation-duration: 0.01ms !important; transition-duration: 0.01ms !important; }"
        } else {
            "@media (prefers-reduced-motion: reduce) { *, *::before, *::after { animation-duration: 0.01ms !important; transition-duration: 0.01ms !important; } }"
        };

        format!(
            r##"<style>
  :root {{
    --bg: {bg}; --card: {card}; --surface: {surface}; --input-bg: {input_bg}; --border: {border};
    --text: {text}; --muted: {muted}; --accent: {accent};
  }}
  * {{ box-sizing: border-box; }}
  *:focus-visible {{ outline: 2px solid var(--accent); outline-offset: 2px; }}
  {motion_css}
  body {{
    margin: 0; font-family: 'Inter', 'Cantarell', 'Noto Sans', system-ui, -apple-system, sans-serif;
    background: var(--bg); color: var(--text);
    font-size: {font}px; line-height: 1.5;
    -webkit-font-smoothing: antialiased;
  }}
  a {{ color: var(--accent); text-decoration: none; }}
  .container {{ max-width: 980px; margin: 0 auto; padding: 30px 28px 48px 28px; }}
  .page-top {{
    display: flex; align-items: flex-end; justify-content: space-between; flex-wrap: wrap; gap: 14px;
    margin-bottom: 18px;
  }}
  .page-title {{
    margin: 0; display: flex; align-items: center; gap: 10px;
    font-size: 1.55em; font-weight: 700; letter-spacing: -0.02em; color: var(--text);
  }}
  .page-title svg {{ color: var(--muted); flex-shrink: 0; }}
  .page-sub {{ color: var(--muted); margin: 4px 0 0 0; font-size: 0.88em; }}
  .toolbar-row {{
    display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 10px;
    margin-bottom: 16px;
  }}
  .search-wrap {{
    display: flex; align-items: center; gap: 9px; flex: 1; min-width: 220px;
    background: var(--input-bg); border: 1px solid var(--border);
    border-radius: 8px; padding: 7px 12px;
    transition: border-color 140ms ease;
  }}
  .search-wrap:focus-within {{ border-color: var(--accent); }}
  .search-wrap svg {{ color: var(--muted); flex-shrink: 0; }}
  .search-wrap input {{
    width: 100%; background: transparent; border: none; color: var(--text);
    padding: 0; font-size: 0.88em; outline: none; box-shadow: none;
  }}
  .search-wrap input:focus {{ border: none; box-shadow: none; }}
  .seg-bar {{
    display: inline-flex; align-items: center; gap: 2px;
    background: var(--card); border: 1px solid var(--border);
    border-radius: 8px; padding: 3px; flex-wrap: wrap;
  }}
  .seg-tab {{
    padding: 5px 12px; border-radius: 6px; border: none; background: transparent;
    color: var(--muted); font-size: 0.83em; font-weight: 600; cursor: pointer;
    transition: background-color 120ms ease, color 120ms ease;
  }}
  .seg-tab:hover {{ color: var(--text); }}
  .seg-tab.active {{
    background: rgba(123, 140, 255, 0.18); color: #FFFFFF;
  }}
  .card {{
    background: var(--card); border: 1px solid var(--border);
    {glass_blur}
    border-radius: 18px; padding: 20px 22px; margin-bottom: 16px;
    box-shadow: 0 10px 30px rgba(0, 0, 0, 0.22), inset 0 1px 0 rgba(255, 255, 255, 0.10);
    transition: border-color 150ms ease, transform 150ms ease;
  }}
  .b-card {{
    background: var(--card); border: 1px solid var(--border);
    {glass_blur}
    border-radius: 18px; overflow: hidden; margin-bottom: 16px;
    contain: layout style;
    box-shadow: 0 8px 24px rgba(0, 0, 0, 0.20), inset 0 1px 0 rgba(255, 255, 255, 0.10);
  }}
  .adv-details {{
    border-top: 1px solid var(--border);
    background: rgba(255, 255, 255, 0.02);
  }}
  .adv-details summary {{
    cursor: pointer; list-style: none; padding: 12px 18px;
    font-size: 0.84em; font-weight: 600; color: var(--muted);
    display: flex; align-items: center; justify-content: space-between;
    user-select: none; transition: color 130ms ease, background-color 130ms ease;
  }}
  .adv-details summary:hover {{ color: var(--text); background: rgba(139, 156, 255, 0.06); }}
  .adv-details[open] summary {{ color: var(--accent); border-bottom: 1px solid var(--border); }}
  .adv-details summary::after {{ content: "▾"; font-size: 0.9em; }}
  .adv-details[open] summary::after {{ content: "▴"; }}
  .b-row {{
    display: flex; align-items: center; justify-content: space-between; gap: 16px;
    padding: 13px 18px; border-bottom: 1px solid var(--border);
    color: inherit; text-decoration: none;
    transition: background-color 130ms ease;
  }}
  .b-row:last-child {{ border-bottom: none; }}
  a.b-row:hover {{ background: rgba(123, 140, 255, 0.06); }}
  .row {{
    display: flex; align-items: center; justify-content: space-between;
    gap: 16px; padding: 13px 0; border-bottom: 1px solid var(--border);
  }}
  .row:last-child {{ border-bottom: none; padding-bottom: 0; }}
  .row:first-child {{ padding-top: 0; }}
  .cell-grid {{
    display: grid; grid-template-columns: repeat(auto-fit, minmax(300px, 1fr)); gap: 9px;
  }}
  .cell-row {{
    display: flex; align-items: center; justify-content: space-between; gap: 10px;
    padding: 9px 12px; border-radius: 8px; background: var(--surface); border: 1px solid var(--border);
  }}
  .cell-lbl {{
    display: flex; align-items: center; gap: 9px;
    font-size: 0.87em; font-weight: 600; color: var(--text); min-width: 0;
  }}
  .cell-lbl svg {{ color: var(--muted); flex-shrink: 0; }}
  .site-badge {{
    width: 24px; height: 24px; border-radius: 7px; flex-shrink: 0;
    background: linear-gradient(135deg, rgba(123,140,255,0.28), rgba(16,185,129,0.22));
    border: 1px solid rgba(255,255,255,0.12);
    display: inline-flex; align-items: center; justify-content: center;
    font-size: 0.74em; font-weight: 800; color: #FFFFFF;
  }}
  .label {{ font-weight: 600; font-size: 0.94em; }}
  .desc {{ font-size: 0.83em; color: var(--muted); margin-top: 2px; }}

  /* Buttons */
  .btn {{
    display: inline-flex; align-items: center; gap: 7px;
    padding: 7px 14px; border-radius: 8px; border: 1px solid var(--border);
    background: var(--input-bg); color: var(--text); font-weight: 600; font-size: 0.85em;
    cursor: pointer; text-decoration: none;
    transition: border-color 140ms ease, background-color 140ms ease;
  }}
  .btn:hover {{ border-color: var(--accent); background: rgba(255,255,255,0.05); }}
  .btn-primary {{ background: #6366F1; color: #ffffff; border-color: #6366F1; }}
  .btn-primary:hover {{ background: #4F46E5; border-color: #4F46E5; }}
  .btn-danger {{ background: rgba(239,68,68,0.12); color: #f87171; border-color: rgba(239,68,68,0.28); }}
  .btn-danger:hover {{ background: rgba(239,68,68,0.20); border-color: #f87171; }}

  .pill {{
    display: inline-flex; align-items: center; gap: 5px;
    padding: 3px 9px; border-radius: 999px;
    font-size: 0.75em; font-weight: 700; letter-spacing: 0.01em;
    background: rgba(16,185,129,0.14); color: #34D399;
  }}
  .pill-accent {{ background: rgba(123,140,255,0.16); color: #A5B4FC; }}
  .pill-muted {{ background: rgba(255,255,255,0.06); color: var(--muted); }}

  /* Custom Dark/Theme-Matched Select */
  select {{
    -webkit-appearance: none;
    appearance: none;
    background-color: var(--input-bg);
    background-image: url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='14' height='14' viewBox='0 0 24 24' fill='none' stroke='{chevron}' stroke-width='2.1' stroke-linecap='round' stroke-linejoin='round'%3E%3Cpolyline points='6 9 12 15 18 9'%3E%3C/polyline%3E%3C/svg%3E");
    background-repeat: no-repeat;
    background-position: right 10px center;
    color: var(--text);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 7px 32px 7px 11px;
    font-size: 0.85em;
    font-weight: 500;
    cursor: pointer;
    outline: none;
    min-width: 195px;
    transition: border-color 140ms ease;
  }}
  select:hover, select:focus {{ border-color: var(--accent); }}
  select option {{ background-color: var(--card); color: var(--text); }}

  input[type="text"], input[type="number"], input[type="password"] {{
    background: var(--input-bg); color: var(--text); border: 1px solid var(--border);
    border-radius: 8px; padding: 7px 11px; font-size: 0.86em; outline: none;
    transition: border-color 140ms ease;
  }}
  input[type="text"]:focus, input[type="number"]:focus, input[type="password"]:focus {{
    border-color: var(--accent);
  }}
  input[type="color"] {{
    -webkit-appearance: none; appearance: none;
    width: 42px; height: 30px; border: 1px solid var(--border);
    border-radius: 7px; padding: 2px; background: var(--input-bg); cursor: pointer;
  }}

  /* Animated Pill Toggle Switch */
  .switch {{ position: relative; display: inline-block; width: 42px; height: 23px; flex-shrink: 0; }}
  .switch input {{ opacity: 0; width: 0; height: 0; }}
  .slider {{
    position: absolute; cursor: pointer; inset: 0;
    background-color: var(--input-bg); border: 1px solid var(--border);
    border-radius: 999px; transition: background-color 180ms ease, border-color 180ms ease;
  }}
  .slider::before {{
    position: absolute; content: ""; height: 17px; width: 17px; left: 2px; top: 2px;
    background-color: #d1d5db; border-radius: 50%;
    transition: transform 200ms cubic-bezier(0.2, 0.9, 0.3, 1), background-color 180ms ease;
  }}
  .switch input:checked + .slider {{
    background-color: var(--accent); border-color: var(--accent);
  }}
  .switch input:checked + .slider::before {{
    transform: translateX(19px); background-color: #ffffff;
  }}

  .kofi-btn {{
    display: inline-flex; align-items: center; gap: 8px;
    background: #ff5e5b; color: #fff; font-weight: 700;
    padding: 8px 15px; border-radius: 8px;
    transition: opacity 140ms ease;
  }}
  .kofi-btn:hover {{ opacity: 0.92; }}
</style>"##,
            bg = bg,
            card = card,
            surface = surface,
            input_bg = input_bg,
            border = border,
            text = text,
            muted = muted,
            accent = accent,
            chevron = chevron_stroke,
            font = config.appearance.font_size_px,
            glass_blur = glass_blur,
            motion_css = motion_css,
        )
    }

    fn browser_icon_data_uri() -> String {
        format!("data:image/png;base64,{}", encode_base64(REAL_ICON_PNG))
    }

    fn svg_icon(name: &str) -> &'static str {
        match name {
            "home" => {
                r#"<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><path d="M3 10.5L12 3l9 7.5"/><path d="M5 9.5V20a1 1 0 0 0 1 1h4.5v-6h3v6H18a1 1 0 0 0 1-1V9.5"/></svg>"#
            }
            "palette" => {
                r#"<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><circle cx="13.5" cy="6.5" r=".75" fill="currentColor"/><circle cx="17.5" cy="10.5" r=".75" fill="currentColor"/><circle cx="8.5" cy="7.5" r=".75" fill="currentColor"/><circle cx="6.5" cy="12.5" r=".75" fill="currentColor"/><path d="M12 2C6.5 2 2 6.5 2 12s4.5 10 10 10c.93 0 1.65-.75 1.65-1.69 0-.44-.18-.84-.44-1.13a1.64 1.64 0 0 1 1.23-2.78h2c3.05 0 5.56-2.5 5.56-5.55C22 6.01 17.46 2 12 2z"/></svg>"#
            }
            "search" => {
                r#"<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><circle cx="11" cy="11" r="7.5"/><line x1="20.5" y1="20.5" x2="16.3" y2="16.3"/></svg>"#
            }
            "shield" => {
                r#"<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="m9 12 2 2 4-4"/></svg>"#
            }
            "bolt" => {
                r#"<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2"/></svg>"#
            }
            "puzzle" => {
                r#"<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><path d="M19.44 7.85c-.05.32.06.65.29.88l1.57 1.57a2.4 2.4 0 0 1 0 3.4l-1.61 1.61a.98.98 0 0 1-.84.28c-.47-.07-.8-.48-.97-.93a2.5 2.5 0 1 0-3.21 3.21c.45.17.85.5.93.97a.98.98 0 0 1-.28.84l-1.61 1.61a2.4 2.4 0 0 1-3.41 0l-1.57-1.57c-.23-.23-.55-.34-.88-.29-.49.07-.84.5-1.02.97a2.5 2.5 0 1 1-3.24-3.24c.46-.18.89-.53.97-1.02.05-.32-.06-.65-.29-.88L2.7 13.7a2.4 2.4 0 0 1 0-3.4l1.53-1.53c.24-.24.58-.35.92-.3.51.08.88.53 1.07 1.01a2.5 2.5 0 1 0 3.26-3.26c-.48-.2-.93-.56-1.01-1.07-.05-.34.06-.68.3-.92L10.3 2.7a2.4 2.4 0 0 1 3.4 0l1.57 1.57c.23.23.56.34.88.29.49-.07.84-.5 1.02-.97a2.5 2.5 0 1 1 3.24 3.24c-.46.18-.89.53-.97 1.02Z"/></svg>"#
            }
            "info" => {
                r#"<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9.5"/><line x1="12" y1="16" x2="12" y2="11.5"/><circle cx="12" cy="8" r="0.7" fill="currentColor"/></svg>"#
            }
            "lock" => {
                r#"<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><rect x="4" y="11" width="16" height="10" rx="2.5"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/></svg>"#
            }
            "sliders" => {
                r#"<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><line x1="4" y1="21" x2="4" y2="14"/><line x1="4" y1="10" x2="4" y2="3"/><line x1="12" y1="21" x2="12" y2="12"/><line x1="12" y1="8" x2="12" y2="3"/><line x1="20" y1="21" x2="20" y2="16"/><line x1="20" y1="12" x2="20" y2="3"/><line x1="1.5" y1="14" x2="6.5" y2="14"/><line x1="9.5" y1="8" x2="14.5" y2="8"/><line x1="17.5" y1="16" x2="22.5" y2="16"/></svg>"#
            }
            "user" => {
                r#"<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><path d="M19.5 21v-1.5a4.5 4.5 0 0 0-4.5-4.5H9a4.5 4.5 0 0 0-4.5 4.5V21"/><circle cx="12" cy="7" r="4"/></svg>"#
            }
            "globe" => {
                r#"<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9.5"/><line x1="2.5" y1="12" x2="21.5" y2="12"/><path d="M12 2.5a14.5 14.5 0 0 1 3.8 9.5 14.5 14.5 0 0 1-3.8 9.5A14.5 14.5 0 0 1 8.2 12 14.5 14.5 0 0 1 12 2.5z"/></svg>"#
            }
            "rocket" => {
                r#"<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><path d="M4.5 16.5c-1.5 1.26-2 5-2 5s3.74-.5 5-2c.71-.84.7-2.13-.09-2.91a2.18 2.18 0 0 0-2.91-.09z"/><path d="m12 15-3-3a22 22 0 0 1 2-3.95A12.88 12.88 0 0 1 22 2c0 2.72-.78 7.5-6 11a22.35 22.35 0 0 1-4 2z"/><path d="M9 12H4s.55-3.03 2-4c1.62-1.08 5 0 5 0"/><path d="M12 15v5s3.03-.55 4-2c1.08-1.62 0-5 0-5"/></svg>"#
            }
            "gear" => {
                r#"<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z"/></svg>"#
            }
            "download" => {
                r#"<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/></svg>"#
            }
            "plus" => {
                r#"<svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="12" y1="5" x2="12" y2="19"/><line x1="5" y1="12" x2="19" y2="12"/></svg>"#
            }
            "chevron" => {
                r#"<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round"><polyline points="9 18 15 12 9 6"/></svg>"#
            }
            "camera" => {
                r#"<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><path d="M23 19a2 2 0 0 1-2 2H3a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h4l2-3h6l2 3h4a2 2 0 0 1 2 2z"/><circle cx="12" cy="13" r="4"/></svg>"#
            }
            "mic" => {
                r#"<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><path d="M12 1a3 3 0 0 0-3 3v8a3 3 0 0 0 6 0V4a3 3 0 0 0-3-3z"/><path d="M19 10v2a7 7 0 0 1-14 0v-2"/><line x1="12" y1="19" x2="12" y2="23"/><line x1="8" y1="23" x2="16" y2="23"/></svg>"#
            }
            "pin" => {
                r#"<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><path d="M21 10c0 7-9 13-9 13s-9-6-9-13a9 9 0 0 1 18 0z"/><circle cx="12" cy="10" r="3"/></svg>"#
            }
            "clipboard" => {
                r#"<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><path d="M16 4h2a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2h2"/><rect x="8" y="2" width="8" height="4" rx="1" ry="1"/></svg>"#
            }
            "bell" => {
                r#"<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><path d="M18 8A6 6 0 0 0 6 8c0 7-3 9-3 9h18s-3-2-3-9"/><path d="M13.73 21a2 2 0 0 1-3.46 0"/></svg>"#
            }
            "sensor" => {
                r#"<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="2"/><path d="M16.24 7.76a6 6 0 0 1 0 8.49"/><path d="M7.76 16.24a6 6 0 0 1 0-8.49"/><path d="M19.07 4.93a10 10 0 0 1 0 14.14"/><path d="M4.93 19.07a10 10 0 0 1 0-14.14"/></svg>"#
            }
            "folder" => {
                r#"<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z"/></svg>"#
            }
            "midi" => {
                r#"<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><rect x="2" y="5" width="20" height="14" rx="2"/><line x1="7" y1="5" x2="7" y2="14"/><line x1="12" y1="5" x2="12" y2="14"/><line x1="17" y1="5" x2="17" y2="14"/></svg>"#
            }
            "webapp" => {
                r#"<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/><path d="M14 17.5h7"/><path d="M17.5 14v7"/></svg>"#
            }
            "cpu" => {
                r#"<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><rect x="6" y="6" width="12" height="12" rx="2"/><rect x="9" y="9" width="6" height="6"/><line x1="9" y1="1" x2="9" y2="4"/><line x1="15" y1="1" x2="15" y2="4"/><line x1="9" y1="20" x2="9" y2="23"/><line x1="15" y1="20" x2="15" y2="23"/><line x1="20" y1="9" x2="23" y2="9"/><line x1="20" y1="14" x2="23" y2="14"/><line x1="1" y1="9" x2="4" y2="9"/><line x1="1" y1="14" x2="4" y2="14"/></svg>"#
            }
            "external" => {
                r#"<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"/><polyline points="15 3 21 3 21 9"/><line x1="10" y1="14" x2="21" y2="3"/></svg>"#
            }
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

    fn render_newtab(
        config: &MasterConfig,
        workspace: &WorkspaceStore,
        _ext_count: usize,
        news_items: &[NewsItem],
    ) -> String {
        // Curated catalog of royalty-free scenic nature photographs (CC0 / Free License),
        // rotated pseudo-randomly once every calendar day.
        struct DailyPhoto {
            url: &'static str,
            credit: &'static str,
            category: &'static str,
        }
        const PHOTOS: &[DailyPhoto] = &[
            // Montagne
            DailyPhoto { url: "https://images.unsplash.com/photo-1506744038136-46273834b3fb?auto=format&fit=crop&w=2560&q=85", credit: "Bailey Zindel", category: "montagne" },
            DailyPhoto { url: "https://images.unsplash.com/photo-1464822759023-fed622ff2c3b?auto=format&fit=crop&w=2560&q=85", credit: "Kalen Emsley", category: "montagne" },
            DailyPhoto { url: "https://images.unsplash.com/photo-1519681393784-d120267933ba?auto=format&fit=crop&w=2560&q=85", credit: "Benjamin Voros", category: "montagne" },
            DailyPhoto { url: "https://images.unsplash.com/photo-1469474968028-56623f02e42e?auto=format&fit=crop&w=2560&q=85", credit: "David Marcu", category: "montagne" },
            // Animali
            DailyPhoto { url: "https://images.unsplash.com/photo-1474511320723-9a56873867b5?auto=format&fit=crop&w=2560&q=85", credit: "Ray Hennessy", category: "animali" },
            DailyPhoto { url: "https://images.unsplash.com/photo-1564349683136-77e08dba1ef7?auto=format&fit=crop&w=2560&q=85", credit: "Bruce Hong", category: "animali" },
            DailyPhoto { url: "https://images.unsplash.com/photo-1504173010664-32509aeebb62?auto=format&fit=crop&w=2560&q=85", credit: "Hans Veth", category: "animali" },
            // Giungla
            DailyPhoto { url: "https://images.unsplash.com/photo-1511497584788-876760111969?auto=format&fit=crop&w=2560&q=85", credit: "Sergei Akulich", category: "giungla" },
            DailyPhoto { url: "https://images.unsplash.com/photo-1448375240586-882707db888b?auto=format&fit=crop&w=2560&q=85", credit: "Sebastian Unrau", category: "giungla" },
            DailyPhoto { url: "https://images.unsplash.com/photo-1441974231531-c6227db76b6e?auto=format&fit=crop&w=2560&q=85", credit: "Filip Zrnzevic", category: "giungla" },
            // Spazio
            DailyPhoto { url: "https://images.unsplash.com/photo-1462331940025-496dfbfc7564?auto=format&fit=crop&w=2560&q=85", credit: "NASA", category: "spazio" },
            DailyPhoto { url: "https://images.unsplash.com/photo-1451187580459-43490279c0fa?auto=format&fit=crop&w=2560&q=85", credit: "NASA", category: "spazio" },
            DailyPhoto { url: "https://images.unsplash.com/photo-1444703686981-a3abbc4d4fe3?auto=format&fit=crop&w=2560&q=85", credit: "Greg Rakozy", category: "spazio" },
            // Citta
            DailyPhoto { url: "https://images.unsplash.com/photo-1477959858617-67f85cf4f1df?auto=format&fit=crop&w=2560&q=85", credit: "Pedro Lastra", category: "citta" },
            DailyPhoto { url: "https://images.unsplash.com/photo-1519501025264-65ba15a82390?auto=format&fit=crop&w=2560&q=85", credit: "Aleksandar Pasaric", category: "citta" },
            DailyPhoto { url: "https://images.unsplash.com/photo-1480714378408-67cf0d13bc1b?auto=format&fit=crop&w=2560&q=85", credit: "Luca Bravo", category: "citta" },
            // Scienza
            DailyPhoto { url: "https://images.unsplash.com/photo-1507413245164-6160d8298b31?auto=format&fit=crop&w=2560&q=85", credit: "Hal Gatewood", category: "scienza" },
            DailyPhoto { url: "https://images.unsplash.com/photo-1532094349884-543bc11b234d?auto=format&fit=crop&w=2560&q=85", credit: "Hans Reniers", category: "scienza" },
            // Tecnologia
            DailyPhoto { url: "https://images.unsplash.com/photo-1518770660439-4636190af475?auto=format&fit=crop&w=2560&q=85", credit: "Alexandre Debieve", category: "tecnologia" },
            DailyPhoto { url: "https://images.unsplash.com/photo-1526374965328-7f61d4dc18c5?auto=format&fit=crop&w=2560&q=85", credit: "Markus Spiske", category: "tecnologia" },
            // Natura
            DailyPhoto { url: "https://images.unsplash.com/photo-1501854140801-50d01698950b?auto=format&fit=crop&w=2560&q=85", credit: "Qingbao Meng", category: "natura" },
            DailyPhoto { url: "https://images.unsplash.com/photo-1472214103451-9374bd1c798e?auto=format&fit=crop&w=2560&q=85", credit: "Robert Lukeman", category: "natura" },
            DailyPhoto { url: "https://images.unsplash.com/photo-1433086966358-54859d0ed716?auto=format&fit=crop&w=2560&q=85", credit: "Blake Verdoorn", category: "natura" },
            DailyPhoto { url: "https://images.unsplash.com/photo-1470071459604-3b5ec3a7fe05?auto=format&fit=crop&w=2560&q=85", credit: "Lukasz Szmigiel", category: "natura" },
            DailyPhoto { url: "https://images.unsplash.com/photo-1500534314209-a25ddb2bd429?auto=format&fit=crop&w=2560&q=85", credit: "Paul Gilmore", category: "natura" },
            // Dipinti
            DailyPhoto { url: "https://images.unsplash.com/photo-1579783902614-a3fb3927b6a5?auto=format&fit=crop&w=2560&q=85", credit: "Europeana", category: "dipinti" },
            DailyPhoto { url: "https://images.unsplash.com/photo-1578301978693-85fa9c0320b9?auto=format&fit=crop&w=2560&q=85", credit: "Birmingham Museums Trust", category: "dipinti" },
            DailyPhoto { url: "https://images.unsplash.com/photo-1549490349-8643362247b5?auto=format&fit=crop&w=2560&q=85", credit: "Geordanna Cordero", category: "dipinti" },
        ];

        const LOCAL_SCENES: &[(&str, &str)] = &[
            ("radial-gradient(circle at 22% 24%, rgba(92,118,224,0.28) 0%, transparent 48%), radial-gradient(circle at 78% 72%, rgba(20,148,128,0.26) 0%, transparent 52%), #0d1118", "Aurora Boreale"),
            ("radial-gradient(circle at 70% 20%, rgba(244,114,182,0.22) 0%, transparent 46%), radial-gradient(circle at 24% 78%, rgba(56,189,248,0.24) 0%, transparent 50%), #0e101c", "Spazio Profondo"),
            ("radial-gradient(circle at 50% 15%, rgba(52,211,153,0.24) 0%, transparent 48%), radial-gradient(circle at 18% 82%, rgba(16,185,129,0.20) 0%, transparent 46%), #0b1611", "Foresta Bambù"),
            ("radial-gradient(circle at 80% 30%, rgba(251,146,60,0.26) 0%, transparent 45%), radial-gradient(circle at 20% 70%, rgba(99,102,241,0.22) 0%, transparent 52%), #120f1c", "Tramonto Alpino"),
            ("radial-gradient(circle at 30% 22%, rgba(14,165,233,0.24) 0%, transparent 48%), radial-gradient(circle at 80% 80%, rgba(168,85,247,0.20) 0%, transparent 48%), #0c1220", "Orizzonte Notturno"),
            ("radial-gradient(circle at 15% 40%, rgba(245,158,11,0.20) 0%, transparent 46%), radial-gradient(circle at 85% 65%, rgba(20,184,166,0.22) 0%, transparent 50%), #101417", "Oasi Naturale"),
        ];

        let unix_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let slot_index = match config.new_tab.wallpaper_rotation {
            ilpanda_core::config::WallpaperRotation::EveryNewTab => unix_secs / 3,
            ilpanda_core::config::WallpaperRotation::Weekly => unix_secs / (86_400 * 7),
            ilpanda_core::config::WallpaperRotation::Static => 0,
            ilpanda_core::config::WallpaperRotation::Daily => unix_secs / 86_400,
        };
        let pseudo_rand = slot_index
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407)
            >> 32;
        let (backdrop_css, credit_html, wallpaper_source_url) = if config
            .appearance
            .remote_newtab_wallpaper
            && config.new_tab.wallpaper_enabled
        {
            let cat = config.new_tab.wallpaper_category.to_ascii_lowercase();
            let filtered: Vec<&DailyPhoto> = if cat == "tutte" || cat.is_empty() {
                PHOTOS.iter().collect()
            } else {
                let m: Vec<&DailyPhoto> = PHOTOS.iter().filter(|p| p.category == cat).collect();
                if m.is_empty() {
                    PHOTOS.iter().collect()
                } else {
                    m
                }
            };
            let photo = filtered[(pseudo_rand as usize) % filtered.len()];
            let src_url = format!(
                "https://unsplash.com/?utm_source=ilpanda&credit={}",
                url_encode(photo.credit)
            );
            (
                format!(
                    "linear-gradient(180deg, rgba(8,12,11,0.46) 0%, rgba(8,12,11,0.12) 38%, rgba(8,12,11,0.16) 68%, rgba(8,12,11,0.66) 100%), url('{url}'), radial-gradient(ellipse at 50% 42%, rgba(214, 152, 78, 0.42) 0%, rgba(28, 60, 44, 0.78) 46%, #0b1310 100%)",
                    url = photo.url
                ),
                if config.new_tab.wallpaper_show_credits {
                    format!(
                        r#"<a class="nt-credit-badge" href="{src}" title="Apri pagina sorgente">Foto di {credit} &middot; Unsplash ({cat})</a>"#,
                        src = escape_html(&src_url),
                        credit = escape_html(photo.credit),
                        cat = escape_html(photo.category),
                    )
                } else {
                    String::new()
                },
                src_url,
            )
        } else if config.appearance.ambient_gradient {
            let (grad, scene_name) = LOCAL_SCENES[(pseudo_rand as usize) % LOCAL_SCENES.len()];
            (
                grad.to_string(),
                format!(
                    r#"<span>{} &middot; Zero Egress &mdash; <a href="panda://action/set?key=appearance.remote_newtab_wallpaper&val=true&return=panda%3A%2F%2Fnewtab" style="color:#A5B4FC;">Attiva foto HD gratuite</a></span>"#,
                    scene_name
                ),
                String::new(),
            )
        } else {
            (
                "linear-gradient(180deg, #101218 0%, #141720 100%)".to_string(),
                "Sfondo locale minimale (Zero Egress)".to_string(),
                String::new(),
            )
        };
        let _ = &wallpaper_source_url;

        // Top shortcuts from user's pinned shortcuts + real visited sites only (6x4 grid, max 24 slots)
        let max_grid_slots = ((config.new_tab.grid_columns.clamp(4, 8) as usize)
            * (config.new_tab.grid_max_rows.clamp(1, 6) as usize))
            .min(24);
        let mut tiles_html = String::new();
        let mut shown_urls: Vec<String> = Vec::new();
        let tile_colors = [
            "#EF4444", "#3B82F6", "#10B981", "#22C55E", "#F59E0B", "#8B5CF6", "#06B6D4", "#EC4899",
        ];

        if let Some(prof) = workspace.active_profile() {
            for (idx, sc) in prof
                .pinned_shortcuts
                .iter()
                .take(max_grid_slots)
                .enumerate()
            {
                shown_urls.push(sc.url.clone());
                let initial = sc
                    .title
                    .chars()
                    .next()
                    .unwrap_or('S')
                    .to_uppercase()
                    .to_string();
                let color = tile_colors[idx % tile_colors.len()];
                tiles_html.push_str(&format!(
                    r##"<div class="nt-tile-wrap" draggable="true" data-sc-idx="{idx}">
  <a class="nt-tile" href="{url}" title="{title}">
    <div class="nt-icon" style="--badge:{color};"><span>{initial}</span></div>
    <div class="nt-label">{title}</div>
  </a>
  <button type="button" class="nt-del" title="Rimuovi scorciatoia" aria-label="Rimuovi scorciatoia" onclick="__pandaGo('panda://action/shortcut-remove?id={id}');">&times;</button>
</div>"##,
                    idx = idx,
                    url = escape_html(&sanitize_href_url(&sc.url)),
                    title = escape_html(&sc.title),
                    id = url_encode(&sc.id),
                    color = color,
                    initial = escape_html(&initial),
                ));
            }
            if config.new_tab.dynamic_top_sites_enabled {
                let mut frequent: Vec<_> = prof
                    .visited_sites
                    .iter()
                    .filter(|vs| vs.visit_count >= 2)
                    .collect();
                frequent.sort_by(|a, b| {
                    b.visit_count
                        .cmp(&a.visit_count)
                        .then_with(|| b.last_visited_unix.cmp(&a.last_visited_unix))
                });
                for (idx, vs) in frequent.into_iter().take(4).enumerate() {
                    if shown_urls.len() >= max_grid_slots {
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
                        r##"<div class="nt-tile-wrap">
  <a class="nt-tile" href="{url}" title="{host}">
    <div class="nt-icon" style="--badge:{color};"><span>{initial}</span></div>
    <div class="nt-label">{label}</div>
  </a>
</div>"##,
                        url = escape_html(&sanitize_href_url(&vs.origin)),
                        host = escape_html(host),
                        color = color,
                        initial = escape_html(&initial),
                        label = escape_html(&cap_label),
                    ));
                }
            }
        }

        let mut cat_pills = String::new();
        let off_cls = if !config.general.news_enabled {
            "nt-cat-pill active"
        } else {
            "nt-cat-pill"
        };
        cat_pills.push_str(&format!(
            r#"<a class="{cls}" href="panda://action/news-category?cat=off">Off</a>"#,
            cls = off_cls
        ));
        for spec in NEWS_CATEGORIES {
            let is_act = config.general.news_enabled
                && config.general.news_category.eq_ignore_ascii_case(spec.key);
            let cls = if is_act {
                "nt-cat-pill active"
            } else {
                "nt-cat-pill"
            };
            cat_pills.push_str(&format!(
                r#"<a class="{cls}" href="panda://action/news-category?cat={key}">{lbl}</a>"#,
                cls = cls,
                key = spec.key,
                lbl = spec.label,
            ));
        }

        let mut lang_opts = String::new();
        for l in NEWS_LANGUAGES {
            let sel_attr = if config.general.news_language.eq_ignore_ascii_case(l.code) {
                "selected"
            } else {
                ""
            };
            lang_opts.push_str(&format!(
                r#"<option value="{code}" {sel_attr}>{lbl}</option>"#,
                code = l.code,
                sel_attr = sel_attr,
                lbl = l.label,
            ));
        }

        let news_cards_html = if config.general.news_enabled {
            if news_items.is_empty() {
                r#"<div class="nt-news-empty">Nessuna notizia caricata al momento. Premi <strong>Aggiorna</strong> oppure verifica la connessione di rete.</div>"#.to_string()
            } else {
                let mut ranked_news = news_items.to_vec();
                if let Some(prof) = workspace.active_profile() {
                    ilpanda_core::news::rank_news_for_interests(
                        &mut ranked_news,
                        &prof.news_interest_scores,
                    );
                }
                let accents = [
                    "#7B8CFF", "#10B981", "#F59E0B", "#38BDF8", "#A855F7", "#EC4899",
                ];
                let total_news = ranked_news.len().min(60);
                let mut cards = String::from(r#"<div class="nt-news-grid" id="newsGrid">"#);
                for (i, item) in ranked_news.iter().take(60).enumerate() {
                    let is_lazy_batch = i >= 15;
                    let accent = accents[i % accents.len()];
                    let media_html = if let Some(ref img) = item.image_url {
                        let img_attr = if is_lazy_batch {
                            format!(r#"data-src="{}""#, escape_html(img))
                        } else {
                            format!(r#"src="{}""#, escape_html(img))
                        };
                        format!(
                            r##"<div class="nt-news-thumb"><img {img_attr} alt="" loading="lazy" decoding="async" referrerpolicy="no-referrer" onerror="this.style.display='none';this.nextElementSibling.style.display='flex';" /><div class="nt-news-fallback" style="display:none;--na:{accent};"><span>{src}</span></div></div>"##,
                            img_attr = img_attr,
                            accent = accent,
                            src = escape_html(&item.source),
                        )
                    } else {
                        format!(
                            r##"<div class="nt-news-thumb"><div class="nt-news-fallback" style="--na:{accent};"><span>{src}</span></div></div>"##,
                            accent = accent,
                            src = escape_html(&item.source),
                        )
                    };
                    let time_html = if item.published.is_empty() {
                        String::new()
                    } else {
                        format!(
                            r#"<span class="nt-news-time">{}</span>"#,
                            escape_html(&item.published.chars().take(22).collect::<String>())
                        )
                    };
                    let sum_html = if item.summary.is_empty() {
                        String::new()
                    } else {
                        format!(
                            r#"<div class="nt-news-sum">{}</div>"#,
                            escape_html(&item.summary)
                        )
                    };
                    let hidden_cls = if is_lazy_batch { " nt-news-hidden" } else { "" };
                    let hidden_style = if is_lazy_batch {
                        r#" style="display:none;""#
                    } else {
                        ""
                    };
                    cards.push_str(&format!(
                        r##"<a class="nt-news-card{hidden_cls}" data-news-idx="{i}"{hidden_style} href="{url}" title="{title}" data-search="{search}">
  {media_html}
  <div class="nt-news-body">
    <div class="nt-news-meta"><span class="nt-news-src">{src}</span>{time_html}</div>
    <div class="nt-news-ttl">{title}</div>
    {sum_html}
  </div>
</a>"##,
                        hidden_cls = hidden_cls,
                        i = i,
                        hidden_style = hidden_style,
                        url = escape_html(&sanitize_href_url(&item.link)),
                        title = escape_html(&item.title),
                        search = escape_html(
                            &format!("{} {} {}", item.title, item.source, item.summary)
                                .to_lowercase()
                        ),
                        media_html = media_html,
                        src = escape_html(&item.source),
                        time_html = time_html,
                        sum_html = sum_html,
                    ));
                }
                cards.push_str("</div>");
                if total_news > 15 {
                    cards.push_str(
                        r##"<div id="newsLoadSentinel" style="display:flex;justify-content:center;padding:24px 0 8px 0;">
  <button type="button" id="newsMoreBtn" class="btn" onclick="loadNextNewsBatch()">Carica altre 15 notizie</button>
</div>"##,
                    );
                }
                cards
            }
        } else {
            r#"<div class="nt-news-empty">Scorri verso il basso o scegli una categoria per attivare il feed RSS globale gratuito (nessun abbonamento, aggiornato automaticamente ogni 15 minuti).</div>"#.to_string()
        };

        let news_active_flag = if config.general.news_enabled {
            "true"
        } else {
            "false"
        };

        format!(
            r##"<!DOCTYPE html>
<html lang="it">
<head>
  <meta charset="UTF-8">
  <title>Nuova Scheda — IlPanda</title>
  {styles}
  <style>
    html {{ scroll-behavior: smooth; }}
    body {{
      margin: 0; min-height: 100vh; overflow-y: auto;
      background-color: #0d1613;
      color: #FFFFFF;
      user-select: none;
    }}
    .nt-bg-fixed {{
      position: fixed; inset: 0; z-index: -1; pointer-events: none;
      background-image: {backdrop_css};
      background-size: cover;
      background-position: center;
      transform: translateZ(0);
    }}
    .nt-hero {{
      min-height: 92vh;
      display: flex; flex-direction: column; justify-content: space-between;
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
      display: flex; flex-wrap: wrap; justify-content: center; gap: 14px 12px;
      padding-top: 4px; max-width: 560px; margin: 0 auto;
    }}
    .nt-credit-badge {{
      display: inline-flex; align-items: center; gap: 6px; padding: 5px 10px; border-radius: 999px;
      background: rgba(15, 17, 24, 0.62); backdrop-filter: blur(8px);
      border: 1px solid rgba(255,255,255,0.14); color: rgba(255,255,255,0.92);
      font-size: 11.5px; text-decoration: none;
    }}
    .nt-credit-badge:hover {{ background: rgba(25, 28, 38, 0.85); color: #FFFFFF; }}
    .nt-tile-wrap {{
      position: relative; width: 68px;
    }}
    .nt-tile {{
      width: 68px; display: flex; flex-direction: column;
      align-items: center; gap: 6px; color: #FFFFFF; text-decoration: none;
      cursor: pointer; background: none; border: none; padding: 0; font: inherit;
    }}
    .nt-tile:hover .nt-icon {{ background: rgba(255,255,255,0.22); border-color: rgba(255,255,255,0.34); }}
    .nt-icon {{
      width: 48px; height: 48px; border-radius: 12px;
      background: rgba(255,255,255,0.14);
      border: 1px solid rgba(255,255,255,0.18);
      display: flex; align-items: center; justify-content: center;
      transition: background-color 120ms ease, border-color 120ms ease;
    }}
    .nt-icon span {{
      width: 28px; height: 28px; border-radius: 8px;
      background: var(--badge, rgba(255,255,255,0.22));
      display: flex; align-items: center; justify-content: center;
      font-size: 14px; font-weight: 800; color: #FFFFFF;
    }}
    .nt-icon.nt-add-ico {{ color: #FFFFFF; }}
    .nt-label {{
      font-size: 11px; font-weight: 500; color: rgba(255,255,255,0.92);
      text-shadow: 0 1px 6px rgba(0,0,0,0.65);
      max-width: 68px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis;
      text-align: center;
    }}
    .nt-del {{
      position: absolute; top: -5px; right: 2px; width: 18px; height: 18px;
      border-radius: 50%; border: none; background: rgba(15,18,24,0.92); color: #F87171;
      font-size: 12px; line-height: 1; display: none; align-items: center; justify-content: center;
      cursor: pointer; z-index: 3; padding: 0;
    }}
    .nt-tile-wrap:hover .nt-del {{ display: flex; }}
    .nt-top-right {{ display: flex; justify-content: flex-end; }}
    .nt-gear {{
      width: 34px; height: 34px; border-radius: 9px;
      background: rgba(20, 24, 30, 0.72);
      border: 1px solid rgba(255,255,255,0.12);
      color: rgba(255,255,255,0.88);
      display: inline-flex; align-items: center; justify-content: center;
      transition: background-color 140ms ease, color 140ms ease;
    }}
    .nt-gear:hover {{ background: rgba(255,255,255,0.20); color: #FFFFFF; }}

    .nt-hero-foot {{
      display: grid; grid-template-columns: 1fr auto 1fr; align-items: center;
      padding: 12px 26px 18px 26px; gap: 14px;
    }}
    .nt-credit {{ font-size: 11.5px; color: rgba(255,255,255,0.72); justify-self: start; }}
    .nt-scroll-hint {{
      display: inline-flex; align-items: center; gap: 8px;
      padding: 8px 16px; border-radius: 999px;
      background: rgba(18, 20, 26, 0.84); border: 1px solid rgba(255,255,255,0.12);
      color: #E5E7EB; font-size: 12px; font-weight: 600; cursor: pointer;
    }}
    .nt-scroll-hint:hover {{ background: rgba(30, 34, 44, 0.94); color: #FFFFFF; }}

    .nt-news-section {{
      max-width: 1260px; width: 100%; margin: 0 auto 48px auto; padding: 0 24px;
    }}
    .nt-news-dock {{
      background: rgba(18, 20, 26, 0.94);
      border: 1px solid rgba(255,255,255,0.10);
      border-radius: 16px; padding: 20px 22px;
    }}
    .nt-news-hdr {{
      display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 12px;
      padding-bottom: 14px; border-bottom: 1px solid rgba(255,255,255,0.08);
    }}
    .nt-news-title-row {{ display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }}
    .nt-news-lbl {{
      font-size: 1.05em; font-weight: 700; letter-spacing: -0.01em; color: #FFFFFF;
    }}
    .nt-news-badge {{
      font-size: 11px; font-weight: 600; padding: 3px 9px; border-radius: 999px;
      background: rgba(16,185,129,0.16); color: #6EE7B7;
    }}
    .nt-news-controls {{ display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }}
    .nt-news-search {{
      background: #131419; border: 1px solid rgba(255,255,255,0.10); border-radius: 8px;
      color: #F3F4F6; padding: 6px 11px; font-size: 12.5px; min-width: 190px; outline: none;
    }}
    .nt-news-search:focus {{ border-color: #7B8CFF; }}
    .nt-cat-pills {{ display: flex; gap: 6px; flex-wrap: wrap; margin-top: 12px; }}
    .nt-cat-pill {{
      padding: 6px 12px; border-radius: 8px; font-size: 12px; font-weight: 600;
      color: var(--muted); background: rgba(255,255,255,0.04); text-decoration: none;
      transition: background-color 120ms ease, color 120ms ease;
    }}
    .nt-cat-pill:hover {{ background: rgba(255,255,255,0.10); color: #FFFFFF; }}
    .nt-cat-pill.active {{ background: rgba(123,140,255,0.24); color: #FFFFFF; }}
    .nt-news-grid {{
      display: grid; grid-template-columns: repeat(auto-fill, minmax(290px, 1fr));
      gap: 14px; margin-top: 16px;
    }}
    .nt-news-card {{
      display: flex; flex-direction: column; overflow: hidden;
      background: rgba(255,255,255,0.035); border: 1px solid rgba(255,255,255,0.08);
      border-radius: 12px; text-decoration: none; color: #F3F4F6;
      transition: border-color 140ms ease, background-color 140ms ease;
    }}
    .nt-news-card:hover {{ background: rgba(255,255,255,0.07); border-color: rgba(123,140,255,0.48); }}
    .nt-news-thumb {{
      width: 100%; height: 152px; background: #14161D; overflow: hidden; position: relative;
    }}
    .nt-news-thumb img {{
      width: 100%; height: 100%; object-fit: cover; display: block;
    }}
    .nt-news-fallback {{
      width: 100%; height: 100%;
      background: linear-gradient(135deg, rgba(19,21,28,0.95) 0%, var(--na, #7B8CFF) 180%);
      display: flex; align-items: flex-end; justify-content: flex-start; padding: 12px 14px;
    }}
    .nt-news-fallback span {{
      font-size: 11px; font-weight: 700; letter-spacing: 0.06em; text-transform: uppercase;
      color: rgba(255,255,255,0.86); background: rgba(0,0,0,0.36); padding: 4px 8px; border-radius: 6px;
    }}
    .nt-news-body {{
      padding: 12px 14px 14px 14px; display: flex; flex-direction: column; gap: 6px; flex: 1;
    }}
    .nt-news-meta {{ display: flex; align-items: center; justify-content: space-between; gap: 8px; }}
    .nt-news-src {{
      font-size: 10.5px; font-weight: 700; color: #8B9CFF; text-transform: uppercase; letter-spacing: 0.05em;
    }}
    .nt-news-time {{ font-size: 10.5px; color: var(--muted); }}
    .nt-news-ttl {{
      font-size: 14px; font-weight: 600; line-height: 1.38; color: #F9FAFB;
      display: -webkit-box; -webkit-line-clamp: 3; -webkit-box-orient: vertical; overflow: hidden;
    }}
    .nt-news-sum {{
      font-size: 12px; color: var(--muted); line-height: 1.42;
      display: -webkit-box; -webkit-line-clamp: 2; -webkit-box-orient: vertical; overflow: hidden;
    }}
    .nt-news-empty {{ font-size: 13px; color: var(--muted); padding: 18px 4px 6px 4px; }}

    .nt-modal-bg {{
      position: fixed; inset: 0; background: rgba(0,0,0,0.72);
      display: none; align-items: center; justify-content: center;
      z-index: 99;
    }}
    .nt-modal-bg.open {{ display: flex; }}
    .nt-modal {{
      width: 390px; max-width: 92vw; background: #191B22; border: 1px solid rgba(255,255,255,0.12);
      border-radius: 14px; padding: 20px; display: flex; flex-direction: column; gap: 12px;
    }}
    .nt-modal h3 {{ margin: 0; font-size: 1.05em; }}
    /* Aether Fluid Motion System (v1.2.0 — BUG-124, GPL-3.0-or-later) */
    :root {{
      --aether-ease-spring: cubic-bezier(0.22, 1, 0.36, 1);
      --aether-ease-snappy: cubic-bezier(0.2, 0.85, 0.3, 1);
      --aether-ease-exit: cubic-bezier(0.4, 0, 1, 1);
      --aether-dur-micro: 140ms;
      --aether-dur-panel: 260ms;
      --aether-dur-page: 300ms;
    }}
    @keyframes aether-sheet-in {{
      from {{ opacity: 0; transform: translateY(10px) scale(0.975); }}
      to   {{ opacity: 1; transform: translateY(0) scale(1); }}
    }}
    @keyframes aether-pill-pulse {{
      from {{ opacity: 0.72; transform: scale(0.96); }}
      to   {{ opacity: 1; transform: scale(1); }}
    }}
    .nt-modal {{ animation: aether-sheet-in var(--aether-dur-panel) var(--aether-ease-spring) both; will-change: transform, opacity; }}
    .nt-tile, .nt-gear {{ transition: transform var(--aether-dur-micro) var(--aether-ease-snappy), opacity var(--aether-dur-micro) var(--aether-ease-snappy); }}
    .nt-tile:active, .nt-gear:active {{ transform: scale(0.965); }}
    @media (prefers-reduced-motion: reduce) {{
      *, *::before, *::after {{
        animation-duration: 0.01ms !important;
        animation-iteration-count: 1 !important;
        transition-duration: 0.01ms !important;
      }}
    }}
  </style>
</head>
<body>
  <div class="nt-bg-fixed" aria-hidden="true"></div>
  <section class="nt-hero" id="nt-hero" data-wp-src="{wp_src}" data-wp-click="{wp_click}">
    <div class="nt-top">
      <div id="nt-clock" class="nt-clock">--:--</div>
      <div class="nt-tiles">
        {tiles_html}
        <button type="button" class="nt-tile" onclick="openAddShortcut()">
          <div class="nt-icon nt-add-ico">{ico_plus}</div>
          <div class="nt-label">Aggiungi</div>
        </button>
      </div>
      <div class="nt-top-right" style="gap:8px;">
        <a class="nt-gear" href="panda://adblock" title="AdBlock" aria-label="AdBlock">{ico_shield}</a>
        <a class="nt-gear" href="panda://settings" title="Impostazioni" aria-label="Impostazioni">{ico_gear}</a>
      </div>
    </div>

    <div class="nt-hero-foot">
      <div class="nt-credit">{credit_html}</div>
      <button type="button" class="nt-scroll-hint" onclick="scrollToNews()">
        <span>Notizie dal mondo</span>
        <span aria-hidden="true">&darr;</span>
      </button>
      <div style="width:120px;"></div>
    </div>
  </section>

  <section id="news-section" class="nt-news-section" aria-label="Notizie">
    <div class="nt-news-dock">
      <div class="nt-news-hdr">
        <div class="nt-news-title-row">
          <span class="nt-news-lbl">Notizie</span>
          <span class="nt-news-badge">Aggiornamento automatico 15 min</span>
        </div>
        <div class="nt-news-controls">
          <input id="newsFilter" class="nt-news-search" type="text" placeholder="Filtra notizie..." oninput="filterNewsCards()" />
          <select aria-label="Regione notizie" onchange="__pandaGo('panda://action/news-lang?lang='+encodeURIComponent(this.value))">
            {lang_opts}
          </select>
          <a class="btn" href="panda://action/news-refresh" style="padding:6px 12px;font-size:12px;">Aggiorna</a>
        </div>
      </div>
      <div class="nt-cat-pills">{cat_pills}</div>
      {news_cards_html}
    </div>
  </section>

  <div id="scModal" class="nt-modal-bg" onclick="if(event.target===this)closeAddShortcut()">
    <div class="nt-modal">
      <h3>Aggiungi scorciatoia</h3>
      <input id="scTitle" type="text" placeholder="Nome (es. GitHub)" onkeydown="if(event.key==='Enter')document.getElementById('scUrl').focus()" />
      <input id="scUrl" type="text" placeholder="Indirizzo web (es. https://...)" onkeydown="if(event.key==='Enter')saveShortcut()" />
      <div style="display:flex;justify-content:flex-end;gap:8px;margin-top:4px;">
        <button type="button" class="btn" onclick="closeAddShortcut()">Annulla</button>
        <button type="button" class="btn btn-primary" onclick="saveShortcut()">Salva</button>
      </div>
    </div>
  </div>

  <script>
    const newsActive = {news_active_flag};
    let newsActivated = false;

    function updateClock() {{
      const d = new Date();
      const hh = String(d.getHours()).padStart(2, '0');
      const mm = String(d.getMinutes()).padStart(2, '0');
      const el = document.getElementById('nt-clock');
      if (el) el.textContent = hh + ':' + mm;
    }}
    updateClock();
    setInterval(updateClock, 10000);

    (function() {{
      var hero = document.getElementById('nt-hero');
      if (hero) {{
        hero.addEventListener('click', function(ev) {{
          if (ev.target !== hero) return;
          var src = hero.getAttribute('data-wp-src') || '';
          var allow = hero.getAttribute('data-wp-click') === 'true';
          if (allow && /^https?:\/\//i.test(src)) window.location.href = src;
        }});
      }}
    }})();
    function scrollToNews() {{
      const sec = document.getElementById('news-section');
      if (sec) sec.scrollIntoView({{ behavior: 'smooth' }});
      maybeActivateNews();
    }}

    function maybeActivateNews() {{
      if (newsActivated || newsActive) return;
      newsActivated = true;
      __pandaGo('panda://action/news-activate');
    }}

    if ('IntersectionObserver' in window && !newsActive) {{
      const sec = document.getElementById('news-section');
      if (sec) {{
        const obs = new IntersectionObserver((entries) => {{
          if (entries.some(e => e.isIntersecting)) {{
            obs.disconnect();
            maybeActivateNews();
          }}
        }}, {{ threshold: 0.18 }});
        obs.observe(sec);
      }}
    }}

    if (newsActive) {{
      setInterval(() => {{
        if (document.visibilityState === 'visible') {{
          __pandaGo('panda://action/news-refresh');
        }}
      }}, 900000);
    }}

    let newsShownCount = 15;
    function revealCardImage(card) {{
      const img = card.querySelector('img[data-src]');
      if (img) {{
        img.src = img.getAttribute('data-src');
        img.removeAttribute('data-src');
      }}
    }}
    function loadNextNewsBatch() {{
      const hidden = Array.from(document.querySelectorAll('.nt-news-card.nt-news-hidden'));
      const slice = hidden.slice(0, 15);
      slice.forEach(c => {{
        c.classList.remove('nt-news-hidden');
        c.style.display = '';
        revealCardImage(c);
      }});
      newsShownCount += slice.length;
      if (hidden.length <= 15) {{
        const sent = document.getElementById('newsLoadSentinel');
        if (sent) sent.style.display = 'none';
      }}
    }}

    if ('IntersectionObserver' in window && newsActive) {{
      const sent = document.getElementById('newsLoadSentinel');
      if (sent) {{
        const pageObs = new IntersectionObserver((entries) => {{
          if (entries.some(e => e.isIntersecting)) {{
            loadNextNewsBatch();
          }}
        }}, {{ rootMargin: '180px' }});
        pageObs.observe(sent);
      }}
    }}

    function filterNewsCards() {{
      const q = (document.getElementById('newsFilter').value || '').trim().toLowerCase();
      document.querySelectorAll('.nt-news-card').forEach(c => {{
        if (!q) {{
          c.style.display = c.classList.contains('nt-news-hidden') ? 'none' : '';
          return;
        }}
        const txt = c.getAttribute('data-search') || '';
        const match = txt.includes(q);
        c.style.display = match ? '' : 'none';
        if (match) revealCardImage(c);
      }});
    }}

    function openAddShortcut() {{
      document.getElementById('scTitle').value = '';
      document.getElementById('scUrl').value = '';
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
        __pandaGo('panda://action/shortcut-add?title=' + encodeURIComponent(t) + '&url=' + encodeURIComponent(u));
      }}
    }}
  </script>
</body>
</html>"##,
            styles = Self::base_styles(config),
            backdrop_css = backdrop_css,
            tiles_html = tiles_html,
            ico_plus = Self::svg_icon("plus"),
            ico_shield = Self::svg_icon("shield"),
            ico_gear = Self::svg_icon("gear"),
            credit_html = credit_html,
            lang_opts = lang_opts,
            cat_pills = cat_pills,
            news_cards_html = news_cards_html,
            news_active_flag = news_active_flag,
            wp_src = escape_html(&wallpaper_source_url),
            wp_click = if config.new_tab.wallpaper_click_opens_source {
                "true"
            } else {
                "false"
            },
        )
    }

    fn render_settings(
        config: &MasterConfig,
        extensions: &[InstalledExtension],
        workspace: &WorkspaceStore,
        webapps: &[WebAppView],
        lang_packs: &[LanguagePackInfo],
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
            "come-iniziare" | "ricerca" | "lingue" => "generale",
            "permessi" | "vault" => "privacy",
            "profili" | "estensioni" | "prestazioni" => "sistema",
            "aspetto" | "privacy" | "sistema" | "info" | "generale" => active_tab,
            _ => "generale",
        };
        let nav_cls = |id: &str| {
            if normalized_tab == id {
                "nav-item active"
            } else {
                "nav-item"
            }
        };
        let sec_cls = |id: &str| {
            if normalized_tab == id {
                "panel active"
            } else {
                "panel"
            }
        };
        let (prof_name, prof_is_temp) = workspace
            .active_profile()
            .map(|p| (p.name.as_str(), p.is_temporary))
            .unwrap_or(("Nessun profilo attivo", false));
        let ico_panda_img = format!(
            r#"<img src="{}" alt="IlPanda" style="width:22px;height:22px;border-radius:6px;" />"#,
            Self::browser_icon_data_uri()
        );

        let fallback_packs = [
            LanguagePackInfo {
                code: "en".to_string(),
                name: "Inglese".to_string(),
                installed: true,
                builtin: true,
                entries_count: 90,
            },
            LanguagePackInfo {
                code: "es".to_string(),
                name: "Spagnolo".to_string(),
                installed: false,
                builtin: false,
                entries_count: 0,
            },
            LanguagePackInfo {
                code: "fr".to_string(),
                name: "Francese".to_string(),
                installed: false,
                builtin: false,
                entries_count: 0,
            },
            LanguagePackInfo {
                code: "de".to_string(),
                name: "Tedesco".to_string(),
                installed: false,
                builtin: false,
                entries_count: 0,
            },
            LanguagePackInfo {
                code: "pt".to_string(),
                name: "Portoghese".to_string(),
                installed: false,
                builtin: false,
                entries_count: 0,
            },
        ];
        let packs_to_render = if lang_packs.is_empty() {
            &fallback_packs[..]
        } else {
            lang_packs
        };
        let mut lang_packs_html = String::new();
        for lp in packs_to_render {
            let action = if lp.builtin {
                r#"<span class="pill">Preinstallato</span>"#.to_string()
            } else if lp.installed {
                format!(
                    r#"<div style="display:flex;gap:8px;align-items:center;"><span class="pill pill-accent">Installato</span><a class="btn btn-danger" href="panda://action/langpack-remove?lang={code}">Rimuovi</a></div>"#,
                    code = url_encode(&lp.code)
                )
            } else {
                format!(
                    r#"<a class="btn btn-primary" href="panda://action/langpack-install?lang={code}">Scarica pacchetto</a>"#,
                    code = url_encode(&lp.code)
                )
            };
            lang_packs_html.push_str(&format!(
                r#"<div class="cell-row">
  <span class="cell-lbl"><span>{name}</span> <code style="font-size:0.8em;color:var(--muted);">{code}</code></span>
  {action}
</div>"#,
                name = escape_html(&lp.name),
                code = escape_html(&lp.code.to_uppercase()),
                action = action,
            ));
        }

        let mut news_cat_options = String::new();
        for spec in NEWS_CATEGORIES {
            let is_sel = config.general.news_category.eq_ignore_ascii_case(spec.key);
            news_cat_options.push_str(&format!(
                r#"<option value="{key}" {s}>{lbl}</option>"#,
                key = spec.key,
                s = sel(is_sel),
                lbl = spec.label,
            ));
        }
        let mut news_lang_options = String::new();
        for lang in NEWS_LANGUAGES {
            let is_sel = config.general.news_language.eq_ignore_ascii_case(lang.code);
            news_lang_options.push_str(&format!(
                r#"<option value="{code}" {s}>{lbl}</option>"#,
                code = lang.code,
                s = sel(is_sel),
                lbl = lang.label,
            ));
        }

        format!(
            r##"<!DOCTYPE html>
<html lang="it">
<head>
  <meta charset="UTF-8">
  <title>Impostazioni — IlPanda</title>
  {styles}
  <style>
    :root {{ --accent: #7B8CFF; }}
    body {{ background: var(--bg); color: var(--text); }}
    .settings-shell {{
      display: grid; grid-template-columns: 244px 1fr; min-height: 100vh;
    }}
    .settings-nav {{
      background: var(--card); border-right: 1px solid var(--border);
      padding: 18px 12px; display: flex; flex-direction: column; gap: 3px;
      position: sticky; top: 0; height: 100vh; overflow-y: auto;
      contain: layout style;
    }}
    .nav-brand {{
      display: flex; align-items: center; gap: 9px;
      padding: 4px 10px 14px 10px; font-size: 1.08em; font-weight: 700; color: #F3F4F6;
      letter-spacing: -0.01em;
    }}
    .nav-search-side {{
      display: flex; align-items: center; gap: 8px;
      background: #1B1C22; border: 1px solid rgba(255,255,255,0.08);
      border-radius: 8px; padding: 7px 10px; margin: 0 2px 12px 2px;
      transition: border-color 140ms ease;
    }}
    .nav-search-side:focus-within {{ border-color: #7B8CFF; }}
    .nav-search-side input {{
      width: 100%; background: transparent; border: none; color: #F3F4F6;
      font-size: 0.85em; padding: 0; outline: none; box-shadow: none;
    }}
    .nav-search-side input:focus {{ box-shadow: none; }}
    .nav-item {{
      display: flex; align-items: center; gap: 10px;
      padding: 8px 11px; border-radius: 8px; border: 1px solid transparent;
      background: transparent; color: var(--muted); font-weight: 500; font-size: 0.88em;
      cursor: pointer; text-align: left; width: 100%;
      transition: background-color 120ms ease, color 120ms ease;
    }}
    .nav-item:hover {{ background: rgba(255,255,255,0.045); color: #F3F4F6; }}
    .nav-item.active {{
      background: rgba(123, 140, 255, 0.16); border-color: rgba(123, 140, 255, 0.28);
      color: #FFFFFF; font-weight: 600;
    }}
    .nav-bottom {{ margin-top: auto; padding-top: 10px; border-top: 1px solid rgba(255,255,255,0.06); display: flex; flex-direction: column; gap: 4px; }}
    .nav-ver {{ font-size: 0.75em; color: #6B7280; padding: 2px 11px; }}

    .settings-main-wrap {{ padding: 30px 42px 64px 42px; }}
    .settings-col {{ max-width: 760px; margin: 0 auto; }}
    .panel {{ display: none; }}
    .panel.active {{ display: block; }}
    .panel-head {{ margin: 0 0 18px 2px; }}
    .panel-head h1 {{ margin: 0 0 4px 0; font-size: 1.5em; font-weight: 700; letter-spacing: -0.02em; color: #F9FAFB; display: flex; align-items: center; gap: 10px; }}
    .panel-head p {{ margin: 0; font-size: 0.87em; color: var(--muted); }}
    .sec-title {{
      font-size: 0.78em; font-weight: 700; text-transform: uppercase; letter-spacing: 0.06em;
      color: var(--muted); margin: 20px 0 8px 4px;
    }}
    .sec-title:first-child {{ margin-top: 0; }}
    .b-card {{
      background: var(--card); border: 1px solid var(--border);
      border-radius: 18px; overflow: hidden; margin-bottom: 14px;
      box-shadow: 0 10px 28px rgba(0, 0, 0, 0.22), inset 0 1px 0 rgba(255,255,255,0.10);
    }}
    .b-row {{
      display: flex; align-items: center; justify-content: space-between; gap: 18px;
      padding: 14px 18px; border-bottom: 1px solid rgba(255,255,255,0.055);
      color: inherit; text-decoration: none;
      transition: background-color 120ms ease;
    }}
    .b-row:last-child {{ border-bottom: none; }}
    a.b-row:hover {{ background: rgba(255,255,255,0.03); }}
    .b-row-col {{ display: flex; flex-direction: column; gap: 11px; padding: 15px 18px; border-bottom: 1px solid rgba(255,255,255,0.055); }}
    .b-row-col:last-child {{ border-bottom: none; }}
    .row-main {{ display: flex; align-items: flex-start; gap: 11px; min-width: 0; }}
    .row-ico {{ color: var(--muted); margin-top: 2px; flex-shrink: 0; display: flex; }}
    .radio-opt {{
      display: flex; align-items: center; gap: 10px; cursor: pointer; font-size: 0.9em; color: #E5E7EB;
    }}
    .radio-opt input[type="radio"] {{
      accent-color: #7B8CFF; width: 15px; height: 15px; cursor: pointer;
    }}
    .layout-grid {{
      display: grid; grid-template-columns: repeat(3, 1fr); gap: 11px;
    }}
    .layout-card {{
      display: flex; flex-direction: column; gap: 8px; padding: 12px;
      background: #15161B; border: 1px solid rgba(255,255,255,0.08); border-radius: 10px;
      color: #E5E7EB; cursor: pointer; text-align: left;
      transition: border-color 130ms ease, background-color 130ms ease;
    }}
    .layout-card:hover {{ border-color: rgba(123, 140, 255, 0.5); }}
    .layout-card.active {{ border-color: #7B8CFF; background: rgba(123, 140, 255, 0.14); }}
    .layout-preview {{
      width: 100%; height: 52px; border-radius: 7px; background: #0E0E12;
      border: 1px solid rgba(255,255,255,0.07); overflow: hidden; display: block;
    }}
    .swatch-row {{ display: flex; gap: 8px; flex-wrap: wrap; }}
    .swatch-btn {{
      display: inline-flex; align-items: center; gap: 7px; padding: 6px 12px;
      border-radius: 8px; border: 1px solid rgba(255,255,255,0.08); background: #15161B;
      color: #E5E7EB; font-size: 0.82em; font-weight: 600; cursor: pointer;
      transition: border-color 120ms ease, background-color 120ms ease;
    }}
    .swatch-btn:hover {{ border-color: rgba(123, 140, 255, 0.5); }}
    .swatch-btn.active {{ border-color: #7B8CFF; background: rgba(123, 140, 255, 0.16); color: #FFFFFF; }}
    .swatch-dot {{ width: 11px; height: 11px; border-radius: 50%; border: 1px solid rgba(255,255,255,0.28); }}
    .save-toast {{
      position: fixed; bottom: 18px; right: 22px; padding: 8px 14px; border-radius: 8px;
      background: #1E2028; border: 1px solid rgba(16,185,129,0.4); color: #A7F3D0;
      font-size: 0.82em; font-weight: 600; opacity: 0; pointer-events: none;
      transform: translateY(6px); transition: opacity 150ms ease, transform 150ms ease;
    }}
    .save-toast.show {{ opacity: 1; transform: translateY(0); }}
    @media (max-width: 780px) {{
      .settings-shell {{ grid-template-columns: 1fr; }}
      .settings-nav {{ position: static; height: auto; border-right: none; border-bottom: 1px solid rgba(255,255,255,0.08); }}
      .settings-main-wrap {{ padding: 20px 18px 44px 18px; }}
      .layout-grid {{ grid-template-columns: 1fr; }}
    }}
  </style>
  <script>
    let currentTab = "{active_tab}";
    let toastTimer = null;
    function showSavedToast() {{
      const el = document.getElementById('saveToast');
      if (!el) return;
      el.classList.add('show');
      clearTimeout(toastTimer);
      toastTimer = setTimeout(() => el.classList.remove('show'), 1400);
    }}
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
      const needsReload = (
        key === 'appearance.theme' ||
        key === 'appearance.custom_color' ||
        key === 'appearance.tab_layout' ||
        key === 'appearance.compact_mode' ||
        key === 'appearance.reduced_motion' ||
        key === 'appearance.font_size'
      );
      const rawUrl = 'panda://action/set?key=' + encodeURIComponent(key) + '&val=' + encodeURIComponent(val) + '&tab=' + encodeURIComponent(currentTab) + (needsReload ? '' : '&silent=1');
      const url = window.__pandaActionUrl ? window.__pandaActionUrl(rawUrl) : rawUrl;
      if (needsReload) {{
        __pandaGo(url);
      }} else {{
        const frame = document.getElementById('__must_bg_action');
        if (frame) {{
          frame.src = url;
        }} else {{
          __pandaGo(url);
        }}
        showSavedToast();
      }}
    }}
  </script>
</head>
<body>
  <iframe id="__must_bg_action" title="background-setting-sync" style="display:none;width:0;height:0;border:0;"></iframe>
  <div id="saveToast" class="save-toast" role="status" aria-live="polite">Impostazione salvata</div>
  <div class="settings-shell">
    <nav class="settings-nav" aria-label="Categorie impostazioni">
      <div class="nav-brand">{ico_panda}<span>Impostazioni</span></div>
      <div class="nav-search-side">
        <span style="color:var(--muted);display:flex;">{ico_src}</span>
        <input id="settings-search" type="text" aria-label="Cerca nelle impostazioni" placeholder="Cerca nelle impostazioni" oninput="filterSettings(this.value)" />
      </div>
      <button id="nav-generale" class="{n_gen}" onclick="showSection('generale')">{ico_rocket}<span>Generale</span></button>
      <button id="nav-aspetto" class="{n_asp}" onclick="showSection('aspetto')">{ico_pal}<span>Aspetto</span></button>
      <button id="nav-privacy" class="{n_pri}" onclick="showSection('privacy')">{ico_shd}<span>Privacy</span></button>
      <button id="nav-sistema" class="{n_sys}" onclick="showSection('sistema')">{ico_cpu}<span>Sistema</span></button>
      <div class="nav-bottom">
        <button id="nav-info" class="{n_inf}" onclick="showSection('info')">{ico_inf}<span>Info</span></button>
        <div class="nav-ver">v{app_ver} &bull; {engine}</div>
      </div>
    </nav>

    <div class="settings-main-wrap">
      <main class="settings-col">
        <section id="sec-generale" class="{s_gen}">
          <div class="panel-head"><h1>{ico_rocket} Generale</h1><p>Avvio, ricerca, lingua e preferenze di navigazione.</p></div>
          <div class="sec-title">Avvio</div>
          <div class="b-card">
            <div class="b-row-col">
              <div class="label">All'apertura</div>
              <label class="radio-opt"><input type="radio" name="startup" value="newtab" {r_new} onchange="applySetting('general.startup', 'newtab')" /> Nuova scheda</label>
              <label class="radio-opt"><input type="radio" name="startup" value="restore" {r_res} onchange="applySetting('general.startup', 'restore')" /> Ripristina sessione precedente</label>
            </div>
            <div class="b-row">
              <div class="row-main"><span class="row-ico">{ico_user}</span><div><div class="label">Selettore profili all'avvio</div><div class="desc">Mostrato automaticamente solo con pi&ugrave; di un profilo persistente.</div></div></div>
              {sw_picker}
            </div>
            <div class="b-row">
              <div class="row-main"><span class="row-ico">{ico_home}</span><div><div class="label">Pagina iniziale</div><div class="desc">{homepage}</div></div></div>
              <input type="text" aria-label="Pagina iniziale" value="{homepage}" onchange="applySetting('general.homepage', this.value)" />
            </div>
            <div class="b-row">
              <div class="row-main"><span class="row-ico">{ico_fld}</span><div><div class="label">Segnalibri nella barra laterale</div><div class="desc">Visualizza spazi e cartelle nel pannello laterale.</div></div></div>
              {sw_bkm}
            </div>
          </div>

          <div class="sec-title">Ricerca &amp; Lingua</div>
          <div class="b-card">
            <div class="b-row">
              <div class="row-main"><span class="row-ico">{ico_src}</span><div><div class="label">Motore di ricerca</div><div class="desc">Usato dalla barra indirizzi e da Nuova scheda.</div></div></div>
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
              <div class="row-main"><span class="row-ico">{ico_shd}</span><div><div class="label">Pulizia parametri di tracciamento</div><div class="desc">Rimuove utm_*, fbclid, gclid, spm e igshid dagli URL.</div></div></div>
              {sw_strip}
            </div>
            <div class="b-row">
              <div class="row-main"><span class="row-ico">{ico_glb}</span><div><div class="label">{lbl_ui_lang}</div><div class="desc">Imposta sia il testo del browser sia la lingua di traduzione locale (11 lingue).</div></div></div>
              <select onchange="applySetting('general.language', this.value)">
                {ui_lang_options}
              </select>
            </div>
            <div class="b-row">
              <div class="row-main"><span class="row-ico">{ico_dl}</span><div><div class="label">Chiedi dove salvare i file</div><div class="desc">Cartella: {dl_dir}</div></div></div>
              {sw_ask_dl}
            </div>
          </div>

          <div class="sec-title">Notizie &amp; Traduzione Locale</div>
          <div class="b-card">
            <div class="b-row">
              <div class="row-main"><span class="row-ico">{ico_glb}</span><div><div class="label">Notizie gratuite nella Nuova Scheda</div><div class="desc">Feed RSS pubblici senza abbonamenti n&eacute; chiavi API.</div></div></div>
              {sw_news}
            </div>
            <div class="b-row">
              <div class="row-main"><span class="row-ico">{ico_src}</span><div><div class="label">Categoria notizie</div><div class="desc">Modificabile anche direttamente nella sezione Notizie.</div></div></div>
              <select onchange="applySetting('general.news_category', this.value)">
                {news_cat_options}
              </select>
            </div>
            <div class="b-row">
              <div class="row-main"><span class="row-ico">{ico_glb}</span><div><div class="label">Regione / Lingua notizie</div><div class="desc">Fonti globali internazionali o edizioni regionali.</div></div></div>
              <select onchange="applySetting('general.news_language', this.value)">
                {news_lang_options}
              </select>
            </div>
            <div class="b-row">
              <div class="row-main"><span class="row-ico">{ico_glb}</span><div><div class="label">Rileva automaticamente la lingua</div><div class="desc">Traduce i testi della pagina in locale senza alterare l'URL.</div></div></div>
              {sw_tx_auto}
            </div>
            <div class="b-row">
              <div class="row-main"><span class="row-ico">{ico_glb}</span><div><div class="label">Modalit&agrave; traduzione</div><div class="desc">Automatica (traduzione completa + fallback locale) o solo dizionari offline.</div></div></div>
              <select onchange="applySetting('general.translation_mode', this.value)">
                <option value="auto" {txm_auto}>Automatica (Completa)</option>
                <option value="local_only" {txm_local}>Solo Locale (Offline)</option>
              </select>
            </div>
            <div class="b-row">
              <div class="row-main"><span class="row-ico">{ico_glb}</span><div><div class="label">Controllo automatico aggiornamenti GitHub</div><div class="desc">Verifica nuove versioni su GitHub e chiede conferma prima di aggiornare.</div></div></div>
              {sw_auto_upd}
            </div>
            <div class="b-row">
              <div class="row-main"><span class="row-ico">{ico_glb}</span><div><div class="label">Lingua di traduzione</div><div class="desc">Lingua di destinazione predefinita per il pulsante Traduci.</div></div></div>
              <select onchange="applySetting('general.translation_target_lang', this.value)">
                <option value="it" {tx_it}>Italiano</option>
                <option value="en" {tx_en}>English</option>
                <option value="es" {tx_es}>Espa&ntilde;ol</option>
                <option value="fr" {tx_fr}>Fran&ccedil;ais</option>
                <option value="de" {tx_de}>Deutsch</option>
                <option value="ru" {tx_ru}>&#1056;&#1091;&#1089;&#1089;&#1082;&#1080;&#1081;</option>
                <option value="ja" {tx_ja}>&#26085;&#26412;&#35486;</option>
                <option value="hi" {tx_hi}>&#2361;&#2367;&#2344;&#2381;&#2342;&#2368; (Hindi)</option>
                <option value="ar" {tx_ar}>&#1575;&#1604;&#1593;&#1585;&#1576;&#1610;&#1577;</option>
                <option value="zh" {tx_zh}>&#20013;&#25991;</option>
                <option value="pt" {tx_pt}>Portugu&ecirc;s</option>
              </select>
            </div>
            <div class="b-row-col">
              <div class="label">Pacchetti lingua locali</div>
              <div class="desc">Inglese preinstallato di default; scarica pacchetti aggiuntivi offline.</div>
              <div class="cell-grid">{lang_packs_html}</div>
            </div>
          </div>
          <div class="sec-title">Player Video Avanzato</div>
          <div class="b-card">
            <div class="b-row">
              <div class="row-main"><span class="row-ico">{ico_ply}</span><div><div class="label">Velocit&agrave; massima riproduzione</div><div class="desc">Intervallo consentito 0.25x &ndash; 5x con tono vocale preservato.</div></div></div>
              <select onchange="applySetting('media.speed_max', this.value)">
                <option value="2.0" {ms_2}>2x</option>
                <option value="3.0" {ms_3}>3x</option>
                <option value="5.0" {ms_5}>5x</option>
              </select>
            </div>
            <div class="b-row">
              <div class="row-main"><span class="row-ico">{ico_ply}</span><div><div class="label">Ricorda velocit&agrave; per sito</div><div class="desc">Mantiene la velocit&agrave; scelta per la stessa origine nella sessione.</div></div></div>
              {sw_media_rem}
            </div>
            <div class="b-row">
              <div class="row-main"><span class="row-ico">{ico_ply}</span><div><div class="label">Boost volume massimo</div><div class="desc">Amplificazione Web Audio con limitatore anti-clipping sopra 100%.</div></div></div>
              <select onchange="applySetting('media.volume_boost_max', this.value)">
                <option value="100" {mv_100}>100%</option>
                <option value="200" {mv_200}>200%</option>
                <option value="300" {mv_300}>300%</option>
                <option value="500" {mv_500}>500%</option>
              </select>
            </div>
            <div class="b-row">
              <div class="row-main"><span class="row-ico">{ico_ply}</span><div><div class="label">Sottotitoli automatici locali</div><div class="desc">Priorit&agrave; a tracce native, poi traduzione offline Zero-Cloud dei cue.</div></div></div>
              {sw_media_subs}
            </div>
            <div class="b-row">
              <div class="row-main"><span class="row-ico">{ico_ply}</span><div><div class="label">Lingua sottotitoli preferita</div><div class="desc">Selezionata automaticamente dal pulsante CC del player.</div></div></div>
              <select onchange="applySetting('media.subtitles_language', this.value)">
                <option value="auto" {ml_auto}>Automatica</option>
                <option value="it" {ml_it}>Italiano</option>
                <option value="en" {ml_en}>English</option>
                <option value="es" {ml_es}>Espa&ntilde;ol</option>
                <option value="fr" {ml_fr}>Fran&ccedil;ais</option>
                <option value="de" {ml_de}>Deutsch</option>
                <option value="ru" {ml_ru}>&#1056;&#1091;&#1089;&#1089;&#1082;&#1080;&#1081;</option>
                <option value="ja" {ml_ja}>&#26085;&#26412;&#35486;</option>
                <option value="hi" {ml_hi}>&#2361;&#2367;&#2344;&#2381;&#2342;&#2368; (Hindi)</option>
                <option value="ar" {ml_ar}>&#1575;&#1604;&#1593;&#1585;&#1576;&#1610;&#1577;</option>
                <option value="zh" {ml_zh}>&#20013;&#25991;</option>
                <option value="pt" {ml_pt}>Portugu&ecirc;s</option>
              </select>
            </div>
            <div class="b-row">
              <div class="row-main"><span class="row-ico">{ico_ply}</span><div><div class="label">Pulsante download video</div><div class="desc">Abilita lo scaricamento diretto per sorgenti http(s) non protette da DRM.</div></div></div>
              {sw_media_dl}
            </div>
          </div>
          <div class="sec-title">Download, Categorie &amp; Resilienza</div>
          <div class="b-card">
            <div class="b-row">
              <div class="row-main"><span class="row-ico">{ico_dl}</span><div><div class="label">Chiedi sempre dove salvare</div><div class="desc">Apre il selettore nativo suggerendo la cartella della categoria.</div></div></div>
              {sw_dl_ask_loc}
            </div>
            <div class="b-row">
              <div class="row-main"><span class="row-ico">{ico_dl}</span><div><div class="label">Ripresa automatica su rete instabile</div><div class="desc">Usa file temporanei <code>.ilpanda.part</code> e sidecar <code>.meta.json</code> atomici.</div></div></div>
              {sw_dl_resume}
            </div>
            <div class="b-row">
              <div class="row-main"><span class="row-ico">{ico_dl}</span><div><div class="label">Conferma manuale Torrent / Magnet</div><div class="desc">Blocca sempre l'avvio automatico dei collegamenti P2P.</div></div></div>
              {sw_dl_p2p}
            </div>
            <details class="adv-details">
              <summary>Cartelle personalizzate per categoria</summary>
              <div class="b-row">
                <div class="row-main"><span class="row-ico">{ico_fld}</span><div><div class="label">Cartella Video</div><div class="desc">Vuoto = usa cartella predefinita ({dl_dir}).</div></div></div>
                <input type="text" value="{dl_video_dir}" placeholder="Predefinita" onchange="applySetting('downloads.video_dir', this.value)" />
              </div>
              <div class="b-row">
                <div class="row-main"><span class="row-ico">{ico_fld}</span><div><div class="label">Cartella Musica / Audio</div><div class="desc">Vuoto = usa cartella predefinita.</div></div></div>
                <input type="text" value="{dl_music_dir}" placeholder="Predefinita" onchange="applySetting('downloads.music_dir', this.value)" />
              </div>
              <div class="b-row">
                <div class="row-main"><span class="row-ico">{ico_fld}</span><div><div class="label">Cartella Immagini</div><div class="desc">Vuoto = usa cartella predefinita.</div></div></div>
                <input type="text" value="{dl_images_dir}" placeholder="Predefinita" onchange="applySetting('downloads.images_dir', this.value)" />
              </div>
              <div class="b-row">
                <div class="row-main"><span class="row-ico">{ico_fld}</span><div><div class="label">Cartella File Generici</div><div class="desc">Vuoto = usa cartella predefinita.</div></div></div>
                <input type="text" value="{dl_files_dir}" placeholder="Predefinita" onchange="applySetting('downloads.files_dir', this.value)" />
              </div>
            </details>
          </div>
          <div class="sec-title">Sblocco Tasto Destro (Smart ContextMenu)</div>
          <div class="b-card">
            <div class="b-row">
              <div class="row-main"><span class="row-ico">{ico_shd}</span><div><div class="label">Rilevamento automatico blocchi</div><div class="desc">Dopo 3 click destri bloccati propone lo sblocco con notifica nativa.</div></div></div>
              {sw_ctx_unblock}
            </div>
            <div class="b-row-col">
              <div class="label">Siti sbloccati permanentemente</div>
              <div class="desc">{ctx_allowed_html}</div>
            </div>
          </div>
          <div class="sec-title">Nuova Scheda (Griglia 6&times;4) &amp; Sfondi Gratuiti</div>
          <div class="b-card">
            <div class="b-row">
              <div class="row-main"><span class="row-ico">{ico_home}</span><div><div class="label">Siti frequenti dinamici (max 4)</div><div class="desc">Mostra automaticamente fino a 4 siti visitati pi&ugrave; volte nella Nuova Scheda.</div></div></div>
              {sw_nt_dyn_sites}
            </div>
            <div class="b-row">
              <div class="row-main"><span class="row-ico">{ico_pal}</span><div><div class="label">Categoria sfondi gratuiti</div><div class="desc">Personalizza il tema delle foto HD (risoluzione finestra, crediti in basso a sinistra).</div></div></div>
              <select onchange="applySetting('new_tab.wallpaper_category', this.value)">
                {wp_cat_options}
              </select>
            </div>
            <div class="b-row">
              <div class="row-main"><span class="row-ico">{ico_pal}</span><div><div class="label">Rotazione sfondi gratuiti</div><div class="desc">Solo fonti gratuite con attribuzione cliccabile in basso a sinistra.</div></div></div>
              <select onchange="applySetting('new_tab.wallpaper_rotation', this.value)">
                <option value="every_new_tab" {wr_tab}>Ogni nuova scheda</option>
                <option value="daily" {wr_day}>Giornaliera</option>
                <option value="weekly" {wr_week}>Settimanale</option>
                <option value="static" {wr_stat}>Fissa / Locale</option>
              </select>
            </div>
            <div class="b-row">
              <div class="row-main"><span class="row-ico">{ico_glb}</span><div><div class="label">Mostra crediti e apri sorgente al click</div><div class="desc">Badge in basso a sinistra e click sullo sfondo libero.</div></div></div>
              {sw_nt_credits}
            </div>
          </div>
          <div class="sec-title">Audio UI &amp; Discord Rich Presence</div>
          <div class="b-card">
            <div class="b-row">
              <div class="row-main"><span class="row-ico">{ico_ply}</span><div><div class="label">Suoni di interazione del browser</div><div class="desc">Feedback acustico leggero e asincrono sui click (attivo di default).</div></div></div>
              {sw_ui_sound}
            </div>
            <div class="b-row">
              <div class="row-main"><span class="row-ico">{ico_sld}</span><div><div class="label">Volume suoni UI</div><div class="desc">Da 0.0 (muto) a 1.0 (massimo).</div></div></div>
              <input type="number" min="0" max="1" step="0.1" value="{ui_sound_vol}" onchange="applySetting('audio.ui_sounds_volume', this.value)" />
            </div>
            <div class="b-row">
              <div class="row-main"><span class="row-ico">{ico_glb}</span><div><div class="label">Mostra attivit&agrave; su Discord (Rich Presence)</div><div class="desc">Disattivato di default: nessun socket IPC aperto quando spento.</div></div></div>
              {sw_discord}
            </div>
            <div class="b-row">
              <div class="row-main"><span class="row-ico">{ico_lock}</span><div><div class="label">Condividi dominio attivo su Discord</div><div class="desc">Se spento mostra solo &ldquo;Su IlPanda&rdquo;.</div></div></div>
              {sw_discord_dom}
            </div>
          </div>
          <div class="sec-title">Dati e Importazione Multi-Browser</div>
          <div class="b-card">
            <div class="b-row-col">
              <div class="label">Importa da un altro browser</div>
              <div class="desc">Rileva automaticamente Chrome, Firefox, Brave, Opera, Safari, Edge e Vivaldi (copia in sola lettura).</div>
              <div style="display:flex;gap:8px;flex-wrap:wrap;margin-top:8px;">
                <a class="btn btn-primary" href="panda://action/import-browser?browser=chrome">Chrome</a>
                <a class="btn" href="panda://action/import-browser?browser=firefox">Firefox</a>
                <a class="btn" href="panda://action/import-browser?browser=brave">Brave</a>
                <a class="btn" href="panda://action/import-browser?browser=opera">Opera</a>
                <a class="btn" href="panda://action/import-browser?browser=edge">Edge</a>
                <a class="btn" href="panda://action/import-browser?browser=vivaldi">Vivaldi</a>
                <a class="btn" href="panda://action/import-browser?browser=safari">Safari</a>
                <a class="btn btn-primary" href="panda://action/import-bookmarks-file">Importa da file (HTML / JSON)</a>
              </div>
            </div>
          </div>
        </section>

        <section id="sec-aspetto" class="{s_asp}">
          <div class="panel-head"><h1>{ico_pal} Aspetto</h1><p>Layout, colori, Nuova Scheda e leggibilit&agrave;.</p></div>
          <div class="sec-title">Layout</div>
          <div class="b-card">
            <div class="b-row-col">
              <div class="layout-grid">
                <button type="button" class="layout-card {ly_v}" onclick="applySetting('appearance.tab_layout', 'vertical')">
                  <svg class="layout-preview" viewBox="0 0 120 54" fill="none" aria-hidden="true">
                    <rect x="4" y="4" width="28" height="46" rx="4" fill="#2A2D3A"/>
                    <rect x="8" y="10" width="20" height="5" rx="2" fill="#8B9CFF"/>
                    <rect x="8" y="19" width="20" height="4" rx="2" fill="#3F4457"/>
                    <rect x="8" y="26" width="20" height="4" rx="2" fill="#3F4457"/>
                    <rect x="36" y="4" width="80" height="46" rx="5" fill="#181A22" stroke="#2D3140"/>
                  </svg>
                  <strong style="font-size:0.88em;">Barra Laterale</strong>
                  <span style="font-size:0.76em;color:var(--muted);">Schede verticali &amp; spazi</span>
                </button>
                <button type="button" class="layout-card {ly_h}" onclick="applySetting('appearance.tab_layout', 'horizontal')">
                  <svg class="layout-preview" viewBox="0 0 120 54" fill="none" aria-hidden="true">
                    <rect x="4" y="4" width="112" height="10" rx="3" fill="#2A2D3A"/>
                    <rect x="8" y="7" width="26" height="4" rx="2" fill="#8B9CFF"/>
                    <rect x="38" y="7" width="22" height="4" rx="2" fill="#3F4457"/>
                    <rect x="4" y="17" width="112" height="33" rx="5" fill="#181A22" stroke="#2D3140"/>
                  </svg>
                  <strong style="font-size:0.88em;">Orizzontale</strong>
                  <span style="font-size:0.76em;color:var(--muted);">Disposizione classica</span>
                </button>
                <button type="button" class="layout-card {ly_c}" onclick="applySetting('appearance.compact_mode', '{cmp_toggle}')">
                  <svg class="layout-preview" viewBox="0 0 120 54" fill="none" aria-hidden="true">
                    <rect x="4" y="4" width="112" height="46" rx="5" fill="#181A22" stroke="#2D3140"/>
                    <rect x="6" y="16" width="3" height="22" rx="1.5" fill="#8B9CFF"/>
                  </svg>
                  <strong style="font-size:0.88em;">Compatta</strong>
                  <span style="font-size:0.76em;color:var(--muted);">Barra a scomparsa</span>
                </button>
              </div>
            </div>
            <div class="b-row">
              <div><div class="label">Posizione barra</div><div class="desc">Lato di ancoraggio del pannello laterale.</div></div>
              <select aria-label="Posizione barra laterale" onchange="applySetting('appearance.sidebar_position', this.value)">
                <option value="left" {sp_l}>Sinistra</option>
                <option value="right" {sp_r}>Destra</option>
              </select>
            </div>
            <div class="b-row">
              <div><div class="label">Modalit&agrave; Compatta</div><div class="desc">Nasconde la barra laterale finch&eacute; il cursore non tocca il bordo.</div></div>
              {sw_compact}
            </div>
          </div>

          <div class="sec-title">Liquid Glass, Tema &amp; Colori</div>
          <div class="b-card">
            <div class="b-row">
              <div><div class="label">Liquid Glass (vetro sfocato)</div><div class="desc">Stile traslucido moderno per barre, menu e finestre di IlPanda.</div></div>
              {sw_liquid_glass}
            </div>
            <div class="b-row">
              <div><div class="label">Nascondi barra superiore durante lo scorrimento</div><div class="desc">Si nasconde scorrendo in gi&ugrave; e riappare subito scorrendo in su o avvicinando il mouse in alto.</div></div>
              {sw_auto_hide_chrome}
            </div>
            <div class="b-row">
              <div><div class="label">Stile colore interfaccia</div><div class="desc">Scegli se adattare il colore al sito web o usare un colore statico.</div></div>
              <select aria-label="Stile colore interfaccia" onchange="applySetting('appearance.chrome_color_mode', this.value)">
                <option value="dynamic" {ccm_dyn}>Dinamico (colore del sito)</option>
                <option value="static" {ccm_stat}>Statico (tema selezionato)</option>
              </select>
            </div>
            <div class="b-row-col">
              <div class="label">Preset rapidi</div>
              <div class="swatch-row">
                <button type="button" class="swatch-btn {sw_adp}" onclick="applySetting('appearance.theme', 'adaptive')"><span class="swatch-dot" style="background:linear-gradient(135deg,#8B9CFF,#10B981);"></span>Adattivo</button>
                <button type="button" class="swatch-btn {sw_slt}" onclick="applySetting('appearance.theme', 'must_slate')"><span class="swatch-dot" style="background:#1B1D24;"></span>Must Slate</button>
                <button type="button" class="swatch-btn {sw_crl}" onclick="applySetting('appearance.theme', 'must_coral')"><span class="swatch-dot" style="background:#F58A8E;"></span>Must Coral</button>
                <button type="button" class="swatch-btn {sw_bam}" onclick="applySetting('appearance.theme', 'bamboo')"><span class="swatch-dot" style="background:#2D5A27;"></span>Bamboo</button>
                <button type="button" class="swatch-btn {sw_oled}" onclick="applySetting('appearance.theme', 'oled')"><span class="swatch-dot" style="background:#000000;"></span>OLED</button>
              </div>
            </div>
            <div class="b-row">
              <div><div class="label">Tema</div><div class="desc">Adattivo ai siti visitati o statico WCAG AA.</div></div>
              <select aria-label="Tema interfaccia" onchange="applySetting('appearance.theme', this.value)">
                <option value="adaptive" {t_adp}>Adattivo</option>
                <option value="must_slate" {t_slt}>Must Slate</option>
                <option value="must_coral" {t_crl}>Must Coral</option>
                <option value="panda_dark" {t_pdk}>Panda Dark</option>
                <option value="bamboo" {t_bam}>Bamboo Green</option>
                <option value="oled" {t_oled}>Pure Black OLED</option>
                <option value="custom" {t_cust}>Personalizzato</option>
              </select>
            </div>
            <div class="b-row">
              <div><div class="label">Colore personalizzato</div><div class="desc">Attuale: {custom_hex}</div></div>
              <input type="color" aria-label="Colore personalizzato" value="{custom_hex}" onchange="applySetting('appearance.custom_color', this.value)" />
            </div>
            <div class="b-row">
              <div><div class="label">Gradiente locale (Nuova Scheda)</div><div class="desc">Sfondo CSS locale senza traffico di rete.</div></div>
              {sw_ambient}
            </div>
            <div class="b-row">
              <div><div class="label">Sfondi remoti (Opt-in GDPR)</div><div class="desc">Disattivato di default; scarica una foto al giorno da Unsplash.</div></div>
              {sw_remote_bg}
            </div>
            <div class="b-row">
              <div><div class="label">Smart Dark Mode</div><div class="desc">Adatta i siti chiari preservando immagini e video.</div></div>
              {sw_sdark}
            </div>
          </div>

          <div class="sec-title">Accessibilit&agrave;</div>
          <div class="b-card">
            <div class="b-row">
              <div><div class="label">Riduci animazioni</div><div class="desc">Disattiva transizioni per ridurre consumo CPU.</div></div>
              {sw_reduced_motion}
            </div>
            <div class="b-row">
              <div><div class="label">Dimensione carattere (px)</div><div class="desc">Testo delle pagine interne.</div></div>
              <input type="number" aria-label="Dimensione carattere" min="11" max="24" value="{font_sz}" onchange="applySetting('appearance.font_size', this.value)" />
            </div>
            <div class="b-row">
              <div><div class="label">Zoom predefinito (%)</div><div class="desc">Livello di zoom iniziale delle schede.</div></div>
              <input type="number" aria-label="Zoom predefinito" min="50" max="200" step="10" value="{zoom}" onchange="applySetting('appearance.zoom', this.value)" />
            </div>
          </div>
        </section>

        <section id="sec-privacy" class="{s_pri}">
          <div class="panel-head"><h1>{ico_shd} Privacy</h1><p>AdBlock, sandbox container, permessi e cassaforte.</p></div>
          <div class="sec-title">AdBlock &amp; Protezioni</div>
          <div class="b-card">
            <a class="b-row" href="panda://adblock">
              <div class="row-main"><span class="row-ico">{ico_shd}</span><div><div class="label">AdBlock Nativo</div><div class="desc">Blocco annunci e tracker 100% Rust con filtri cosmetici.</div></div></div>
              <span class="pill">ATTIVO v{shield_ver}</span>
            </a>
            <div class="b-row">
              <div><div class="label">Isolamento Sandbox</div><div class="desc">Container per origine schemeful, Landlock LSM e trappole Canary.</div></div>
              <select onchange="applySetting('privacy.sandbox_mode', this.value)">
                <option value="strict" {sb_str}>Strict Containers</option>
                <option value="standard" {sb_std}>Standard</option>
              </select>
            </div>
            <div class="b-row">
              <div><div class="label">Profilo Motore Web &amp; JIT</div><div class="desc">Lockdown disattiva compilatore JIT JavaScript, WebGL e WebRTC contro exploit zero-day.</div></div>
              <select onchange="applySetting('privacy.security_profile', this.value)">
                <option value="hardened" {sec_hrd}>WebKit Hardened (Standard)</option>
                <option value="lockdown" {sec_lck}>Must Lockdown (No-JIT Zero-Exploit)</option>
              </select>
            </div>
            <div class="b-row">
              <div><div class="label">Blocca cookie di terze parti</div><div class="desc">Isolamento completo dei cookie per sito.</div></div>
              {sw_ck}
            </div>
            <div class="b-row">
              <div><div class="label">Cancella dati alla chiusura</div><div class="desc">Svuota cache, cookie, cronologia e dati dei siti alla chiusura.</div></div>
              {sw_clr}
            </div>
            <div class="b-row">
              <div><div class="label">Solo HTTPS</div><div class="desc">Aggiorna automaticamente HTTP a HTTPS cifrato.</div></div>
              {sw_https}
            </div>
            <details class="adv-details">
              <summary>Protezioni avanzate (Anti-Fingerprinting &amp; WebRTC)</summary>
              <div class="b-row">
                <div><div class="label">Anti-Fingerprinting</div><div class="desc">Protegge Canvas, WebGL, SpeechSynthesis e MediaDevices.</div></div>
                {sw_afp}
              </div>
              <div class="b-row">
                <div><div class="label">Normalizza User-Agent</div><div class="desc">Maschera distro e dettagli OS dietro profilo standard.</div></div>
                {sw_ua}
              </div>
              <div class="b-row">
                <div><div class="label">Scudo AudioContext</div><div class="desc">Neutralizza fingerprinting basato su audio muto.</div></div>
                {sw_aud}
              </div>
              <div class="b-row">
                <div><div class="label">Protezione leak IP WebRTC</div><div class="desc">Forza relay ICE evitando l'esposizione dell'IP locale.</div></div>
                {sw_wrtc}
              </div>
              <div class="b-row">
                <div><div class="label">Blocco automatico Cassaforte (minuti)</div><div class="desc">Azzera la chiave in RAM dopo inattivit&agrave;.</div></div>
                <input type="number" min="1" max="120" value="{vault_lock_min}" onchange="applySetting('vault.auto_lock_minutes', this.value)" />
              </div>
            </details>
            <div class="b-row">
              <div><div class="label">Portabilit&agrave; Dati GDPR (Art. 20)</div><div class="desc">Esporta segnalibri, cronologia e preferenze in JSON, HTML e CSV nella cartella Download.</div></div>
              <a class="btn btn-primary" href="panda://action/gdpr-export">Esporta Dati</a>
            </div>
          </div>

          <div class="sec-title">Permessi &amp; Cassaforte</div>
          <div class="b-card">
            <a class="b-row" href="panda://permissions">
              <div class="row-main"><span class="row-ico">{ico_sld}</span><div><div class="label">Permessi</div><div class="desc">Controllo a 4 stati (Consenti, Una volta, Nega, Simula).</div></div></div>
              <span style="color:var(--muted);">{ico_chev}</span>
            </a>
            <div class="b-row">
              <div class="row-main"><span class="row-ico">{ico_lock}</span><div><div class="label">Sblocco Cassaforte</div><div class="desc">Decifratura locale ChaCha20-Poly1305 + PBKDF2 (600.000 iterazioni).</div></div></div>
              <select onchange="applySetting('vault.unlock_mode', this.value)">
                <option value="master_password" {v_pw}>Master Password</option>
                <option value="explicit_approval" {v_ap}>Master Password + Conferma</option>
              </select>
            </div>
            <a class="b-row" href="panda://vault">
              <div class="row-main"><span class="row-ico">{ico_lock}</span><div><div class="label">Cassaforte</div><div class="desc">Gestisci credenziali cifrate localmente.</div></div></div>
              <span style="color:var(--muted);">{ico_chev}</span>
            </a>
          </div>
        </section>

        <section id="sec-sistema" class="{s_sys}">
          <div class="panel-head"><h1>{ico_cpu} Sistema</h1><p>Prestazioni, profili, estensioni e WebApp native.</p></div>
          <div class="sec-title">Prestazioni &amp; Gestione RAM Automatica</div>
          <div class="b-card">
            <div class="b-row">
              <div><div class="label">Profilo memoria</div><div class="desc">Adatta sospensione automatica e consumo RAM alle tue abitudini (le schede con audio o moduli aperti non vengono mai chiuse).</div></div>
              <select aria-label="Profilo memoria RAM" onchange="applySetting('performance.ram_profile', this.value)">
                <option value="low_ram" {rp_low}>Risparmio RAM (max 6 schede, 5 min)</option>
                <option value="balanced" {rp_bal}>Bilanciato — Consigliato (max 12 schede, 15 min)</option>
                <option value="performance" {rp_perf}>Prestazioni (max 25 schede, 45 min)</option>
              </select>
            </div>
            <div class="b-row">
              <div><div class="label">Accelerazione Hardware (GPU)</div><div class="desc">Migliora fluidit&agrave; video (YouTube) e animazioni Liquid Glass.</div></div>
              {sw_hw_accel}
            </div>
            <div class="b-row">
              <div><div class="label">Ottimizzazione Pagine &amp; Rete</div><div class="desc">Lazy-loading, decoding asincrono e filtri AdBlock nativi.</div></div>
              <span class="pill">AUTOMATICO &bull; ATTIVO</span>
            </div>
            <details class="adv-details">
              <summary>Opzioni avanzate memoria</summary>
              <div class="b-row">
                <div><div class="label">Schede attive massime</div><div class="desc">Oltre questa soglia sospende le schede meno recenti.</div></div>
                <input type="number" min="1" max="100" value="{max_tabs}" onchange="applySetting('performance.max_active_tabs', this.value)" />
              </div>
              <div class="b-row">
                <div><div class="label">Timeout sospensione (minuti)</div><div class="desc">Inattivit&agrave; prima del congelamento schede.</div></div>
                <input type="number" min="1" max="120" value="{susp_min}" onchange="applySetting('performance.suspension_timeout', this.value)" />
              </div>
              <div class="b-row">
                <div><div class="label">Limite RAM per scheda (MB)</div><div class="desc">Budget massimo per prevenire picchi.</div></div>
                <input type="number" min="64" max="2048" step="32" value="{max_ram}" onchange="applySetting('performance.max_ram_mb', this.value)" />
              </div>
            </details>
          </div>

          <div class="sec-title">Aggiornamenti &amp; Ripristino</div>
          <div class="b-card">
            <div class="b-row">
              <div><div class="label">Aggiornamenti automatici</div><div class="desc">Rileva nuove versioni numeriche (SemVer) e scarica/applica automaticamente il pacchetto per <strong>{platform_lbl}</strong> senza perdere i dati.</div></div>
              {sw_auto_apply_upd}
            </div>
            <div class="b-row">
              <div><div class="label">Notifica nuovi aggiornamenti</div><div class="desc">Mostra un banner nella parte superiore quando &egrave; disponibile una nuova versione su GitHub (disattivo di default).</div></div>
              {sw_notify_upd}
            </div>
            <div class="b-row">
              <div><div class="label">Verifica manuale aggiornamenti</div><div class="desc">Versione installata: <code>v{app_ver}</code> &bull; Piattaforma: <code>{platform_lbl}</code></div></div>
              <a class="btn btn-primary" href="panda://action/check-updates">Controlla ora</a>
            </div>
          </div>

          <div class="sec-title">Profili, Estensioni &amp; WebApp</div>
          <div class="b-card">
            <a class="b-row" href="panda://profiles">
              <div class="row-main"><span class="row-ico">{ico_user}</span><div><div class="label">Profili</div><div class="desc">Attivo: <strong>{prof_name}</strong> ({prof_kind}) &bull; {prof_cnt} attivi.</div></div></div>
              <span style="color:var(--muted);">{ico_chev}</span>
            </a>
            <div class="b-row">
              <div><div class="label">Sessione Temporanea (RAM)</div><div class="desc">Sessione isolata in memoria che svanisce alla chiusura.</div></div>
              <a class="btn" href="panda://action/profile-create?name=Ospite&temp=1">+ Avvia in RAM</a>
            </div>
            <a class="b-row" href="panda://extensions">
              <div class="row-main"><span class="row-ico">{ico_puz}</span><div><div class="label">Estensioni ({ext_len})</div><div class="desc">Pacchetti Chrome (.crx) e Firefox (.xpi) in sandbox.</div></div></div>
              <span style="color:var(--muted);">{ico_chev}</span>
            </a>
            <a class="b-row" href="panda://webapps">
              <div class="row-main"><span class="row-ico">{ico_webapp}</span><div><div class="label">WebApp ({webapp_cnt})</div><div class="desc">Applicazioni web installate in finestra desktop dedicata.</div></div></div>
              <span style="color:var(--muted);">{ico_chev}</span>
            </a>
          </div>
        </section>

        <section id="sec-info" class="{s_inf}">
          <div class="panel-head"><h1>{ico_inf} Info</h1><p>Dettagli di versione, licenza e stato sicurezza.</p></div>
          <div class="b-card">
            <div class="b-row">
              <div><div class="label">IlPanda &bull; v{app_ver} ({engine})</div><div class="desc">Core Rust <strong>Must</strong> con backend grafico transitorio <strong>WebKit2GTK 4.1</strong> &bull; Autore: <strong>{author}</strong> &bull; Licenza: <strong>{license}</strong> &bull; ID: <code>{app_id}</code></div></div>
              <a class="kofi-btn" href="{kofi}">Dona su Ko-fi</a>
            </div>
            <div class="b-row">
              <div><div class="label">Repository GitHub</div><div class="desc">{repo}</div></div>
              <a class="btn" href="{repo}">GitHub</a>
            </div>
            <a class="b-row" href="panda://about">
              <div><div class="label">Dettagli completi &amp; Conformit&agrave; UE</div><div class="desc">Backend, Site Isolation, GDPR e audit crittografia.</div></div>
              <span style="color:var(--muted);">{ico_chev}</span>
            </a>
            <a class="b-row" href="panda://adblock">
              <div><div class="label">AdBlock &amp; Sandbox</div><div class="desc">Verifica runtime e stato protezione zero-trust.</div></div>
              <span style="color:var(--muted);">{ico_chev}</span>
            </a>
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
            n_pri = nav_cls("privacy"),
            n_sys = nav_cls("sistema"),
            n_inf = nav_cls("info"),
            s_gen = sec_cls("generale"),
            s_asp = sec_cls("aspetto"),
            s_pri = sec_cls("privacy"),
            s_sys = sec_cls("sistema"),
            s_inf = sec_cls("info"),
            ico_panda = ico_panda_img,
            ico_rocket = Self::svg_icon("rocket"),
            ico_pal = Self::svg_icon("palette"),
            ico_user = Self::svg_icon("user"),
            ico_home = Self::svg_icon("home"),
            ico_fld = Self::svg_icon("folder"),
            ico_shd = Self::svg_icon("shield"),
            ico_src = Self::svg_icon("search"),
            ico_puz = Self::svg_icon("puzzle"),
            ico_lock = Self::svg_icon("lock"),
            ico_sld = Self::svg_icon("sliders"),
            ico_cpu = Self::svg_icon("cpu"),
            ico_webapp = Self::svg_icon("webapp"),
            ico_dl = Self::svg_icon("download"),
            ico_glb = Self::svg_icon("globe"),
            ico_inf = Self::svg_icon("info"),
            ico_chev = Self::svg_icon("chevron"),
            ext_len = extensions.len(),
            webapp_cnt = webapps.len(),
            app_ver = version(),
            engine = ENGINE_NAME,
            app_id = APP_ID,
            vault_lock_min = config.vault.auto_lock_minutes,
            prof_name = escape_html(prof_name),
            prof_kind = if prof_is_temp { "RAM" } else { "Persistente" },
            prof_cnt = workspace.profiles.len(),
            r_new = chk_radio(startup_val == "newtab"),
            r_res = chk_radio(startup_val == "restore"),
            sw_picker = Self::toggle_switch(
                config.general.show_profile_picker_on_startup,
                "applySetting('general.show_profile_picker', this.checked)"
            ),
            homepage = escape_html(&config.general.homepage_url),
            sw_bkm = Self::toggle_switch(
                config.general.bookmarks_bar_visible,
                "applySetting('general.bookmarks_bar', this.checked)"
            ),
            ly_v = if config.appearance.tab_layout == TabLayout::Vertical
                && !config.appearance.compact_mode
            {
                "active"
            } else {
                ""
            },
            ly_h = if config.appearance.tab_layout == TabLayout::Horizontal {
                "active"
            } else {
                ""
            },
            ly_c = if config.appearance.compact_mode {
                "active"
            } else {
                ""
            },
            cmp_toggle = if config.appearance.compact_mode {
                "false"
            } else {
                "true"
            },
            sw_adp = if theme_val == "adaptive" {
                "active"
            } else {
                ""
            },
            sw_slt = if theme_val == "must_slate" {
                "active"
            } else {
                ""
            },
            sw_crl = if theme_val == "must_coral" {
                "active"
            } else {
                ""
            },
            sw_bam = if theme_val == "bamboo" { "active" } else { "" },
            sw_oled = if theme_val == "oled" { "active" } else { "" },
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
            sw_compact = Self::toggle_switch(
                config.appearance.compact_mode,
                "applySetting('appearance.compact_mode', this.checked)"
            ),
            sw_ambient = Self::toggle_switch(
                config.appearance.ambient_gradient,
                "applySetting('appearance.ambient_gradient', this.checked)"
            ),
            sw_liquid_glass = Self::toggle_switch(
                config.appearance.liquid_glass_enabled,
                "applySetting('appearance.liquid_glass_enabled', this.checked)"
            ),
            sw_auto_hide_chrome = Self::toggle_switch(
                config.appearance.auto_hide_chrome,
                "applySetting('appearance.auto_hide_chrome', this.checked)"
            ),
            ccm_dyn = sel(config.appearance.chrome_color_mode
                == ilpanda_core::config::ChromeColorMode::DynamicSite),
            ccm_stat = sel(config.appearance.chrome_color_mode
                == ilpanda_core::config::ChromeColorMode::StaticColor),
            sw_remote_bg = Self::toggle_switch(
                config.appearance.remote_newtab_wallpaper,
                "applySetting('appearance.remote_newtab_wallpaper', this.checked)"
            ),
            sw_reduced_motion = Self::toggle_switch(
                config.appearance.reduced_motion,
                "applySetting('appearance.reduced_motion', this.checked)"
            ),
            font_sz = config.appearance.font_size_px,
            zoom = config.appearance.page_zoom_percent,
            sw_sdark = Self::toggle_switch(
                config.appearance.force_smart_dark_mode,
                "applySetting('appearance.smart_dark_mode', this.checked)"
            ),
            shield_ver = escape_html(&config.privacy.must_shield_version),
            sb_str = sel(config.privacy.sandbox_mode == SandboxMode::StrictContainers),
            sb_std = sel(config.privacy.sandbox_mode == SandboxMode::Standard),
            sec_hrd = sel(config.privacy.security_profile == WebSecurityProfile::Hardened),
            sec_lck = sel(config.privacy.security_profile == WebSecurityProfile::Lockdown),
            sw_https = Self::toggle_switch(
                config.privacy.https_only_mode,
                "applySetting('privacy.https_only', this.checked)"
            ),
            sw_afp = Self::toggle_switch(
                config.privacy.anti_fingerprinting,
                "applySetting('privacy.anti_fingerprinting', this.checked)"
            ),
            sw_ua = Self::toggle_switch(
                config.privacy.normalize_user_agent,
                "applySetting('privacy.normalize_user_agent', this.checked)"
            ),
            sw_aud = Self::toggle_switch(
                config.privacy.anti_audio_fingerprint,
                "applySetting('privacy.anti_audio_fingerprint', this.checked)"
            ),
            sw_ck = Self::toggle_switch(
                config.privacy.block_third_party_cookies,
                "applySetting('privacy.block_third_party_cookies', this.checked)"
            ),
            sw_wrtc = Self::toggle_switch(
                config.privacy.webrtc_ip_leak_protection,
                "applySetting('privacy.webrtc_protection', this.checked)"
            ),
            sw_clr = Self::toggle_switch(
                config.privacy.clear_on_exit,
                "applySetting('privacy.clear_on_exit', this.checked)"
            ),
            e_ddg = sel(engine_val == "duckduckgo"),
            e_sp = sel(engine_val == "startpage"),
            e_qw = sel(engine_val == "qwant"),
            e_br = sel(engine_val == "bravesearch"),
            e_ec = sel(engine_val == "ecosia"),
            e_gg = sel(engine_val == "google"),
            sw_strip = Self::toggle_switch(
                config.search.strip_tracking_params,
                "applySetting('search.strip_tracking', this.checked)"
            ),
            v_pw = sel(config.vault.unlock_mode == VaultUnlockMode::MasterPassword),
            v_ap = sel(config.vault.unlock_mode == VaultUnlockMode::ExplicitUserApproval),
            susp_min = config.performance.tab_suspension_timeout_minutes,
            max_ram = config.performance.max_ram_mb_per_tab,
            max_tabs = config.performance.max_active_tabs,
            rp_low = sel(config.performance.max_active_tabs <= 6),
            rp_bal =
                sel(config.performance.max_active_tabs > 6
                    && config.performance.max_active_tabs <= 18),
            rp_perf = sel(config.performance.max_active_tabs > 18),
            sw_hw_accel = Self::toggle_switch(
                config.performance.hardware_acceleration,
                "applySetting('performance.hardware_acceleration', this.checked)"
            ),
            lbl_ui_lang = escape_html(ilpanda_core::i18n::t(
                &config.general.language,
                "settings.lang"
            )),
            ui_lang_options = ilpanda_core::i18n::SUPPORTED_UI_LANGUAGES
                .iter()
                .map(|(code, label)| {
                    format!(
                        r#"<option value="{}" {}>{}</option>"#,
                        code,
                        sel(config.general.language.eq_ignore_ascii_case(code)),
                        escape_html(label)
                    )
                })
                .collect::<Vec<_>>()
                .join(""),
            sw_news = Self::toggle_switch(
                config.general.news_enabled,
                "applySetting('general.news_enabled', this.checked)"
            ),
            news_cat_options = news_cat_options,
            news_lang_options = news_lang_options,
            sw_tx_auto = Self::toggle_switch(
                config.general.translation_auto_detect,
                "applySetting('general.translation_auto_detect', this.checked)"
            ),
            txm_auto =
                sel(config.general.translation_mode == ilpanda_core::config::TranslationMode::Auto),
            txm_local =
                sel(config.general.translation_mode
                    == ilpanda_core::config::TranslationMode::LocalOnly),
            sw_auto_upd = Self::toggle_switch(
                config.general.auto_check_updates,
                "applySetting('general.auto_check_updates', this.checked)"
            ),
            tx_it = sel(config.general.translation_target_lang == "it"),
            tx_en = sel(config.general.translation_target_lang == "en"),
            tx_es = sel(config.general.translation_target_lang == "es"),
            tx_fr = sel(config.general.translation_target_lang == "fr"),
            tx_de = sel(config.general.translation_target_lang == "de"),
            tx_ru = sel(config.general.translation_target_lang == "ru"),
            tx_ja = sel(config.general.translation_target_lang == "ja"),
            tx_hi = sel(config.general.translation_target_lang == "hi"),
            tx_ar = sel(config.general.translation_target_lang == "ar"),
            tx_zh = sel(config.general.translation_target_lang == "zh"),
            tx_pt = sel(config.general.translation_target_lang == "pt"),
            lang_packs_html = lang_packs_html,
            ico_ply = Self::svg_icon("globe"),
            ms_2 = sel((config.media.speed_max - 2.0).abs() < 0.1),
            ms_3 = sel((config.media.speed_max - 3.0).abs() < 0.1),
            ms_5 = sel(config.media.speed_max >= 4.5),
            sw_media_rem = Self::toggle_switch(
                config.media.speed_remember_per_site,
                "applySetting('media.speed_remember_per_site', this.checked)"
            ),
            mv_100 = sel(config.media.volume_boost_max <= 100),
            mv_200 = sel(config.media.volume_boost_max == 200),
            mv_300 = sel(config.media.volume_boost_max == 300),
            mv_500 = sel(config.media.volume_boost_max >= 400),
            sw_media_subs = Self::toggle_switch(
                config.media.subtitles_enabled,
                "applySetting('media.subtitles_enabled', this.checked)"
            ),
            ml_auto = sel(config.media.subtitles_language == "auto"),
            ml_it = sel(config.media.subtitles_language == "it"),
            ml_en = sel(config.media.subtitles_language == "en"),
            ml_es = sel(config.media.subtitles_language == "es"),
            ml_fr = sel(config.media.subtitles_language == "fr"),
            ml_de = sel(config.media.subtitles_language == "de"),
            ml_ru = sel(config.media.subtitles_language == "ru"),
            ml_ja = sel(config.media.subtitles_language == "ja"),
            ml_hi = sel(config.media.subtitles_language == "hi"),
            ml_ar = sel(config.media.subtitles_language == "ar"),
            ml_zh = sel(config.media.subtitles_language == "zh"),
            ml_pt = sel(config.media.subtitles_language == "pt"),
            sw_media_dl = Self::toggle_switch(
                config.media.download_enabled,
                "applySetting('media.download_enabled', this.checked)"
            ),
            sw_dl_ask_loc = Self::toggle_switch(
                config.downloads.always_ask_location,
                "applySetting('downloads.always_ask_location', this.checked)"
            ),
            sw_dl_resume = Self::toggle_switch(
                config.downloads.auto_resume,
                "applySetting('downloads.auto_resume', this.checked)"
            ),
            sw_dl_p2p = Self::toggle_switch(
                config.downloads.require_manual_approval_p2p,
                "applySetting('downloads.require_manual_approval_p2p', this.checked)"
            ),
            dl_video_dir = escape_html(&config.downloads.video_dir),
            dl_music_dir = escape_html(&config.downloads.music_dir),
            dl_images_dir = escape_html(&config.downloads.images_dir),
            dl_files_dir = escape_html(&config.downloads.files_dir),
            sw_ctx_unblock = Self::toggle_switch(
                config.context_menu.smart_unblock_enabled,
                "applySetting('context_menu.smart_unblock_enabled', this.checked)"
            ),
            ctx_allowed_html = if config.context_menu.allowed_origins.is_empty() {
                "Nessun sito salvato.".to_string()
            } else {
                config
                    .context_menu
                    .allowed_origins
                    .iter()
                    .map(|o| {
                        format!(
                            r#"<span class="pill" style="margin:2px 4px 2px 0;">{} <a href="panda://action/ctx-remove-origin?origin={}" style="color:#F87171;margin-left:5px;">&times;</a></span>"#,
                            escape_html(o),
                            url_encode(o)
                        )
                    })
                    .collect::<Vec<_>>()
                    .join(" ")
            },
            sw_nt_dyn_sites = Self::toggle_switch(
                config.new_tab.dynamic_top_sites_enabled,
                "applySetting('new_tab.dynamic_top_sites_enabled', this.checked)"
            ),
            wp_cat_options = [
                ("tutte", "Tutte le categorie"),
                ("montagne", "Montagne"),
                ("animali", "Animali"),
                ("giungla", "Giungla"),
                ("spazio", "Spazio"),
                ("citta", "Città"),
                ("scienza", "Scienza"),
                ("tecnologia", "Tecnologia"),
                ("natura", "Natura"),
                ("dipinti", "Dipinti"),
            ]
            .iter()
            .map(|(k, lbl)| {
                format!(
                    r#"<option value="{}" {}>{}</option>"#,
                    k,
                    sel(config.new_tab.wallpaper_category.eq_ignore_ascii_case(k)),
                    lbl
                )
            })
            .collect::<Vec<_>>()
            .join(""),
            wr_tab = sel(config.new_tab.wallpaper_rotation
                == ilpanda_core::config::WallpaperRotation::EveryNewTab),
            wr_day =
                sel(config.new_tab.wallpaper_rotation
                    == ilpanda_core::config::WallpaperRotation::Daily),
            wr_week = sel(config.new_tab.wallpaper_rotation
                == ilpanda_core::config::WallpaperRotation::Weekly),
            wr_stat = sel(config.new_tab.wallpaper_rotation
                == ilpanda_core::config::WallpaperRotation::Static),
            sw_nt_credits = Self::toggle_switch(
                config.new_tab.wallpaper_show_credits,
                "applySetting('new_tab.wallpaper_show_credits', this.checked)"
            ),
            platform_lbl = ilpanda_updater::PandaUpdater::platform_label(),
            sw_auto_apply_upd = Self::toggle_switch(
                config.general.auto_apply_updates,
                "applySetting('general.auto_apply_updates', this.checked)"
            ),
            sw_notify_upd = Self::toggle_switch(
                config.general.notify_updates,
                "applySetting('general.notify_updates', this.checked)"
            ),
            sw_ui_sound = Self::toggle_switch(
                config.audio.ui_sounds_enabled,
                "applySetting('audio.ui_sounds_enabled', this.checked)"
            ),
            ui_sound_vol = format_args!("{:.1}", config.audio.ui_sounds_volume),
            sw_discord = Self::toggle_switch(
                config.discord.rich_presence_enabled,
                "applySetting('discord.rich_presence_enabled', this.checked)"
            ),
            sw_discord_dom = Self::toggle_switch(
                config.discord.share_active_domain,
                "applySetting('discord.share_active_domain', this.checked)"
            ),
            dl_dir = escape_html(&config.general.download_dir),
            sw_ask_dl = Self::toggle_switch(
                config.general.ask_before_download,
                "applySetting('general.ask_before_download', this.checked)"
            ),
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
                r#"<span class="pill" style="background:rgba(245,158,11,0.16);color:#FCD34D;">RAM</span>"#
            } else {
                r#"<span class="pill">Persistente</span>"#
            };
            let active_badge = if is_active {
                r#"<span class="pill pill-accent">Attivo</span>"#
            } else {
                ""
            };
            let kind_tag = if p.is_temporary { "ram" } else { "persist" };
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
                r#"<div class="row prof-row" data-kind="{kind}" data-search="{search}">
  <div>
    <div class="label" style="display:flex;align-items:center;gap:8px;">
      <span style="display:inline-block;width:10px;height:10px;border-radius:50%;background:{accent};"></span>
      {name} {active_badge} {badge}
    </div>
    <div class="desc">{ws_cnt} spazi &bull; {fld_cnt} cartelle &bull; {bm_cnt} segnalibri</div>
  </div>
  <div style="display:flex;gap:8px;">{switch_btn} {del_btn}</div>
</div>"#,
                kind = kind_tag,
                search = escape_html(&p.name.to_lowercase()),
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
            cards = r#"<div class="row"><div class="desc">Nessun profilo utente salvato. Crea un profilo persistente oppure avvia una sessione in RAM.</div></div>"#.to_string();
        }

        format!(
            r##"<!DOCTYPE html>
<html lang="it">
<head>
  <meta charset="UTF-8">
  <title>Profili — IlPanda</title>
  {styles}
  <script>
    let profFilter = 'all';
    function createProfile(isTemp) {{
      const inp = document.getElementById('prof-name');
      const name = (inp ? inp.value.trim() : '') || (isTemp ? 'Ospite' : 'Nuovo Profilo');
      __pandaGo('panda://action/profile-create?name=' + encodeURIComponent(name) + '&temp=' + (isTemp ? '1' : '0'));
    }}
    function setProfFilter(kind, btn) {{
      profFilter = kind;
      document.querySelectorAll('.seg-tab').forEach(b => b.classList.remove('active'));
      if (btn) btn.classList.add('active');
      filterProfs();
    }}
    function filterProfs() {{
      const q = (document.getElementById('profSearch').value || '').trim().toLowerCase();
      document.querySelectorAll('.prof-row').forEach(r => {{
        const k = r.getAttribute('data-kind');
        const txt = r.getAttribute('data-search') || '';
        const okKind = profFilter === 'all' || k === profFilter;
        const okText = !q || txt.includes(q);
        r.style.display = (okKind && okText) ? '' : 'none';
      }});
    }}
  </script>
</head>
<body>
  <div class="container">
    <div class="page-top">
      <div>
        <h1 class="page-title">{ico_user} Profili</h1>
        <p class="page-sub">Spazi di lavoro, segnalibri e cookie isolati. I profili in RAM svaniscono alla chiusura.</p>
      </div>
      <div style="display:flex;gap:8px;flex-wrap:wrap;">
        <input id="prof-name" type="text" placeholder="Nome profilo..." style="min-width:180px;" />
        <button class="btn btn-primary" onclick="createProfile(false)">+ Persistente</button>
        <button class="btn" onclick="createProfile(true)">+ Temporaneo (RAM)</button>
      </div>
    </div>

    <div class="toolbar-row">
      <div class="search-wrap">{ico_src}<input id="profSearch" type="text" placeholder="Cerca profilo..." oninput="filterProfs()" /></div>
      <div class="seg-bar">
        <button class="seg-tab active" onclick="setProfFilter('all', this)">Tutti</button>
        <button class="seg-tab" onclick="setProfFilter('persist', this)">Persistenti</button>
        <button class="seg-tab" onclick="setProfFilter('ram', this)">RAM</button>
      </div>
    </div>

    <div class="card">{cards}</div>
  </div>
</body>
</html>"##,
            styles = Self::base_styles(config),
            ico_user = Self::svg_icon("user"),
            ico_src = Self::svg_icon("search"),
            cards = cards,
        )
    }

    fn render_downloads(config: &MasterConfig, downloads: &[DownloadItem]) -> String {
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        let mut today_rows = String::new();
        let mut older_rows = String::new();

        for dl in downloads {
            let is_today = dl
                .id
                .strip_prefix("dl-")
                .and_then(|s| s.split('-').next())
                .and_then(|ms| ms.parse::<u64>().ok())
                .map(|ts_ms| now_ms.saturating_sub(ts_ms) < 86_400_000)
                .unwrap_or(true);

            let (icon_bg, icon_svg) = match dl.category {
                ilpanda_core::downloads::DownloadCategory::Images => (
                    "linear-gradient(135deg,#A855F7,#6366F1)",
                    r#"<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="white" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="3" width="18" height="18" rx="3"/><circle cx="8.5" cy="8.5" r="1.5"/><path d="M21 15l-5-5L5 21"/></svg>"#,
                ),
                ilpanda_core::downloads::DownloadCategory::Video => (
                    "linear-gradient(135deg,#EC4899,#F43F5E)",
                    r#"<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="white" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="2" y="4" width="20" height="16" rx="3"/><polygon points="10,9 16,12 10,15" fill="white"/></svg>"#,
                ),
                ilpanda_core::downloads::DownloadCategory::Music => (
                    "linear-gradient(135deg,#10B981,#14B8A6)",
                    r#"<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="white" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M9 18V5l12-2v13"/><circle cx="6" cy="18" r="3"/><circle cx="18" cy="16" r="3"/></svg>"#,
                ),
                ilpanda_core::downloads::DownloadCategory::Files => (
                    "linear-gradient(135deg,#3B82F6,#6366F1)",
                    r#"<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="white" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/></svg>"#,
                ),
            };

            let (status_tag, meta_extra, action_btn, show_bar) = match &dl.status {
                DownloadStatus::PendingApproval => (
                    "active",
                    "Richiede autorizzazione".to_string(),
                    format!(
                        r#"<a class="dl-action-pill" href="panda://action/download-approve?id={}">Autorizza</a>"#,
                        url_encode(&dl.id)
                    ),
                    false,
                ),
                DownloadStatus::Queued => ("active", "In coda".to_string(), String::new(), true),
                DownloadStatus::Downloading => {
                    ("active", "In download...".to_string(), String::new(), true)
                }
                DownloadStatus::WaitingForNetwork => (
                    "active",
                    "In attesa di rete".to_string(),
                    format!(
                        r#"<a class="dl-action-pill" href="panda://action/download-resume?id={}">Riprendi</a>"#,
                        url_encode(&dl.id)
                    ),
                    true,
                ),
                DownloadStatus::Paused => (
                    "active",
                    "In pausa".to_string(),
                    format!(
                        r#"<a class="dl-action-pill" href="panda://action/download-resume?id={}">Riprendi</a>"#,
                        url_encode(&dl.id)
                    ),
                    true,
                ),
                DownloadStatus::Completed => ("done", String::new(), String::new(), false),
                DownloadStatus::Failed(err) => (
                    "done",
                    format!("Errore: {}", escape_html(err)),
                    format!(
                        r#"<a class="dl-action-pill" href="panda://action/download-resume?id={}">Riprova</a>"#,
                        url_encode(&dl.id)
                    ),
                    false,
                ),
            };

            let pct = if dl.total_bytes > 0 {
                ((dl.downloaded_bytes as f64 / dl.total_bytes as f64) * 100.0).clamp(0.0, 100.0)
                    as u32
            } else if matches!(dl.status, DownloadStatus::Completed) {
                100
            } else {
                25
            };
            let size_label = ilpanda_core::downloads::format_progress_summary(
                dl.downloaded_bytes,
                dl.total_bytes,
            );
            let subline = if meta_extra.is_empty() {
                if dl.total_bytes > 0 {
                    format!(r#"<div class="dl-sub">{}</div>"#, escape_html(&size_label))
                } else {
                    String::new()
                }
            } else {
                format!(
                    r#"<div class="dl-sub">{} &bull; {}</div>"#,
                    escape_html(&meta_extra),
                    escape_html(&size_label)
                )
            };
            let bar_html = if show_bar {
                format!(
                    r#"<div class="dl-bar"><div class="dl-bar-fill" style="width:{pct}%;"></div></div>"#,
                    pct = pct
                )
            } else {
                String::new()
            };

            let id_enc = url_encode(&dl.id);
            let safe_src_url = escape_html(&dl.source_url);
            let card_html = format!(
                r##"<div class="dl-item" data-status="{status_tag}" data-search="{search}">
  <div class="dl-ico" style="background:{icon_bg};">{icon_svg}</div>
  <div class="dl-main">
    <a class="dl-name" href="panda://action/download-open-folder?id={id_enc}" title="{dest}">{name}</a>
    {subline}
    {bar_html}
  </div>
  <div class="dl-actions">
    {action_btn}
    <button type="button" class="dl-ico-btn" title="Copia link" aria-label="Copia link" data-url="{safe_src_url}" onclick="copyDlUrl(this)">
      <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71"/><path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71"/></svg>
    </button>
    <a class="dl-ico-btn" href="panda://action/download-open-folder?id={id_enc}" title="Apri cartella" aria-label="Apri cartella">
      <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z"/></svg>
    </a>
    <a class="dl-ico-btn dl-ico-del" href="panda://action/download-remove?id={id_enc}" title="Rimuovi" aria-label="Rimuovi">
      <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>
    </a>
  </div>
</div>"##,
                status_tag = status_tag,
                search = escape_html(&dl.filename.to_lowercase()),
                icon_bg = icon_bg,
                icon_svg = icon_svg,
                id_enc = id_enc,
                dest = escape_html(&dl.dest_path),
                name = escape_html(&dl.filename),
                subline = subline,
                bar_html = bar_html,
                action_btn = action_btn,
                safe_src_url = safe_src_url,
            );
            if is_today {
                today_rows.push_str(&card_html);
            } else {
                older_rows.push_str(&card_html);
            }
        }

        let mut list_html = String::new();
        if !today_rows.is_empty() {
            list_html.push_str(&format!(
                r#"<div class="dl-group" data-group="today"><div class="dl-date">Oggi</div><div class="dl-list">{}</div></div>"#,
                today_rows
            ));
        }
        if !older_rows.is_empty() {
            list_html.push_str(&format!(
                r#"<div class="dl-group" data-group="older"><div class="dl-date">Precedenti</div><div class="dl-list">{}</div></div>"#,
                older_rows
            ));
        }
        if list_html.is_empty() {
            list_html = r#"<div class="dl-empty">Nessun download nella cronologia. Usa <strong>+ Nuovo</strong> in alto per scaricare URL HTTP, link <code>magnet:?</code> o file <code>.torrent</code>.</div>"#.to_string();
        }

        format!(
            r##"<!DOCTYPE html>
<html lang="it">
<head>
  <meta charset="UTF-8">
  <title>Download — IlPanda</title>
  {styles}
  <style>
    body {{ background: #181A1F; color: #F1F3F9; margin: 0; }}
    .dl-header {{
      position: sticky; top: 0; z-index: 20;
      display: grid; grid-template-columns: 200px 1fr auto; align-items: center; gap: 18px;
      padding: 16px 28px;
      background: #1C1E24;
      border-bottom: 1px solid rgba(255,255,255,0.06);
    }}
    .dl-brand {{
      display: flex; align-items: center; gap: 10px;
      font-size: 1.25em; font-weight: 700; color: #FFFFFF; letter-spacing: -0.01em;
    }}
    .dl-brand-ico {{
      width: 28px; height: 28px; border-radius: 8px;
      background: linear-gradient(135deg,#FF5E62,#FF9966);
      display: inline-flex; align-items: center; justify-content: center;
      color: #FFF; font-weight: 800; font-size: 14px;
    }}
    .dl-search-pill {{
      display: flex; align-items: center; gap: 10px;
      max-width: 600px; width: 100%; justify-self: center;
      background: #14161B;
      border: 1px solid rgba(139,156,255,0.42);
      border-radius: 999px;
      padding: 8px 16px;
      transition: border-color 140ms ease, box-shadow 140ms ease;
    }}
    .dl-search-pill:focus-within {{
      border-color: #8B9CFF;
      box-shadow: 0 0 0 2px rgba(139,156,255,0.22);
    }}
    .dl-search-pill svg {{ color: var(--muted); flex-shrink: 0; }}
    .dl-search-pill input {{
      width: 100%; border: none; background: transparent; color: #F1F3F9;
      font-size: 0.92em; outline: none; box-shadow: none; padding: 0;
    }}
    .dl-hdr-actions {{ display: flex; align-items: center; gap: 8px; }}
    .dl-pill-btn {{
      display: inline-flex; align-items: center; gap: 6px;
      padding: 7px 16px; border-radius: 999px;
      background: transparent; color: #E5E7EB;
      border: 1px solid rgba(255,255,255,0.20);
      font-size: 0.85em; font-weight: 600; cursor: pointer; text-decoration: none;
      transition: background-color 130ms ease, border-color 130ms ease;
    }}
    .dl-pill-btn:hover {{ background: rgba(255,255,255,0.08); border-color: rgba(255,255,255,0.34); }}
    .dl-body {{ max-width: 720px; margin: 26px auto 60px auto; padding: 0 22px; }}
    .dl-add-panel {{
      display: none; margin-bottom: 18px; padding: 14px 16px;
      background: #23252C; border: 1px solid rgba(255,255,255,0.09); border-radius: 12px;
    }}
    .dl-add-panel.open {{ display: flex; gap: 8px; flex-wrap: wrap; align-items: center; }}
    .dl-date {{
      font-size: 0.9em; font-weight: 600; color: #C7CAD6;
      margin: 18px 0 10px 4px;
    }}
    .dl-list {{ display: flex; flex-direction: column; gap: 10px; }}
    .dl-item {{
      display: flex; align-items: center; gap: 16px;
      background: #202229;
      border: 1px solid rgba(255,255,255,0.07);
      border-radius: 12px;
      padding: 14px 18px;
      transition: background-color 130ms ease, border-color 130ms ease;
    }}
    .dl-item:hover {{ background: #262932; border-color: rgba(255,255,255,0.13); }}
    .dl-ico {{
      width: 36px; height: 36px; border-radius: 8px; flex-shrink: 0;
      display: flex; align-items: center; justify-content: center;
    }}
    .dl-main {{ flex: 1; min-width: 0; }}
    .dl-name {{
      display: inline-block; max-width: 100%; overflow: hidden; text-overflow: ellipsis; white-space: nowrap;
      color: #8BA4FF; font-size: 0.94em; font-weight: 500; text-decoration: underline;
      text-decoration-color: rgba(139,164,255,0.45); text-underline-offset: 2px;
    }}
    .dl-name:hover {{ color: #B4C5FF; }}
    .dl-sub {{ font-size: 0.78em; color: var(--muted); margin-top: 3px; }}
    .dl-bar {{ margin-top: 7px; height: 4px; background: #14161B; border-radius: 999px; overflow: hidden; }}
    .dl-bar-fill {{ height: 100%; background: linear-gradient(90deg,#7B8CFF,#10B981); }}
    .dl-actions {{ display: flex; align-items: center; gap: 4px; flex-shrink: 0; }}
    .dl-ico-btn {{
      width: 32px; height: 32px; border-radius: 999px;
      background: transparent; border: none; color: #A1A7B8;
      display: inline-flex; align-items: center; justify-content: center;
      cursor: pointer; text-decoration: none;
      transition: background-color 130ms ease, color 130ms ease;
    }}
    .dl-ico-btn:hover {{ background: rgba(255,255,255,0.10); color: #FFFFFF; }}
    .dl-ico-del:hover {{ color: #F87171; background: rgba(248,113,113,0.14); }}
    .dl-action-pill {{
      padding: 4px 10px; border-radius: 999px; font-size: 0.76em; font-weight: 600;
      background: rgba(123,140,255,0.20); color: #C7D2FE; border: 1px solid rgba(123,140,255,0.40);
      margin-right: 4px; text-decoration: none;
    }}
    .dl-empty {{
      text-align: center; color: var(--muted); padding: 48px 20px;
      background: #202229; border: 1px dashed rgba(255,255,255,0.10); border-radius: 12px;
      font-size: 0.92em;
    }}
    @media (max-width: 720px) {{
      .dl-header {{ grid-template-columns: 1fr; padding: 12px 16px; gap: 10px; }}
      .dl-search-pill {{ max-width: none; }}
    }}
  </style>
  <script>
    function toggleAddPanel() {{
      const p = document.getElementById('dlAddPanel');
      if (p) p.classList.toggle('open');
    }}
    function startDownload() {{
      const u = document.getElementById('dlUrl').value.trim();
      const c = document.getElementById('dlConns').value;
      if (u) {{
        __pandaGo('panda://action/download-start?url=' + encodeURIComponent(u) + '&conns=' + encodeURIComponent(c));
      }}
    }}
    function copyDlUrl(btn) {{
      const url = btn.getAttribute('data-url') || '';
      if (!url) return;
      if (navigator.clipboard && navigator.clipboard.writeText) {{
        navigator.clipboard.writeText(url).catch(() => {{}});
      }}
      btn.style.color = '#10B981';
      btn.title = 'Link copiato!';
      setTimeout(() => {{ btn.style.color = ''; btn.title = 'Copia link'; }}, 1400);
    }}
    function filterDls() {{
      const q = (document.getElementById('dlSearch').value || '').trim().toLowerCase();
      document.querySelectorAll('.dl-item').forEach(c => {{
        const txt = c.getAttribute('data-search') || '';
        c.style.display = (!q || txt.includes(q)) ? '' : 'none';
      }});
      document.querySelectorAll('.dl-group').forEach(g => {{
        const visible = Array.from(g.querySelectorAll('.dl-item')).some(i => i.style.display !== 'none');
        g.style.display = visible ? '' : 'none';
      }});
    }}
  </script>
</head>
<body>
  <header class="dl-header">
    <div class="dl-brand">
      <span class="dl-brand-ico" aria-hidden="true">{ico_dl}</span>
      <span>Download</span>
    </div>
    <div class="dl-search-pill">
      {ico_src}
      <input id="dlSearch" type="text" placeholder="Cerca nella cronologia dei download" oninput="filterDls()" />
    </div>
    <div class="dl-hdr-actions">
      <button type="button" class="dl-pill-btn" onclick="toggleAddPanel()">+ Nuovo</button>
      <a class="dl-pill-btn" href="panda://action/download-clear">Cancella tutto</a>
    </div>
  </header>

  <main class="dl-body">
    <div id="dlAddPanel" class="dl-add-panel">
      <input id="dlUrl" type="text" placeholder="URL https://... o magnet:?xt=urn:btih:..." style="flex:1;min-width:220px;" />
      <select id="dlConns" style="min-width:140px;">
        <option value="8" selected>8 connessioni</option>
        <option value="16">16 connessioni</option>
        <option value="4">4 connessioni</option>
        <option value="2">2 connessioni</option>
      </select>
      <button type="button" class="btn btn-primary" onclick="startDownload()">Scarica</button>
      <a class="btn" href="panda://action/download-torrent-file">.torrent</a>
    </div>

    {list_html}
  </main>
</body>
</html>"##,
            styles = Self::base_styles(config),
            ico_dl = Self::svg_icon("download"),
            ico_src = Self::svg_icon("search"),
            list_html = list_html,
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
        for (i, p) in workspace
            .profiles
            .iter()
            .filter(|p| !p.is_temporary)
            .enumerate()
        {
            let grad = gradients[i % gradients.len()];
            let initial = p
                .name
                .chars()
                .next()
                .unwrap_or('U')
                .to_uppercase()
                .to_string();
            let select_url = format!(
                "panda://action/profile-select-start?id={}",
                url_encode(&p.id)
            );
            let del_url = format!("panda://action/profile-delete?id={}", url_encode(&p.id));
            prof_cards.push_str(&format!(
                r##"<div class="w-card" role="button" tabindex="0" onclick="__pandaGo('{select_url}')" onkeydown="if(event.key==='Enter'||event.key===' ')__pandaGo('{select_url}')">
  <button type="button" class="w-card-dots" title="Elimina profilo" aria-label="Elimina profilo" onclick="event.stopPropagation();__pandaGo('{del_url}')">&times;</button>
  <div class="w-title">{name}</div>
  <div class="w-avatar" style="background:{grad};"><span>{initial}</span></div>
</div>"##,
                select_url = select_url,
                del_url = del_url,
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
            r#"<div style="margin-top:18px;font-size:0.86em;color:var(--muted);">Nessun utente configurato: crea un profilo con <strong>Aggiungi</strong> oppure usa <strong>Modalit&agrave; ospite (Solo RAM)</strong>.</div>"#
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
      background: #131418; color: #F3F4F6; min-height: 100vh;
      display: flex; flex-direction: column; justify-content: space-between;
    }}
    .w-center {{
      flex: 1; display: flex; flex-direction: column; align-items: center; justify-content: center;
      padding: 40px 24px 20px 24px; text-align: center;
      animation: fadeSlideUp 200ms cubic-bezier(0.16, 1, 0.3, 1);
    }}
    .w-emblem {{ display: flex; align-items: center; justify-content: center; }}
    .w-emblem img {{ width: 58px; height: 58px; border-radius: 14px; }}
    .w-center h1 {{ margin: 16px 0 8px 0; font-size: 1.72em; font-weight: 700; letter-spacing: -0.02em; }}
    .w-sub {{
      max-width: 460px; margin: 0 auto 32px auto;
      color: var(--muted); font-size: 0.91em; line-height: 1.5;
    }}
    .w-grid {{
      display: flex; flex-wrap: wrap; justify-content: center; gap: 16px;
      max-width: 860px;
    }}
    .w-card, .w-add-card {{
      position: relative; width: 168px; height: 192px;
      background: #191A20; border: 1px solid rgba(255,255,255,0.08);
      border-radius: 12px; display: flex; flex-direction: column;
      align-items: center; justify-content: center; gap: 18px;
      color: #F3F4F6; cursor: pointer; text-decoration: none;
      transition: transform 140ms ease, border-color 140ms ease, background-color 140ms ease;
    }}
    .w-card:hover, .w-add-card:hover {{
      transform: translateY(-2px); border-color: #7B8CFF; background: #20222A;
    }}
    .w-add-card {{ background: transparent; border: 1px dashed rgba(255,255,255,0.20); }}
    .w-card-dots {{
      position: absolute; top: 8px; right: 8px;
      background: transparent; border: none; color: #8E929F;
      font-size: 16px; line-height: 1; padding: 3px 7px; border-radius: 6px; cursor: pointer;
    }}
    .w-card-dots:hover {{ background: rgba(239,68,68,0.22); color: #F87171; }}
    .w-title {{ font-size: 0.95em; font-weight: 600; max-width: 140px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }}
    .w-avatar {{
      width: 76px; height: 76px; border-radius: 50%;
      display: flex; align-items: center; justify-content: center;
      font-size: 1.65em; font-weight: 800; color: #FFFFFF;
    }}
    .w-plus {{
      width: 72px; height: 72px; border-radius: 50%;
      background: rgba(255,255,255,0.08); display: flex; align-items: center; justify-content: center;
      color: #E5E7EB;
    }}
    .w-bottom {{
      display: flex; align-items: center; justify-content: space-between;
      padding: 18px 34px; font-size: 0.87em; color: #D1D5DB;
    }}
    .w-guest {{
      display: inline-flex; align-items: center; gap: 8px;
      color: #D1D5DB; padding: 7px 12px; border-radius: 8px; font-weight: 500;
    }}
    .w-guest:hover {{ background: rgba(255,255,255,0.06); color: #FFFFFF; }}
    .w-check {{ display: inline-flex; align-items: center; gap: 8px; cursor: pointer; }}
    .w-check input {{ accent-color: #7B8CFF; width: 15px; height: 15px; cursor: pointer; }}
    .w-modal-bg {{
      position: fixed; inset: 0; background: rgba(0,0,0,0.72);
      display: none; align-items: center; justify-content: center; z-index: 99;
    }}
    .w-modal-bg.open {{ display: flex; }}
    .w-modal {{
      width: 340px; background: #191A20; border: 1px solid rgba(255,255,255,0.10);
      border-radius: 12px; padding: 20px; text-align: left;
      display: flex; flex-direction: column; gap: 12px;
    }}
    .w-modal h3 {{ margin: 0; font-size: 1.04em; }}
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
      __pandaGo('panda://action/profile-create?name=' + encodeURIComponent(name) + '&temp=0&start=1');
    }}
    function toggleStartupPicker(checked) {{
      __pandaGo('panda://action/set?key=general.show_profile_picker&val=' + (checked ? 'true' : 'false') + '&return=welcome');
    }}
  </script>
</head>
<body>
  <div class="w-center">
    <div class="w-emblem"><img src="{icon_uri}" alt="IlPanda" /></div>
    <h1>Chi usa IlPanda?</h1>
    <p class="w-sub">Separa spazi di lavoro, segnalibri, cookie e sessioni temporanee in RAM.</p>
    <div class="w-grid">
      <a class="w-card" href="panda://action/profile-select-start?temp=1">
        <div class="w-title">Guest</div>
        <div class="w-avatar" style="background:linear-gradient(135deg,#374151 0%,#111827 100%);"><span>G</span></div>
      </a>
      {prof_cards}
      <button type="button" class="w-add-card" onclick="openNewProfileModal()">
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
      <h3>Nuovo profilo</h3>
      <input id="wProfName" type="text" placeholder="Nome profilo (es. Personale, Lavoro)" onkeydown="if(event.key==='Enter')submitNewProfile()" />
      <div style="display:flex;justify-content:flex-end;gap:8px;">
        <button class="btn" onclick="closeNewProfileModal()">Annulla</button>
        <button class="btn btn-primary" onclick="submitNewProfile()">Crea</button>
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

    fn render_onboarding(config: &MasterConfig) -> String {
        let lang = &config.general.language;
        let tx = |k: &str| escape_html(ilpanda_core::i18n::t(lang, k));
        format!(
            r##"<!DOCTYPE html>
<html lang="{lang_attr}">
<head>
  <meta charset="UTF-8">
  <title>{ob_title} — IlPanda</title>
  {styles}
  <style>
    body {{
      background: radial-gradient(circle at 18% 12%, rgba(123,140,255,0.14), transparent 44%), radial-gradient(circle at 82% 88%, rgba(16,185,129,0.10), transparent 46%), #111318;
      color: #F3F4F6; min-height: 100vh;
      display: flex; flex-direction: column; justify-content: center;
    }}
    .ob-wrap {{
      flex: 1; display: flex; flex-direction: column; align-items: center; justify-content: center;
      padding: 28px 24px;
    }}
    .ob-card {{
      width: 100%; max-width: 920px; background: rgba(24, 26, 34, 0.94);
      border: 1px solid rgba(255,255,255,0.10); border-radius: 20px;
      padding: 30px 34px 24px 34px;
      box-shadow: 0 24px 60px rgba(0,0,0,0.45);
    }}
    .ob-head {{
      display: flex; align-items: center; gap: 16px;
      margin-bottom: 24px; padding-bottom: 18px;
      border-bottom: 1px solid rgba(255,255,255,0.08);
    }}
    .ob-head img {{ width: 52px; height: 52px; border-radius: 14px; flex-shrink: 0; }}
    .ob-head h1 {{ margin: 0 0 3px 0; font-size: 1.55em; font-weight: 700; letter-spacing: -0.02em; }}
    .ob-head p {{ margin: 0; font-size: 0.9em; color: var(--muted); }}
    .ob-grid {{
      display: grid; grid-template-columns: 1fr 1fr; gap: 22px 28px; align-items: start;
    }}
    @media (max-width: 760px) {{
      .ob-grid {{ grid-template-columns: 1fr; }}
    }}
    .ob-field {{ margin-bottom: 18px; }}
    .ob-field:last-child {{ margin-bottom: 0; }}
    .ob-lbl {{
      display: block; font-size: 0.78em; font-weight: 700; color: #B4BCD0;
      margin-bottom: 8px; text-transform: uppercase; letter-spacing: 0.05em;
    }}
    .ob-row-wrap {{ display: flex; flex-wrap: wrap; gap: 8px; }}
    .ob-themes {{ display: grid; grid-template-columns: repeat(5, 1fr); gap: 8px; }}
    @media (max-width: 760px) {{
      .ob-themes {{ grid-template-columns: repeat(3, 1fr); }}
    }}
    .ob-layouts {{ display: grid; grid-template-columns: 1fr 1fr; gap: 10px; }}
    .ob-searches {{ display: grid; grid-template-columns: repeat(3, 1fr); gap: 8px; }}
    .ob-opt {{
      display: flex; flex-direction: column; align-items: center; justify-content: center; gap: 6px;
      padding: 10px 8px; border-radius: 11px; background: #15171F;
      border: 1px solid rgba(255,255,255,0.09); color: #D1D5DB;
      font-size: 0.8em; font-weight: 600; cursor: pointer; text-align: center;
      transition: border-color 140ms ease, background-color 140ms ease, transform 140ms ease;
    }}
    .ob-opt:hover {{ border-color: rgba(139,156,255,0.55); transform: translateY(-1px); }}
    .ob-opt.active {{ border-color: #8B9CFF; background: rgba(123,140,255,0.18); color: #FFFFFF; }}
    .ob-dot {{ width: 20px; height: 20px; border-radius: 50%; border: 1px solid rgba(255,255,255,0.28); }}
    .ob-search-pill {{
      display: flex; flex-direction: column; align-items: center; justify-content: center; gap: 3px;
      padding: 9px 8px; border-radius: 11px; background: #15171F;
      border: 1px solid rgba(255,255,255,0.09); color: #D1D5DB;
      font-size: 0.81em; font-weight: 600; cursor: pointer;
      transition: border-color 140ms ease, background-color 140ms ease;
    }}
    .ob-search-pill small {{ font-size: 0.72em; color: var(--muted); font-weight: 500; }}
    .ob-search-pill:hover {{ border-color: rgba(139,156,255,0.55); }}
    .ob-search-pill.active {{ border-color: #8B9CFF; background: rgba(123,140,255,0.18); color: #FFFFFF; }}
    .ob-actions {{
      display: flex; align-items: center; justify-content: space-between; gap: 12px;
      margin-top: 22px; padding-top: 16px; border-top: 1px solid rgba(255,255,255,0.08);
    }}
  </style>
  <script>
    let chosenTheme = 'adaptive';
    let chosenLayout = 'vertical';
    let chosenSearch = 'duckduckgo';
    function pickTheme(t, el) {{
      chosenTheme = t;
      document.querySelectorAll('.ob-theme-opt').forEach(b => b.classList.remove('active'));
      el.classList.add('active');
    }}
    function pickLayout(l, el) {{
      chosenLayout = l;
      document.querySelectorAll('.ob-layout-opt').forEach(b => b.classList.remove('active'));
      el.classList.add('active');
    }}
    function pickSearch(s, el) {{
      chosenSearch = s;
      document.querySelectorAll('.ob-search-pill').forEach(b => b.classList.remove('active'));
      el.classList.add('active');
    }}
    function finishOnboarding() {{
      const inp = document.getElementById('obName');
      const name = (inp ? inp.value.trim() : '') || 'Personale';
      __pandaGo('panda://action/onboarding-complete?name=' + encodeURIComponent(name)
        + '&theme=' + encodeURIComponent(chosenTheme)
        + '&layout=' + encodeURIComponent(chosenLayout)
        + '&search=' + encodeURIComponent(chosenSearch));
    }}
  </script>
</head>
<body>
  <div class="ob-wrap">
    <div class="ob-card">
      <div class="ob-head">
        <img src="{icon_uri}" alt="IlPanda" />
        <div>
          <h1>{ob_title}</h1>
          <p>{ob_subtitle}</p>
        </div>
      </div>

      <div class="ob-grid">
        <div>
          <div class="ob-field">
            <label class="ob-lbl" for="obName">{ob_name}</label>
            <input id="obName" type="text" placeholder="Es. Personale" style="width:100%;" autofocus onkeydown="if(event.key==='Enter')finishOnboarding()" />
          </div>

          <div class="ob-field">
            <span class="ob-lbl">{ob_theme}</span>
            <div class="ob-themes">
              <button type="button" class="ob-opt ob-theme-opt active" onclick="pickTheme('adaptive', this)"><span class="ob-dot" style="background:linear-gradient(135deg,#7B8CFF,#10B981);"></span>Adattivo</button>
              <button type="button" class="ob-opt ob-theme-opt" onclick="pickTheme('must_slate', this)"><span class="ob-dot" style="background:#232734;"></span>Notte Grafite</button>
              <button type="button" class="ob-opt ob-theme-opt" onclick="pickTheme('bamboo', this)"><span class="ob-dot" style="background:#1F5F43;"></span>Foresta Bamb&ugrave;</button>
              <button type="button" class="ob-opt ob-theme-opt" onclick="pickTheme('oled', this)"><span class="ob-dot" style="background:#000000;"></span>Nero OLED</button>
              <button type="button" class="ob-opt ob-theme-opt" onclick="pickTheme('must_coral', this)"><span class="ob-dot" style="background:linear-gradient(135deg,#FFE4E6,#FB7185);"></span>Corallo Chiaro</button>
            </div>
          </div>

          <div class="ob-field">
            <span class="ob-lbl">{ob_layout}</span>
            <div class="ob-layouts">
              <button type="button" class="ob-opt ob-layout-opt active" onclick="pickLayout('vertical', this)">{ob_layout_side}</button>
              <button type="button" class="ob-opt ob-layout-opt" onclick="pickLayout('horizontal', this)">{ob_layout_horiz}</button>
            </div>
          </div>
        </div>

        <div>
          <div class="ob-field">
            <span class="ob-lbl">{ob_search}</span>
            <div class="ob-searches">
              <button type="button" class="ob-search-pill active" onclick="pickSearch('duckduckgo', this)"><span>DuckDuckGo</span><small>Privacy</small></button>
              <button type="button" class="ob-search-pill" onclick="pickSearch('qwant', this)"><span>Qwant</span><small>EU</small></button>
              <button type="button" class="ob-search-pill" onclick="pickSearch('startpage', this)"><span>Startpage</span><small>EU</small></button>
              <button type="button" class="ob-search-pill" onclick="pickSearch('ecosia', this)"><span>Ecosia</span><small>Green EU</small></button>
              <button type="button" class="ob-search-pill" onclick="pickSearch('bravesearch', this)"><span>Brave Search</span><small>Indipendente</small></button>
              <button type="button" class="ob-search-pill" onclick="pickSearch('google', this)"><span>Google</span><small>Classico</small></button>
            </div>
          </div>

          <div class="ob-field">
            <span class="ob-lbl">{ob_import}</span>
            <div class="ob-row-wrap">
              <a class="btn" href="panda://action/import-browser?browser=chrome">Chrome</a>
              <a class="btn" href="panda://action/import-browser?browser=firefox">Firefox</a>
              <a class="btn" href="panda://action/import-browser?browser=brave">Brave</a>
              <a class="btn" href="panda://action/import-browser?browser=opera">Opera</a>
              <a class="btn" href="panda://action/import-browser?browser=edge">Edge</a>
              <a class="btn" href="panda://action/import-browser?browser=vivaldi">Vivaldi</a>
              <a class="btn" href="panda://action/import-browser?browser=safari">Safari</a>
              <a class="btn btn-primary" href="panda://action/import-bookmarks-file">Importa da file (HTML / JSON)</a>
            </div>
          </div>
        </div>
      </div>

      <div class="ob-actions">
        <a href="panda://action/onboarding-skip" style="color:var(--muted);font-size:0.9em;font-weight:500;">{ob_later}</a>
        <button type="button" class="btn btn-primary" onclick="finishOnboarding()" style="padding:10px 26px;font-size:0.92em;">{ob_start}</button>
      </div>
    </div>
  </div>
</body>
</html>"##,
            lang_attr = escape_html(lang),
            styles = Self::base_styles(config),
            icon_uri = Self::browser_icon_data_uri(),
            ob_title = tx("ob.title"),
            ob_subtitle = tx("ob.subtitle"),
            ob_name = tx("ob.name"),
            ob_theme = tx("ob.theme"),
            ob_layout = tx("ob.layout"),
            ob_layout_side = tx("ob.layout.side"),
            ob_layout_horiz = tx("ob.layout.horiz"),
            ob_search = tx("ob.search"),
            ob_import = tx("ob.import"),
            ob_later = tx("ob.later"),
            ob_start = tx("ob.start"),
        )
    }

    fn render_extensions(config: &MasterConfig, extensions: &[InstalledExtension]) -> String {
        let mut cards = String::new();
        for ext in extensions {
            let badge = match ext.source {
                ExtensionSource::ChromeCrx => "Chrome .crx",
                ExtensionSource::FirefoxXpi => "Firefox .xpi",
                ExtensionSource::Unpacked => "Unpacked",
                ExtensionSource::NativeSystem => "Nativo",
            };
            let kind_tag = if ext.enabled { "enabled" } else { "disabled" };
            let initial = ext
                .name
                .chars()
                .next()
                .unwrap_or('E')
                .to_uppercase()
                .to_string();
            let toggle_html = if ext.immutable {
                r#"<span class="pill">PROTETTA</span>"#.to_string()
            } else {
                let target_url = format!(
                    "panda://action/toggle-extension?id={id}&enabled={en}",
                    id = url_encode(&ext.id),
                    en = if ext.enabled { "false" } else { "true" }
                );
                Self::toggle_switch(ext.enabled, &format!("__pandaGo('{}')", target_url))
            };
            let actions_left = if ext.immutable {
                r#"<a class="btn" style="padding:4px 10px;font-size:0.8em;" href="panda://adblock">Dettagli</a>"#.to_string()
            } else {
                format!(
                    r#"<a class="btn" style="padding:4px 10px;font-size:0.8em;" href="panda://permissions">Permessi</a><a class="btn btn-danger" style="padding:4px 10px;font-size:0.8em;" href="panda://action/remove-extension?id={id}">Rimuovi</a>"#,
                    id = url_encode(&ext.id)
                )
            };

            cards.push_str(&format!(
                r#"<div class="ext-card" data-kind="{kind_tag}" data-search="{search_key}">
  <div class="ext-card-top">
    <div class="ext-icon">{initial}</div>
    <div class="ext-meta">
      <div class="ext-title">{name} <span class="ext-ver">{ver}</span></div>
      <div class="ext-desc">{desc}</div>
      <div class="ext-id"><code>{id}</code> &bull; {badge} (MV{mv})</div>
    </div>
  </div>
  <div class="ext-card-foot">
    <div style="display:flex;gap:7px;align-items:center;">{actions_left}</div>
    <div>{toggle_html}</div>
  </div>
</div>"#,
                kind_tag = kind_tag,
                search_key = escape_html(
                    &format!("{} {} {}", ext.name, ext.description, ext.id).to_lowercase()
                ),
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
    .ext-grid {{
      display: grid; grid-template-columns: repeat(auto-fill, minmax(310px, 1fr)); gap: 14px;
    }}
    .ext-card {{
      background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 16px;
      display: flex; flex-direction: column; justify-content: space-between; gap: 14px;
      transition: border-color 140ms ease;
    }}
    .ext-card:hover {{ border-color: rgba(123,140,255,0.42); }}
    .ext-card-top {{ display: flex; gap: 12px; align-items: flex-start; }}
    .ext-icon {{
      width: 40px; height: 40px; border-radius: 10px; flex-shrink: 0;
      background: linear-gradient(135deg, #7B8CFF 0%, #4F46E5 100%);
      display: flex; align-items: center; justify-content: center;
      font-weight: 800; font-size: 1.1em; color: #FFFFFF;
    }}
    .ext-meta {{ min-width: 0; flex: 1; }}
    .ext-title {{ font-weight: 700; font-size: 0.95em; color: var(--text); }}
    .ext-ver {{ font-weight: 400; color: var(--muted); font-size: 0.86em; margin-left: 4px; }}
    .ext-desc {{ font-size: 0.83em; color: var(--muted); margin-top: 3px; line-height: 1.4; }}
    .ext-id {{ font-size: 0.74em; color: #717684; margin-top: 6px; word-break: break-all; }}
    .ext-card-foot {{ display: flex; align-items: center; justify-content: space-between; padding-top: 10px; border-top: 1px solid var(--border); }}
  </style>
  <script>
    let extFilter = 'all';
    function setExtFilter(kind, btn) {{
      extFilter = kind;
      document.querySelectorAll('.seg-tab').forEach(b => b.classList.remove('active'));
      if (btn) btn.classList.add('active');
      filterExts();
    }}
    function filterExts() {{
      const s = (document.getElementById('extSearch').value || '').trim().toLowerCase();
      document.querySelectorAll('.ext-card').forEach(c => {{
        const k = c.getAttribute('data-kind');
        const txt = c.getAttribute('data-search') || '';
        const okKind = extFilter === 'all' || k === extFilter;
        const okText = !s || txt.includes(s);
        c.style.display = (okKind && okText) ? '' : 'none';
      }});
    }}
    function installFromStoreUrl() {{
      const val = document.getElementById('storeUrlInput').value.trim();
      if (val) {{
        __pandaGo('panda://action/install-store?url=' + encodeURIComponent(val));
      }}
    }}
  </script>
</head>
<body>
  <div class="container">
    <div class="page-top">
      <div>
        <h1 class="page-title">{ico_puz} Estensioni</h1>
        <p class="page-sub">Supporto pacchetti Chrome (.crx) e Firefox (.xpi) in sandbox isolata.</p>
      </div>
      <div style="display:flex;gap:8px;flex-wrap:wrap;">
        <a class="btn" href="https://chromewebstore.google.com/">Chrome Store</a>
        <a class="btn" href="https://addons.mozilla.org/">Firefox Add-ons</a>
        <a class="btn btn-primary" href="panda://action/install-extension">+ Carica .crx / .xpi</a>
      </div>
    </div>

    <div class="card" style="padding:14px 16px;">
      <div style="display:flex;gap:8px;flex-wrap:wrap;">
        <input id="storeUrlInput" type="text" placeholder="Link Chrome Web Store o addons.mozilla.org..." style="flex:1;min-width:240px;" />
        <button class="btn btn-primary" onclick="installFromStoreUrl()">Installa</button>
      </div>
    </div>

    <div class="toolbar-row">
      <div class="search-wrap">{ico_src}<input id="extSearch" type="text" placeholder="Cerca tra le estensioni..." oninput="filterExts()" /></div>
      <div class="seg-bar">
        <button class="seg-tab active" onclick="setExtFilter('all', this)">Tutte ({ext_count})</button>
        <button class="seg-tab" onclick="setExtFilter('enabled', this)">Attive</button>
        <button class="seg-tab" onclick="setExtFilter('disabled', this)">Disattive</button>
      </div>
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
            ext_count = extensions.len(),
            cards = cards,
        )
    }

    fn render_about(
        config: &MasterConfig,
        active_containers: usize,
        runtime_status: &RuntimeStatusSnapshot,
    ) -> String {
        format!(
            r#"<!DOCTYPE html>
<html lang="it">
<head><meta charset="UTF-8"><title>Informazioni — IlPanda</title>{styles}</head>
<body>
  <main class="container" role="main">
    <div class="page-top">
      <div>
        <h1 class="page-title">{ico_inf} Informazioni</h1>
        <p class="page-sub">IlPanda v{app_ver} &bull; Architettura {engine} ({license})</p>
      </div>
      <span class="pill">100% Rust Clean-Room</span>
    </div>

    <div class="card">
      <div class="row">
        <div><div class="label">Autore &amp; Identificativo</div><div class="desc"><strong>{author}</strong> &bull; Flatpak ID: <code>{app_id}</code></div></div>
        <a class="kofi-btn" href="{kofi}">Ko-fi</a>
      </div>
      <div class="row">
        <div><div class="label">Backend di rendering</div><div class="desc">{backend_label} (LFR: {lfr:.1}%)</div></div>
        <span class="pill pill-accent">{active_containers} container</span>
      </div>
      <div class="row">
        <div><div class="label">Architettura Must &amp; AdBlock</div><div class="desc">Isolamento schemeful con Public Suffix List, AdBlock nativo, Anti-Fingerprinting e confinamento FFI in <code>must-sys</code>.</div></div>
        <a class="btn" href="panda://adblock">AdBlock</a>
      </div>
      <div class="row">
        <div><div class="label">Crittografia Cassaforte (CRY-6)</div><div class="desc">{crypto_note}</div></div>
        <span class="pill pill-muted">TRASPARENTE</span>
      </div>
      <div class="row">
        <div><div class="label">Protocolli Rete Supportati</div><div class="desc">HTTP/1.1, HTTP/2, HTTP/3 (QUIC Alt-Svc), HTTPS (TLS 1.3), IPv4 &amp; IPv6 Dual-Stack.</div></div>
        <span class="pill">HTTP/3 &bull; IPv4/IPv6</span>
      </div>
      <div class="row">
        <div><div class="label">Formati Immagini, Audio, Video &amp; File</div><div class="desc">WebP, AVIF, SVG, PNG, JPEG, GIF &bull; MP4/H.264, WebM/VP9/AV1 &bull; OGG/Opus, MP3, FLAC &bull; HTML5 e PDF.</div></div>
        <span class="pill pill-accent">MEDIA COMPLETI</span>
      </div>
      <div class="row">
        <div><div class="label">Conformit&agrave; Normativa UE &amp; Italia</div><div class="desc">GDPR (UE 2016/679), ePrivacy (2002/58/CE), D.Lgs. 196/2003, EU CRA (Reg. UE 2024/2847), EAA (Dir. UE 2019/882) &amp; L. 4/2004, L. 633/1941.</div></div>
        <span class="pill">ZERO TELEMETRIA</span>
      </div>
      <div style="display:flex;gap:10px;flex-wrap:wrap;margin-top:16px;">
        <a class="btn btn-primary" href="panda://action/check-updates">Controlla aggiornamenti</a>
        <a class="btn" href="{repo}">GitHub</a>
        <a class="btn" href="panda://adblock">AdBlock</a>
        <a class="btn" href="panda://settings">Impostazioni</a>
      </div>
    </div>
  </main>
</body>
</html>"#,
            styles = Self::base_styles(config),
            ico_inf = Self::svg_icon("info"),
            engine = ENGINE_NAME,
            app_ver = version(),
            author = AUTHOR,
            license = LICENSE_NAME,
            app_id = APP_ID,
            backend_label = escape_html(&runtime_status.backend_label),
            lfr = runtime_status.lfr_percent,
            active_containers = active_containers,
            crypto_note = escape_html(ilpanda_core::CRYPTO_AUDIT_DISCLOSURE),
            kofi = KOFI_URL,
            repo = REPO_URL,
        )
    }

    fn render_security(
        config: &MasterConfig,
        active_containers: usize,
        runtime_status: &RuntimeStatusSnapshot,
    ) -> String {
        let warn_banner = match &runtime_status.sandbox_warning {
            Some(w) => format!(
                r#"<div class="card" style="border-color:rgba(239,68,68,0.55);background:rgba(127,29,29,0.18);"><div class="label" style="color:#FCA5A5;">Avviso Sandbox</div><div class="desc" style="color:#FECACA;">{}</div></div>"#,
                escape_html(w)
            ),
            None => String::new(),
        };
        let sandbox_pill = if runtime_status.sandbox_warning.is_some() {
            "ATTENZIONE"
        } else {
            "VERIFICATO"
        };
        format!(
            r#"<!DOCTYPE html>
<html lang="it">
<head><meta charset="UTF-8"><title>AdBlock — IlPanda</title>{styles}</head>
<body>
  <main class="container" role="main">
    <div class="page-top">
      <div>
        <h1 class="page-title">{ico_shd} AdBlock</h1>
        <p class="page-sub">Motore nativo 100% Rust di {author} ({license}) &bull; {engine} v{app_ver}.</p>
      </div>
      <span class="pill">PROTETTO</span>
    </div>
    {warn_banner}
    <div class="card">
      <div class="cell-grid" style="margin-bottom:14px;">
        <div class="cell-row">
          <span class="cell-lbl">{ico_shd} AdBlock Nativo</span>
          <span class="pill">v{shield_ver}</span>
        </div>
        <div class="cell-row">
          <span class="cell-lbl">{ico_cpu} Container Attivi</span>
          <span class="pill pill-accent">{active_containers} attivi</span>
        </div>
        <div class="cell-row">
          <span class="cell-lbl">{ico_lock} Sandbox Renderer</span>
          <span class="pill">{sandbox_pill}</span>
        </div>
        <div class="cell-row">
          <span class="cell-lbl">{ico_glb} HTTPS-Only &amp; Fingerprint</span>
          <span class="pill">ATTIVO</span>
        </div>
      </div>
      <div class="row"><div><div class="label">Stato Sandbox WebKitGTK</div><div class="desc">{sandbox_status}</div></div><span class="pill">{sandbox_pill}</span></div>
      <div class="row"><div><div class="label">Site Isolation Schemeful (PSL-1..4)</div><div class="desc">Isolamento per <code>(spazio, schema, eTLD+1)</code> con Public Suffix List canonica (ICANN + PRIVATE).</div></div><span class="pill pill-accent">{active_containers} container</span></div>
      <div class="row"><div><div class="label">Filtri AdBlock &amp; Anti-Telemetria</div><div class="desc">Lookup suffissi zero-allocazione, regole cosmetiche CSS e neutralizzazione tracker SDK.</div></div><span class="pill">PROTETTO</span></div>
      <div class="row"><div><div class="label">Anti-Fingerprinting &amp; AudioContext</div><div class="desc">Protezione Canvas, WebGL, AudioContext silente e rimozione parametri di tracciamento.</div></div><span class="pill">ATTIVO</span></div>
      <div class="row"><div><div class="label">Trasparenza Crittografica (CRY-6)</div><div class="desc">{crypto_note}</div></div><span class="pill pill-muted">INFO</span></div>
    </div>
  </main>
</body>
</html>"#,
            styles = Self::base_styles(config),
            warn_banner = warn_banner,
            ico_shd = Self::svg_icon("shield"),
            ico_cpu = Self::svg_icon("cpu"),
            ico_lock = Self::svg_icon("lock"),
            ico_glb = Self::svg_icon("globe"),
            author = AUTHOR,
            license = LICENSE_NAME,
            engine = ENGINE_NAME,
            app_ver = version(),
            sandbox_status = escape_html(&runtime_status.sandbox_status),
            sandbox_pill = sandbox_pill,
            active_containers = active_containers,
            shield_ver = escape_html(&config.privacy.must_shield_version),
            crypto_note = escape_html(ilpanda_core::CRYPTO_AUDIT_DISCLOSURE),
        )
    }

    fn permission_icon(p: PermissionType) -> &'static str {
        let key = match p {
            PermissionType::Camera | PermissionType::CameraMicrophone => "camera",
            PermissionType::Microphone => "mic",
            PermissionType::Geolocation => "pin",
            PermissionType::Clipboard => "clipboard",
            PermissionType::Notifications => "bell",
            PermissionType::Sensors => "sensor",
            PermissionType::FileSystem => "folder",
            PermissionType::Midi => "midi",
            _ => "sliders",
        };
        Self::svg_icon(key)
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
                let kind = if k.starts_with("ext:") {
                    "Estensione"
                } else {
                    "Personalizzato"
                };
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
                    r##"<div class="cell-row">
  <span class="cell-lbl">{p_ico} <span>{label}</span></span>
  <select onchange="setPerm('{subj_js}', '{pkey}', this.value)">
    <option value="always_allow" {sa}>Consenti sempre</option>
    <option value="allow_once" {so}>Consenti solo una volta</option>
    <option value="always_deny" {sd}>Non consentire</option>
    <option value="simulated_fake" {sf}>Simula (Dati falsi coerenti)</option>
  </select>
</div>"##,
                    p_ico = Self::permission_icon(*p),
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
                format!(
                    r#"<span class="pill pill-accent">{} visite</span>"#,
                    item.visits
                )
            } else {
                String::new()
            };
            let custom_badge = if configured_count > 0 {
                format!(
                    r#"<span class="pill">{} personalizzati</span>"#,
                    configured_count
                )
            } else {
                r#"<span class="pill pill-muted">Simula (Predefinito)</span>"#.to_string()
            };
            let filter_tag = if item.kind == "Estensione" {
                "ext"
            } else if item.has_custom {
                "custom"
            } else {
                "recent"
            };
            let badge_char = item
                .subject
                .trim_start_matches("https://")
                .trim_start_matches("http://")
                .trim_start_matches("ext:")
                .chars()
                .next()
                .unwrap_or('S')
                .to_uppercase()
                .to_string();

            blocks.push_str(&format!(
                r#"<details class="perm-acc" data-filter="{filter_tag}" data-search="{search_key}" {open_attr}>
  <summary class="perm-summary">
    <div style="display:flex;align-items:center;gap:10px;min-width:0;">
      <span class="site-badge">{badge_char}</span>
      <strong style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">{subj}</strong>
      <span class="pill">{kind}</span>
      {visit_badge}
    </div>
    <div style="display:flex;align-items:center;gap:8px;flex-shrink:0;">{custom_badge}</div>
  </summary>
  <div class="perm-grid">{rows}</div>
</details>"#,
                filter_tag = filter_tag,
                search_key = escape_html(&item.subject.to_lowercase()),
                open_attr = open_attr,
                badge_char = escape_html(&badge_char),
                subj = escape_html(&item.subject),
                kind = item.kind,
                visit_badge = visit_badge,
                custom_badge = custom_badge,
                rows = rows,
            ));
        }

        if blocks.is_empty() {
            blocks = r#"<div class="card" style="text-align:center;color:var(--muted);">Nessun sito visitato in questo profilo. Naviga su un sito web oppure aggiungilo sopra per personalizzarne i permessi.</div>"#.to_string();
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
    .perm-acc {{
      background: var(--card); border: 1px solid var(--border); border-radius: 11px; margin-bottom: 10px;
      overflow: hidden;
    }}
    .perm-summary {{
      list-style: none; cursor: pointer; padding: 13px 16px;
      display: flex; align-items: center; justify-content: space-between; gap: 12px;
    }}
    .perm-summary::-webkit-details-marker {{ display: none; }}
    .perm-summary:hover {{ background: rgba(255,255,255,0.025); }}
    .perm-grid {{
      display: grid; grid-template-columns: repeat(auto-fit, minmax(320px, 1fr)); gap: 9px;
      padding: 12px 16px 16px 16px; border-top: 1px solid var(--border);
    }}
  </style>
  <script>
    let activeFilter = 'all';
    function setPerm(subj, perm, state) {{
      __pandaGo('panda://action/perm?subject=' + encodeURIComponent(subj) + '&perm=' + encodeURIComponent(perm) + '&state=' + encodeURIComponent(state));
    }}
    function addSitePerm() {{
      const val = document.getElementById('newSite').value.trim();
      if (val) setPerm(val, 'geolocation', 'simulated_fake');
    }}
    function applyFilter(kind, btn) {{
      activeFilter = kind;
      document.querySelectorAll('.seg-tab').forEach(b => b.classList.remove('active'));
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
    <div class="page-top">
      <div>
        <h1 class="page-title">{ico_sliders} Permessi</h1>
        <p class="page-sub">Siti visitati e personalizzati. Modalit&agrave; predefinita: <strong>Simula (Dati falsi coerenti)</strong>.</p>
      </div>
      <div style="display:flex;gap:8px;flex-wrap:wrap;">
        <input id="newSite" type="text" placeholder="https://esempio.com" />
        <button class="btn btn-primary" onclick="addSitePerm()">+ Aggiungi sito</button>
      </div>
    </div>

    <div class="toolbar-row">
      <div class="search-wrap">
        {ico_src}
        <input id="permSearch" type="text" placeholder="Cerca siti o permessi..." oninput="filterPerms()" />
      </div>
      <div class="seg-bar">
        <button class="seg-tab active" onclick="applyFilter('all', this)">Tutti</button>
        <button class="seg-tab" onclick="applyFilter('recent', this)">Recenti</button>
        <button class="seg-tab" onclick="applyFilter('custom', this)">Personalizzati</button>
        <button class="seg-tab" onclick="applyFilter('ext', this)">Estensioni</button>
      </div>
    </div>

    {blocks}
  </div>
</body>
</html>"##,
            styles = Self::base_styles(config),
            ico_sliders = Self::svg_icon("sliders"),
            ico_src = Self::svg_icon("search"),
            blocks = blocks,
        )
    }

    #[allow(dead_code)]
    fn render_vault_with_data(
        config: &MasterConfig,
        unlocked: bool,
        entries: &[VaultEntryView],
    ) -> String {
        Self::render_vault_with_status(config, config.vault.configured, unlocked, entries, None)
    }

    fn render_vault_with_status(
        config: &MasterConfig,
        configured: bool,
        unlocked: bool,
        entries: &[VaultEntryView],
        error_msg: Option<&str>,
    ) -> String {
        let error_banner = if let Some(err) = error_msg.filter(|s| !s.trim().is_empty()) {
            format!(
                r#"<div class="card" style="border-color:rgba(239,68,68,0.45);background:rgba(127,29,29,0.28);color:#FCA5A5;padding:12px 16px;">{}</div>"#,
                escape_html(err)
            )
        } else {
            String::new()
        };

        let body = if !configured && !unlocked {
            format!(
                r##"<div class="page-top"><div><h1 class="page-title">{ico_lock} Cassaforte</h1><p class="page-sub">Configurazione iniziale dell'archivio cifrato locale (ChaCha20-Poly1305 + PBKDF2-HMAC-SHA256).</p></div><span class="pill pill-muted">DA CONFIGURARE</span></div>
{error_banner}
<div class="card">
  <div class="label" style="margin-bottom:8px;">Scegli la modalit&agrave; di protezione</div>
  <p class="desc" style="margin-bottom:14px;">Le password vengono cifrate localmente sul dispositivo con chiave derivata via PBKDF2-HMAC-SHA256 (600.000 iterazioni OWASP) e ChaCha20-Poly1305.</p>
  <div style="display:flex;gap:8px;margin-bottom:14px;flex-wrap:wrap;">
    <button type="button" id="modePwBtn" class="btn btn-primary" onclick="selectSetupMode('master_password')">Master Password</button>
    <button type="button" id="modeApBtn" class="btn" onclick="selectSetupMode('explicit_approval')">Master Password + Conferma</button>
  </div>
  <div id="setupPwFields" style="display:flex;flex-direction:column;gap:10px;max-width:440px;">
    <input id="spw1" type="password" placeholder="Nuova Master Password (min 10 caratteri)..." />
    <input id="spw2" type="password" placeholder="Conferma Master Password..." onkeydown="if(event.key==='Enter')setupVault()" />
  </div>
  <div id="setupErr" style="color:#FCA5A5;font-size:0.85em;margin-top:8px;display:none;"></div>
  <div style="margin-top:14px;">
    <button type="button" class="btn btn-primary" onclick="setupVault()">Crea Cassaforte</button>
  </div>
</div>"##,
                ico_lock = Self::svg_icon("lock"),
                error_banner = error_banner,
            )
        } else if !unlocked {
            let unlock_ui = match config.vault.unlock_mode {
                VaultUnlockMode::MasterPassword | VaultUnlockMode::ExplicitUserApproval => {
                    r##"<p class="page-sub" style="margin-bottom:16px;">Cifrata con <strong>ChaCha20-Poly1305 (RFC 8439)</strong> e <strong>PBKDF2-HMAC-SHA256 (600k iterazioni)</strong>. Inserisci la Master Password.</p>
<div style="display:flex;gap:10px;flex-wrap:wrap;">
  <input id="mpw" type="password" placeholder="Master Password..." style="flex:1;min-width:220px;" onkeydown="if(event.key==='Enter')unlockVault()" autofocus />
  <button type="button" class="btn btn-primary" onclick="unlockVault()">Sblocca</button>
</div>"##
                }
            };
            format!(
                r##"<div class="page-top"><div><h1 class="page-title">{ico_lock} Cassaforte</h1></div><div style="display:flex;gap:8px;align-items:center;"><span class="pill pill-muted">BLOCCATA</span><button type="button" class="btn btn-danger" onclick="if(confirm('Reimpostare la Cassaforte eliminerà le credenziali cifrate salvate. Continuare?'))__pandaGo('panda://action/vault-reset');">Reimposta</button></div></div>{error_banner}<div class="card">{unlock_ui}</div>"##,
                ico_lock = Self::svg_icon("lock"),
                error_banner = error_banner,
                unlock_ui = unlock_ui,
            )
        } else {
            let mut rows = String::new();
            for e in entries {
                rows.push_str(&format!(
                    r##"<div class="row vault-row" data-search="{search}">
  <div style="min-width:0;">
    <div class="label">{dom}</div>
    <div class="desc">Utente: <code>{usr}</code> &bull; Password: <code class="v-pwd" data-id="{id}" data-shown="0">&bull;&bull;&bull;&bull;&bull;&bull;&bull;&bull;</code></div>
  </div>
  <div style="display:flex;gap:6px;align-items:center;flex-wrap:wrap;">
    <button type="button" class="btn" style="padding:4px 9px;font-size:0.8em;" onclick="togglePwd(this)">Mostra</button>
    <button type="button" class="btn" style="padding:4px 9px;font-size:0.8em;" onclick="copyPwd(this)">Copia</button>
    <a class="btn btn-danger" style="padding:4px 9px;font-size:0.8em;" href="panda://action/vault-remove?id={id}">Elimina</a>
  </div>
</div>"##,
                    search = escape_html(&format!("{} {}", e.domain, e.username).to_lowercase()),
                    dom = escape_html(&e.domain),
                    usr = escape_html(&e.username),
                    id = url_encode(&e.id),
                ));
            }
            if rows.is_empty() {
                rows = "<p style=\"color:var(--muted);margin:6px 0;\">Nessuna credenziale salvata. Aggiungine una qui sopra.</p>".to_string();
            }
            format!(
                r##"<div class="page-top">
  <div>
    <h1 class="page-title">{ico_lock} Cassaforte</h1>
    <p class="page-sub">Archivio locale cifrato ChaCha20-Poly1305 ({count} voci).</p>
  </div>
  <a class="btn btn-danger" href="panda://action/vault-lock">Blocca</a>
</div>
{error_banner}
<div class="card" style="padding:14px 16px;">
  <div style="display:flex;gap:8px;flex-wrap:wrap;">
    <input id="vdom" type="text" placeholder="Sito (es. github.com)" style="flex:1;min-width:150px;" />
    <input id="vusr" type="text" placeholder="Utente / Email" style="flex:1;min-width:150px;" />
    <input id="vpwd" type="password" placeholder="Password" style="flex:1;min-width:130px;" />
    <button type="button" class="btn" onclick="genPass()">Genera</button>
    <button type="button" class="btn btn-primary" onclick="addCred()">+ Salva</button>
  </div>
</div>
<div class="toolbar-row">
  <div class="search-wrap">{ico_src}<input id="vaultSearch" type="text" placeholder="Cerca credenziali..." oninput="filterVault()" /></div>
</div>
<div class="card">{rows}</div>"##,
                ico_lock = Self::svg_icon("lock"),
                ico_src = Self::svg_icon("search"),
                count = entries.len(),
                error_banner = error_banner,
                rows = rows,
            )
        };

        format!(
            r##"<!DOCTYPE html>
<html lang="it">
<head>
  <meta charset="UTF-8">
  <title>Cassaforte — IlPanda</title>
  {styles}
  <script>
    let setupMode = 'master_password';
    function selectSetupMode(m) {{
      setupMode = m;
      const b1 = document.getElementById('modePwBtn');
      const b2 = document.getElementById('modeApBtn');
      if (b1) b1.className = (m === 'master_password') ? 'btn btn-primary' : 'btn';
      if (b2) b2.className = (m === 'explicit_approval') ? 'btn btn-primary' : 'btn';
    }}
    function sendVaultMsg(payload) {{
      if (window.webkit && window.webkit.messageHandlers && window.webkit.messageHandlers.ilpandaVault) {{
        window.webkit.messageHandlers.ilpandaVault.postMessage(JSON.stringify(payload));
        return true;
      }}
      return false;
    }}
    function setupVault() {{
      const err = document.getElementById('setupErr');
      const p1 = (document.getElementById('spw1').value || '');
      const p2 = (document.getElementById('spw2').value || '');
      if (p1.length < 10) {{
        if (err) {{ err.textContent = 'Inserisci una Master Password di almeno 10 caratteri.'; err.style.display = 'block'; }}
        return;
      }}
      if (p1 !== p2) {{
        if (err) {{ err.textContent = 'Le due password non coincidono.'; err.style.display = 'block'; }}
        return;
      }}
      if (sendVaultMsg({{ action: 'setup', mode: setupMode, password: p1 }})) {{
        document.getElementById('spw1').value = '';
        document.getElementById('spw2').value = '';
      }} else {{
        if (err) {{ err.textContent = 'Canale IPC locale del vault non disponibile: impossibile inviare la Master Password in sicurezza.'; err.style.display = 'block'; }}
      }}
    }}
    function unlockVault() {{
      const inp = document.getElementById('mpw');
      const p = inp.value;
      if (sendVaultMsg({{ action: 'unlock', password: p }})) {{
        inp.value = '';
      }} else {{
        const err = document.getElementById('errBox') || document.getElementById('setupErr');
        if (err) {{ err.textContent = 'Canale IPC locale del vault non disponibile.'; err.style.display = 'block'; }}
      }}
    }}
    function genPass() {{
      const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789!@#$%&*-_';
      const arr = new Uint32Array(20);
      crypto.getRandomValues(arr);
      let out = '';
      for (let i = 0; i < arr.length; i++) out += chars[arr[i] % chars.length];
      const inp = document.getElementById('vpwd');
      if (inp) {{ inp.type = 'text'; inp.value = out; }}
    }}
    function togglePwd(btn) {{
      const row = btn.closest('.vault-row');
      const code = row ? row.querySelector('.v-pwd') : null;
      if (!code) return;
      const id = code.getAttribute('data-id') || '';
      const shown = code.getAttribute('data-shown') === '1';
      if (shown) {{
        code.textContent = '\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022';
        code.setAttribute('data-shown', '0');
        btn.textContent = 'Mostra';
      }} else {{
        sendVaultMsg({{ action: 'reveal', id: id }});
        btn.textContent = 'Nascondi';
        code.setAttribute('data-shown', '1');
      }}
    }}
    function copyPwd(btn) {{
      const row = btn.closest('.vault-row');
      const code = row ? row.querySelector('.v-pwd') : null;
      if (!code) return;
      const id = code.getAttribute('data-id') || '';
      if (sendVaultMsg({{ action: 'copy', id: id }})) {{
        btn.textContent = 'Copiata!';
        setTimeout(() => btn.textContent = 'Copia', 1200);
      }}
    }}
    function addCred() {{
      const d = document.getElementById('vdom').value.trim();
      const u = document.getElementById('vusr').value.trim();
      const p = document.getElementById('vpwd').value;
      if (d && u && p) {{
        if (sendVaultMsg({{ action: 'add', domain: d, user: u, pass: p }})) {{
          document.getElementById('vpwd').value = '';
        }} else {{
          __pandaGo('panda://action/vault-add?domain=' + encodeURIComponent(d) + '&user=' + encodeURIComponent(u) + '&pass=' + encodeURIComponent(p));
        }}
      }}
    }}
    function filterVault() {{
      const q = (document.getElementById('vaultSearch').value || '').trim().toLowerCase();
      document.querySelectorAll('.vault-row').forEach(r => {{
        const txt = r.getAttribute('data-search') || '';
        r.style.display = (!q || txt.includes(q)) ? '' : 'none';
      }});
    }}
  </script>
</head>
<body><div class="container">{body}</div></body>
</html>"##,
            styles = Self::base_styles(config),
            body = body,
        )
    }

    fn render_history(config: &MasterConfig, workspace: &WorkspaceStore) -> String {
        let mut rows = String::new();
        let mut total_entries = 0usize;
        if let Some(prof) = workspace.active_profile() {
            for vs in &prof.visited_sites {
                total_entries += 1;
                let initial = vs
                    .origin
                    .trim_start_matches("https://")
                    .trim_start_matches("http://")
                    .chars()
                    .next()
                    .unwrap_or('S')
                    .to_uppercase()
                    .to_string();
                rows.push_str(&format!(
                    r#"<a class="b-row hist-row" data-search="{search}" href="{url}">
  <div class="row-main"><span class="site-badge">{initial}</span><div style="min-width:0;"><div class="label" style="word-break:break-all;">{url}</div><div class="desc">{cnt} visite registrate localmente</div></div></div>
  <span class="pill pill-accent">{cnt}x</span>
</a>"#,
                    search = escape_html(&vs.origin.to_lowercase()),
                    url = escape_html(&sanitize_href_url(&vs.origin)),
                    initial = escape_html(&initial),
                    cnt = vs.visit_count,
                ));
            }
        }
        if rows.is_empty() {
            rows = r#"<div class="row" style="padding:18px 20px;"><div class="desc">Nessun sito nella cronologia di questo profilo. I siti visitati appaiono qui in modo cifrato/locale.</div></div>"#.to_string();
        }
        format!(
            r##"<!DOCTYPE html><html lang="it"><head><meta charset="UTF-8"><title>Cronologia — IlPanda</title>{styles}
<script>
  function filterHist() {{
    const q = (document.getElementById('histSearch').value || '').trim().toLowerCase();
    document.querySelectorAll('.hist-row').forEach(r => {{
      const txt = r.getAttribute('data-search') || '';
      r.style.display = (!q || txt.includes(q)) ? '' : 'none';
    }});
  }}
</script>
</head>
<body><main class="container" role="main"><div class="page-top"><div><h1 class="page-title">{ico} Cronologia</h1><p class="page-sub">Siti visitati nel profilo attivo ({total_entries} origini locali).</p></div><div style="display:flex;gap:8px;flex-wrap:wrap;"><a class="btn" href="panda://bookmarks">Preferiti</a><a class="btn btn-primary" href="panda://newtab">Nuova scheda</a></div></div>
<div class="toolbar-row"><div class="search-wrap">{ico_src}<input id="histSearch" type="text" placeholder="Filtra cronologia..." oninput="filterHist()" /></div></div>
<div class="b-card">{rows}</div></main></body></html>"##,
            styles = Self::base_styles(config),
            ico = Self::svg_icon("globe"),
            ico_src = Self::svg_icon("search"),
            total_entries = total_entries,
            rows = rows,
        )
    }

    fn render_bookmarks(config: &MasterConfig, workspace: &WorkspaceStore) -> String {
        let mut rows = String::new();
        let mut total_bm = 0usize;
        if let Some(prof) = workspace.active_profile() {
            for fld in &prof.folders {
                let mut links = String::new();
                for bm in &fld.bookmarks {
                    total_bm += 1;
                    let initial = bm
                        .title
                        .chars()
                        .next()
                        .unwrap_or('B')
                        .to_uppercase()
                        .to_string();
                    links.push_str(&format!(
                        r#"<a class="b-row bm-row" data-search="{search}" href="{url}"><div class="row-main"><span class="site-badge">{initial}</span><div style="min-width:0;"><div class="label">{title}</div><div class="desc" style="word-break:break-all;">{url}</div></div></div><span class="pill pill-muted">Apri</span></a>"#,
                        search = escape_html(&format!("{} {}", bm.title, bm.url).to_lowercase()),
                        url = escape_html(&sanitize_href_url(&bm.url)),
                        title = escape_html(&bm.title),
                        initial = escape_html(&initial),
                    ));
                }
                if links.is_empty() {
                    links = r#"<div class="row" style="padding:16px 18px;"><div class="desc">Cartella vuota</div></div>"#
                        .to_string();
                }
                rows.push_str(&format!(
                    r#"<div class="sec-title" style="display:flex;justify-content:space-between;align-items:center;"><span>{ico} {fname}</span><span class="pill pill-muted">{cnt}</span></div><div class="b-card">{links}</div>"#,
                    ico = Self::svg_icon("folder"),
                    fname = escape_html(&fld.name),
                    cnt = fld.bookmarks.len(),
                    links = links,
                ));
            }
        }
        if rows.is_empty() {
            rows = r#"<div class="card"><div class="desc">Nessun segnalibro salvato in questo profilo. Usa il pulsante segnalibro nella barra in alto per salvare le pagine preferite.</div></div>"#
                .to_string();
        }
        format!(
            r##"<!DOCTYPE html><html lang="it"><head><meta charset="UTF-8"><title>Preferiti — IlPanda</title>{styles}
<script>
  function filterBm() {{
    const q = (document.getElementById('bmSearch').value || '').trim().toLowerCase();
    document.querySelectorAll('.bm-row').forEach(r => {{
      const txt = r.getAttribute('data-search') || '';
      r.style.display = (!q || txt.includes(q)) ? '' : 'none';
    }});
  }}
</script>
</head>
<body><main class="container" role="main"><div class="page-top"><div><h1 class="page-title">{ico} Preferiti ed elenchi</h1><p class="page-sub">Cartelle e segnalibri del profilo attivo ({total_bm} elementi).</p></div><div style="display:flex;gap:8px;flex-wrap:wrap;"><a class="btn" href="panda://history">Cronologia</a><a class="btn btn-primary" href="panda://newtab">Nuova scheda</a></div></div>
<div class="toolbar-row"><div class="search-wrap">{ico_src}<input id="bmSearch" type="text" placeholder="Cerca nei preferiti..." oninput="filterBm()" /></div></div>
{rows}</main></body></html>"##,
            styles = Self::base_styles(config),
            ico = Self::svg_icon("folder"),
            ico_src = Self::svg_icon("search"),
            total_bm = total_bm,
            rows = rows,
        )
    }

    fn render_webapps(config: &MasterConfig, webapps: &[WebAppView]) -> String {
        let mut rows = String::new();
        for app in webapps {
            let initial = app
                .name
                .chars()
                .next()
                .unwrap_or('W')
                .to_uppercase()
                .to_string();
            let iso_pill = if app.isolated {
                r#"<span class="pill pill-accent">Container Isolato</span>"#
            } else {
                r#"<span class="pill">Condivisa</span>"#
            };
            rows.push_str(&format!(
                r#"<div class="row wa-row" data-search="{search}">
  <div style="display:flex;align-items:center;gap:12px;min-width:0;">
    <span class="site-badge" style="width:32px;height:32px;border-radius:9px;">{initial}</span>
    <div style="min-width:0;">
      <div class="label" style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">{name} {iso_pill}</div>
      <div class="desc" style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">{url}</div>
    </div>
  </div>
  <div style="display:flex;gap:8px;flex-shrink:0;">
    <a class="btn btn-primary" href="panda://action/webapp-launch?id={id}">{ico_ext} Apri</a>
    <a class="btn btn-danger" href="panda://action/webapp-uninstall?id={id}">Rimuovi</a>
  </div>
</div>"#,
                search = escape_html(&format!("{} {}", app.name, app.start_url).to_lowercase()),
                initial = escape_html(&initial),
                name = escape_html(&app.name),
                iso_pill = iso_pill,
                url = escape_html(&app.start_url),
                id = url_encode(&app.id),
                ico_ext = Self::svg_icon("external"),
            ));
        }
        if rows.is_empty() {
            rows = r#"<div class="row"><div class="desc">Nessuna WebApp installata. Aggiungi un sito qui sopra o usa il pulsante WebApp nella barra indirizzi.</div></div>"#.to_string();
        }

        format!(
            r##"<!DOCTYPE html>
<html lang="it">
<head>
  <meta charset="UTF-8">
  <title>WebApp — IlPanda</title>
  {styles}
  <script>
    function installWebApp() {{
      const u = document.getElementById('waUrl').value.trim();
      const n = document.getElementById('waName').value.trim();
      const iso = document.getElementById('waIso').value;
      if (u) {{
        __pandaGo('panda://action/webapp-install?url=' + encodeURIComponent(u) + '&name=' + encodeURIComponent(n) + '&isolated=' + encodeURIComponent(iso));
      }}
    }}
    function filterWebApps() {{
      const q = (document.getElementById('waSearch').value || '').trim().toLowerCase();
      document.querySelectorAll('.wa-row').forEach(r => {{
        const txt = r.getAttribute('data-search') || '';
        r.style.display = (!q || txt.includes(q)) ? '' : 'none';
      }});
    }}
  </script>
</head>
<body>
  <div class="container">
    <div class="page-top">
      <div>
        <h1 class="page-title">{ico_wa} WebApp</h1>
        <p class="page-sub">Installa siti web come applicazioni desktop indipendenti senza barre del browser.</p>
      </div>
    </div>

    <div class="card" style="padding:14px 16px;">
      <div style="display:flex;gap:8px;flex-wrap:wrap;">
        <input id="waUrl" type="text" placeholder="URL app (es. https://web.whatsapp.com)" style="flex:2;min-width:220px;" />
        <input id="waName" type="text" placeholder="Nome app (opzionale)" style="flex:1;min-width:160px;" />
        <select id="waIso" style="min-width:170px;">
          <option value="1" selected>Container Isolato</option>
          <option value="0">Condivisa col Profilo</option>
        </select>
        <button class="btn btn-primary" onclick="installWebApp()">+ Installa</button>
      </div>
    </div>

    <div class="toolbar-row">
      <div class="search-wrap">{ico_src}<input id="waSearch" type="text" placeholder="Cerca WebApp..." oninput="filterWebApps()" /></div>
    </div>

    <div class="card">{rows}</div>
  </div>
</body>
</html>"##,
            styles = Self::base_styles(config),
            ico_wa = Self::svg_icon("webapp"),
            ico_src = Self::svg_icon("search"),
            rows = rows,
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

fn sanitize_href_url(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.starts_with("https://")
        || trimmed.starts_with("http://")
        || trimmed.starts_with("panda://")
    {
        trimmed.to_string()
    } else {
        "#".to_string()
    }
}

fn escape_js_single_quoted(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('\'', "\\'")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
        .replace('\r', "\\r")
        .replace('\0', "\\x00")
        .replace('\u{2028}', "\\u2028")
        .replace('\u{2029}', "\\u2029")
        .replace('<', "\\x3c")
        .replace('>', "\\x3e")
}

fn url_encode(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}
