// SPDX-License-Identifier: GPL-3.0-or-later
//! Multi-browser read-only profile detection and data importer (Chrome, Firefox, Brave, Opera, Safari, Edge, Vivaldi).

use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum SupportedBrowser {
    Chrome,
    Firefox,
    Brave,
    Opera,
    Safari,
    Edge,
    Vivaldi,
}

impl SupportedBrowser {
    pub fn as_key(self) -> &'static str {
        match self {
            Self::Chrome => "chrome",
            Self::Firefox => "firefox",
            Self::Brave => "brave",
            Self::Opera => "opera",
            Self::Safari => "safari",
            Self::Edge => "edge",
            Self::Vivaldi => "vivaldi",
        }
    }

    pub fn from_key(key: &str) -> Option<Self> {
        match key.trim().to_ascii_lowercase().as_str() {
            "chrome" | "google chrome" => Some(Self::Chrome),
            "firefox" | "mozilla firefox" => Some(Self::Firefox),
            "brave" => Some(Self::Brave),
            "opera" | "opera gx" => Some(Self::Opera),
            "safari" => Some(Self::Safari),
            "edge" | "microsoft edge" => Some(Self::Edge),
            "vivaldi" => Some(Self::Vivaldi),
            _ => None,
        }
    }

    pub fn display_name(self) -> &'static str {
        match self {
            Self::Chrome => "Google Chrome",
            Self::Firefox => "Mozilla Firefox",
            Self::Brave => "Brave",
            Self::Opera => "Opera",
            Self::Safari => "Safari",
            Self::Edge => "Microsoft Edge",
            Self::Vivaldi => "Vivaldi",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DetectedBrowserProfile {
    pub browser: SupportedBrowser,
    pub profile_name: String,
    pub profile_dir: PathBuf,
    pub has_bookmarks: bool,
    pub has_history: bool,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct ImportSelection {
    pub bookmarks: bool,
    pub history: bool,
    pub top_sites: bool,
}

#[derive(Debug, Clone, Default)]
pub struct ImportData {
    pub browser_label: String,
    pub bookmarks: Vec<(String, String)>,
    pub history: Vec<(String, u64)>,
    pub top_sites: Vec<(String, String)>,
}

fn push_chromium_profile(
    out: &mut Vec<DetectedBrowserProfile>,
    browser: SupportedBrowser,
    user_data_dir: PathBuf,
) {
    for candidate in ["Default", "Profile 1"] {
        let dir = user_data_dir.join(candidate);
        let has_bm = dir.join("Bookmarks").is_file();
        let has_hist = dir.join("History").is_file();
        if has_bm || has_hist {
            out.push(DetectedBrowserProfile {
                browser,
                profile_name: candidate.to_string(),
                profile_dir: dir,
                has_bookmarks: has_bm,
                has_history: has_hist,
            });
            break;
        }
    }
    // Opera stores Bookmarks/History directly inside the config root
    if browser == SupportedBrowser::Opera {
        let has_bm = user_data_dir.join("Bookmarks").is_file();
        let has_hist = user_data_dir.join("History").is_file();
        if has_bm || has_hist {
            out.push(DetectedBrowserProfile {
                browser,
                profile_name: "Default".to_string(),
                profile_dir: user_data_dir,
                has_bookmarks: has_bm,
                has_history: has_hist,
            });
        }
    }
}

fn push_firefox_profiles(out: &mut Vec<DetectedBrowserProfile>, root: PathBuf) {
    let Ok(entries) = fs::read_dir(root) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_dir() && p.join("places.sqlite").is_file() {
            let name = p
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("default")
                .to_string();
            out.push(DetectedBrowserProfile {
                browser: SupportedBrowser::Firefox,
                profile_name: name,
                profile_dir: p,
                has_bookmarks: true,
                has_history: true,
            });
            break;
        }
    }
}

/// Detects locally installed browser profiles without reading credentials or locking DBs.
pub fn detect_installed_browsers() -> Vec<DetectedBrowserProfile> {
    let mut found = Vec::new();
    #[cfg(target_os = "linux")]
    {
        let cfg_home = std::env::var("XDG_CONFIG_HOME")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
            .or_else(|| {
                std::env::var("HOME")
                    .ok()
                    .map(|h| PathBuf::from(h).join(".config"))
            });
        if let Some(cfg) = cfg_home {
            push_chromium_profile(
                &mut found,
                SupportedBrowser::Chrome,
                cfg.join("google-chrome"),
            );
            push_chromium_profile(&mut found, SupportedBrowser::Chrome, cfg.join("chromium"));
            push_chromium_profile(
                &mut found,
                SupportedBrowser::Brave,
                cfg.join("BraveSoftware/Brave-Browser"),
            );
            push_chromium_profile(&mut found, SupportedBrowser::Opera, cfg.join("opera"));
            push_chromium_profile(
                &mut found,
                SupportedBrowser::Edge,
                cfg.join("microsoft-edge"),
            );
            push_chromium_profile(&mut found, SupportedBrowser::Vivaldi, cfg.join("vivaldi"));
        }
        if let Ok(home) = std::env::var("HOME") {
            push_firefox_profiles(&mut found, PathBuf::from(home).join(".mozilla/firefox"));
        }
    }
    #[cfg(target_os = "macos")]
    {
        if let Ok(home) = std::env::var("HOME") {
            let app_sup = PathBuf::from(&home).join("Library/Application Support");
            push_chromium_profile(
                &mut found,
                SupportedBrowser::Chrome,
                app_sup.join("Google/Chrome"),
            );
            push_chromium_profile(
                &mut found,
                SupportedBrowser::Brave,
                app_sup.join("BraveSoftware/Brave-Browser"),
            );
            push_chromium_profile(
                &mut found,
                SupportedBrowser::Opera,
                app_sup.join("com.operasoftware.Opera"),
            );
            push_chromium_profile(
                &mut found,
                SupportedBrowser::Edge,
                app_sup.join("Microsoft Edge"),
            );
            push_chromium_profile(
                &mut found,
                SupportedBrowser::Vivaldi,
                app_sup.join("Vivaldi"),
            );
            push_firefox_profiles(&mut found, app_sup.join("Firefox/Profiles"));
            let safari_plist = PathBuf::from(home).join("Library/Safari/Bookmarks.plist");
            if safari_plist.is_file() {
                found.push(DetectedBrowserProfile {
                    browser: SupportedBrowser::Safari,
                    profile_name: "Safari".to_string(),
                    profile_dir: safari_plist.parent().unwrap_or(Path::new("")).to_path_buf(),
                    has_bookmarks: true,
                    has_history: false,
                });
            }
        }
    }
    #[cfg(target_os = "windows")]
    {
        if let Ok(local) = std::env::var("LOCALAPPDATA") {
            let l = PathBuf::from(local);
            push_chromium_profile(
                &mut found,
                SupportedBrowser::Chrome,
                l.join("Google/Chrome/User Data"),
            );
            push_chromium_profile(
                &mut found,
                SupportedBrowser::Brave,
                l.join("BraveSoftware/Brave-Browser/User Data"),
            );
            push_chromium_profile(
                &mut found,
                SupportedBrowser::Edge,
                l.join("Microsoft/Edge/User Data"),
            );
            push_chromium_profile(
                &mut found,
                SupportedBrowser::Vivaldi,
                l.join("Vivaldi/User Data"),
            );
        }
        if let Ok(roaming) = std::env::var("APPDATA") {
            let r = PathBuf::from(roaming);
            push_chromium_profile(
                &mut found,
                SupportedBrowser::Opera,
                r.join("Opera Software/Opera Stable"),
            );
            push_firefox_profiles(&mut found, r.join("Mozilla/Firefox/Profiles"));
        }
    }
    found
}

/// Pure-Rust recursive parser for Chromium-family `Bookmarks` JSON files.
pub fn parse_chromium_bookmarks_json(json_str: &str) -> Vec<(String, String)> {
    fn walk(node: &serde_json::Value, out: &mut Vec<(String, String)>, depth: usize) {
        if depth > 32 || out.len() >= 2_000 {
            return;
        }
        if node.get("type").and_then(|v| v.as_str()) == Some("url") {
            if let Some(url) = node.get("url").and_then(|v| v.as_str()) {
                if url.starts_with("http://") || url.starts_with("https://") {
                    let name = node
                        .get("name")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .trim()
                        .to_string();
                    out.push((name, url.trim().to_string()));
                }
            }
        }
        if let Some(children) = node.get("children").and_then(|v| v.as_array()) {
            for ch in children {
                walk(ch, out, depth + 1);
            }
        }
    }

    let Ok(root) = serde_json::from_str::<serde_json::Value>(json_str) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    if let Some(roots) = root.get("roots").and_then(|v| v.as_object()) {
        for v in roots.values() {
            walk(v, &mut out, 0);
        }
    } else {
        walk(&root, &mut out, 0);
    }
    out
}

/// Pure-Rust parser for Netscape HTML bookmark exports (works across all browsers including Safari).
pub fn parse_netscape_bookmarks_html(html: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let lower = html.to_ascii_lowercase();
    let mut offset = 0usize;
    while let Some(rel) = lower[offset..].find("<a ") {
        let start = offset + rel;
        let Some(tag_end_rel) = lower[start..].find('>') else {
            break;
        };
        let tag_end = start + tag_end_rel;
        let attrs = &html[start..tag_end];
        let attrs_l = &lower[start..tag_end];
        let Some(href_pos) = attrs_l.find("href=\"") else {
            offset = tag_end + 1;
            continue;
        };
        let url_start = href_pos + 6;
        let Some(url_end_rel) = attrs[url_start..].find('"') else {
            offset = tag_end + 1;
            continue;
        };
        let url = attrs[url_start..url_start + url_end_rel].trim();
        let Some(close_rel) = lower[tag_end + 1..].find("</a>") else {
            break;
        };
        let title = html[tag_end + 1..tag_end + 1 + close_rel].trim();
        if url.starts_with("http://") || url.starts_with("https://") {
            out.push((title.to_string(), url.to_string()));
        }
        offset = tag_end + 1 + close_rel + 4;
        if out.len() >= 2_000 {
            break;
        }
    }
    out
}

/// Pure-Rust XML parser for Safari `Bookmarks.plist` (extracts `<key>URLString</key><string>...</string>`).
pub fn parse_safari_bookmarks_plist(xml: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut last_title = String::new();
    let mut offset = 0usize;
    while let Some(rel) = xml[offset..].find("<key>") {
        let k_start = offset + rel + 5;
        let Some(k_end_rel) = xml[k_start..].find("</key>") else {
            break;
        };
        let key = xml[k_start..k_start + k_end_rel].trim();
        offset = k_start + k_end_rel + 6;
        let rest = xml[offset..].trim_start();
        if let Some(after_s) = rest.strip_prefix("<string>") {
            if let Some(s_end) = after_s.find("</string>") {
                let val = after_s[..s_end].trim();
                if key == "title" {
                    last_title = val.to_string();
                } else if key == "URLString"
                    && (val.starts_with("http://") || val.starts_with("https://"))
                {
                    out.push((last_title.clone(), val.to_string()));
                    last_title.clear();
                }
            }
        }
        if out.len() >= 2_000 {
            break;
        }
    }
    out
}

fn query_sqlite_readonly(db_path: &Path, sql: &str) -> Vec<Vec<String>> {
    if !db_path.is_file() {
        return Vec::new();
    }
    // Copy to temp file first so open browsers never fail with SQLITE_BUSY
    let tmp_copy = std::env::temp_dir().join(format!(
        "ilpanda_import_{}_{}.sqlite",
        std::process::id(),
        db_path.file_name().and_then(|n| n.to_str()).unwrap_or("db")
    ));
    if fs::copy(db_path, &tmp_copy).is_err() {
        return Vec::new();
    }
    let out = Command::new("sqlite3")
        .args(["-readonly", "-separator", "\t"])
        .arg(&tmp_copy)
        .arg(sql)
        .output();
    let _ = fs::remove_file(&tmp_copy);
    let Ok(out) = out else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(|l| l.split('\t').map(|c| c.trim().to_string()).collect())
        .collect()
}

/// Imports selected categories from a detected browser profile in read-only mode.
pub fn import_from_profile(profile: &DetectedBrowserProfile, sel: ImportSelection) -> ImportData {
    let mut data = ImportData {
        browser_label: profile.browser.display_name().to_string(),
        ..Default::default()
    };

    match profile.browser {
        SupportedBrowser::Firefox => {
            let db = profile.profile_dir.join("places.sqlite");
            if sel.bookmarks {
                for cols in query_sqlite_readonly(
                    &db,
                    "SELECT COALESCE(b.title,''), p.url FROM moz_bookmarks b JOIN moz_places p ON b.fk = p.id WHERE b.type = 1 AND p.url LIKE 'http%' LIMIT 500;",
                ) {
                    if cols.len() >= 2 {
                        data.bookmarks.push((cols[0].clone(), cols[1].clone()));
                    }
                }
            }
            if sel.history {
                for cols in query_sqlite_readonly(
                    &db,
                    "SELECT url, COALESCE(last_visit_date/1000000, 0) FROM moz_places WHERE url LIKE 'http%' ORDER BY last_visit_date DESC LIMIT 200;",
                ) {
                    if cols.len() >= 2 {
                        let ts = cols[1].parse::<u64>().unwrap_or(0);
                        data.history.push((cols[0].clone(), ts));
                    }
                }
            }
            if sel.top_sites {
                for cols in query_sqlite_readonly(
                    &db,
                    "SELECT COALESCE(title,''), url FROM moz_places WHERE url LIKE 'http%' ORDER BY visit_count DESC LIMIT 24;",
                ) {
                    if cols.len() >= 2 {
                        data.top_sites.push((cols[0].clone(), cols[1].clone()));
                    }
                }
            }
        }
        SupportedBrowser::Safari => {
            if sel.bookmarks {
                let plist = profile.profile_dir.join("Bookmarks.plist");
                if let Ok(xml) = fs::read_to_string(plist) {
                    data.bookmarks = parse_safari_bookmarks_plist(&xml);
                }
            }
        }
        _ => {
            // Chromium-family (Chrome, Brave, Opera, Edge, Vivaldi)
            if sel.bookmarks {
                let bm_path = profile.profile_dir.join("Bookmarks");
                if let Ok(raw) = fs::read_to_string(bm_path) {
                    data.bookmarks = parse_chromium_bookmarks_json(&raw);
                }
            }
            if sel.history {
                let db = profile.profile_dir.join("History");
                for cols in query_sqlite_readonly(
                    &db,
                    "SELECT url, CASE WHEN last_visit_time > 11644473600000000 THEN (last_visit_time - 11644473600000000)/1000000 ELSE 0 END FROM urls WHERE url LIKE 'http%' ORDER BY last_visit_time DESC LIMIT 200;",
                ) {
                    if cols.len() >= 2 {
                        let ts = cols[1].parse::<u64>().unwrap_or(0);
                        data.history.push((cols[0].clone(), ts));
                    }
                }
            }
            if sel.top_sites {
                let db = profile.profile_dir.join("Top Sites");
                let rows = query_sqlite_readonly(
                    &db,
                    "SELECT COALESCE(title,''), url FROM top_sites WHERE url LIKE 'http%' ORDER BY url_rank ASC LIMIT 24;",
                );
                if !rows.is_empty() {
                    for cols in rows {
                        if cols.len() >= 2 {
                            data.top_sites.push((cols[0].clone(), cols[1].clone()));
                        }
                    }
                } else {
                    let hdb = profile.profile_dir.join("History");
                    for cols in query_sqlite_readonly(
                        &hdb,
                        "SELECT COALESCE(title,''), url FROM urls WHERE url LIKE 'http%' ORDER BY visit_count DESC LIMIT 24;",
                    ) {
                        if cols.len() >= 2 {
                            data.top_sites.push((cols[0].clone(), cols[1].clone()));
                        }
                    }
                }
            }
        }
    }

    data
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chromium_bookmarks_json_recursive_parse() {
        let json = r#"{
            "roots": {
                "bookmark_bar": {
                    "type": "folder",
                    "children": [
                        {"type": "url", "name": "Example", "url": "https://example.com/"},
                        {"type": "url", "name": "Bad", "url": "javascript:alert(1)"},
                        {"type": "folder", "name": "Sub", "children": [
                            {"type": "url", "name": "Rust", "url": "https://www.rust-lang.org/"}
                        ]}
                    ]
                }
            }
        }"#;
        let parsed = parse_chromium_bookmarks_json(json);
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].0, "Example");
        assert_eq!(parsed[1].1, "https://www.rust-lang.org/");
    }

    #[test]
    fn netscape_html_and_safari_plist_parse() {
        let html = r#"<DL><DT><A HREF="https://wikipedia.org">Wikipedia</A></DT><DT><A HREF="javascript:void(0)">Skip</A></DT></DL>"#;
        let h = parse_netscape_bookmarks_html(html);
        assert_eq!(
            h,
            vec![("Wikipedia".to_string(), "https://wikipedia.org".to_string())]
        );

        let plist = r#"<dict><key>title</key><string>Apple</string><key>URLString</key><string>https://www.apple.com/</string></dict>"#;
        let s = parse_safari_bookmarks_plist(plist);
        assert_eq!(
            s,
            vec![("Apple".to_string(), "https://www.apple.com/".to_string())]
        );
    }
}
