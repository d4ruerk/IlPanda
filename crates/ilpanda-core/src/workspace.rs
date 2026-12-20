//! IlPanda Workspace, Profile (Persistent & Temporary), Folder & Bookmark Store
//!
//! Copyright (C) 2026 d4ruerk <https://github.com/d4ruerk/IlPanda>
//! Licensed under the GNU General Public License v3.0.

use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static ID_SEQ: AtomicU64 = AtomicU64::new(1);

fn next_id(prefix: &str) -> String {
    let seq = ID_SEQ.fetch_add(1, Ordering::Relaxed);
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    format!("{}-{}-{}", prefix, ts, seq)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct BookmarkItem {
    pub id: String,
    pub title: String,
    pub url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct BookmarkFolder {
    pub id: String,
    pub name: String,
    pub collapsed: bool,
    pub bookmarks: Vec<BookmarkItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct WorkspaceSection {
    pub id: String,
    pub name: String,
    pub icon_name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct VisitedSite {
    pub origin: String,
    pub visit_count: u64,
    pub last_visited_unix: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct ShieldStats {
    pub ads_trackers_blocked: u64,
    pub bandwidth_saved_bytes: u64,
    pub time_saved_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct BrowserProfile {
    pub id: String,
    pub name: String,
    pub is_temporary: bool,
    pub accent_color: String,
    pub workspaces: Vec<WorkspaceSection>,
    pub active_workspace_id: String,
    pub folders: Vec<BookmarkFolder>,
    #[serde(default)]
    pub visited_sites: Vec<VisitedSite>,
    #[serde(default)]
    pub pinned_shortcuts: Vec<BookmarkItem>,
    #[serde(default)]
    pub stats: ShieldStats,
    #[serde(default)]
    pub avatar_path: Option<String>,
    #[serde(default)]
    pub news_interest_scores: std::collections::HashMap<String, u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct WorkspaceStore {
    #[serde(default)]
    pub schema_version: u32,
    pub profiles: Vec<BrowserProfile>,
    pub active_profile_id: String,
}

impl Default for WorkspaceStore {
    fn default() -> Self {
        Self::default_store()
    }
}

fn harden_private_dir(dir: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    }
    #[cfg(not(unix))]
    let _ = dir;
}

fn harden_private_file(file: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(file, fs::Permissions::from_mode(0o600));
    }
    #[cfg(not(unix))]
    let _ = file;
}

impl WorkspaceStore {
    /// Fresh installations start completely empty: no pre-configured users,
    /// no workspaces, no folders, no bookmarks, and no visited sites.
    pub fn default_store() -> Self {
        Self {
            schema_version: 2,
            profiles: Vec::new(),
            active_profile_id: String::new(),
        }
    }

    pub fn load_from_file(path: &Path) -> Self {
        if let Ok(raw) = fs::read_to_string(path) {
            if let Ok(mut parsed) = serde_json::from_str::<WorkspaceStore>(&raw) {
                parsed.profiles.retain(|p| !p.is_temporary);
                if parsed.schema_version < 2 {
                    Self::strip_legacy_seed_data(&mut parsed);
                    parsed.schema_version = 2;
                }
                if parsed.profiles.is_empty() {
                    return Self::default_store();
                }
                if !parsed
                    .profiles
                    .iter()
                    .any(|p| p.id == parsed.active_profile_id)
                {
                    parsed.active_profile_id = parsed.profiles[0].id.clone();
                }
                return parsed;
            }
        }
        Self::default_store()
    }

    fn strip_legacy_seed_data(store: &mut WorkspaceStore) {
        const LEGACY_URLS: &[&str] = &[
            "https://duckduckgo.com",
            "https://it.wikipedia.org",
            "https://en.wikipedia.org",
            "https://github.com",
            "https://github.com/d4ruerk/IlPanda",
        ];
        for prof in &mut store.profiles {
            for fld in &mut prof.folders {
                if fld.name == "Preferiti" || fld.name == "Sviluppo" {
                    fld.bookmarks.retain(|bm| {
                        let norm = bm.url.trim().trim_end_matches('/');
                        !LEGACY_URLS.contains(&norm)
                    });
                }
            }
            prof.folders.retain(|fld| {
                !((fld.name == "Preferiti" || fld.name == "Sviluppo") && fld.bookmarks.is_empty())
            });
        }
    }

    pub fn persistent_profile_count(&self) -> usize {
        self.profiles.iter().filter(|p| !p.is_temporary).count()
    }

    /// Saves persistent profiles only; all temporary (`is_temporary == true`) RAM profiles
    /// are stripped before writing to disk. Tightens Unix permissions (0700 dir, 0600 file).
    pub fn save_to_file(&self, path: &Path) -> Result<(), String> {
        let persistent_profiles: Vec<BrowserProfile> = self
            .profiles
            .iter()
            .filter(|p| !p.is_temporary)
            .cloned()
            .collect();

        let fallback_active = persistent_profiles
            .iter()
            .find(|p| p.id == self.active_profile_id)
            .or_else(|| persistent_profiles.first())
            .map(|p| p.id.clone())
            .unwrap_or_default();

        let snapshot = WorkspaceStore {
            schema_version: 2,
            profiles: persistent_profiles,
            active_profile_id: fallback_active,
        };

        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            harden_private_dir(parent);
        }
        let json = serde_json::to_string_pretty(&snapshot).map_err(|e| e.to_string())?;
        let tmp_name = format!(
            "{}.tmp.{}",
            path.file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("workspace.json"),
            std::process::id()
        );
        let tmp_path = path.with_file_name(tmp_name);
        {
            use std::io::Write;
            let mut opts = fs::OpenOptions::new();
            opts.write(true).create(true).truncate(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut f = opts.open(&tmp_path).map_err(|e| e.to_string())?;
            f.write_all(json.as_bytes()).map_err(|e| e.to_string())?;
            f.sync_all().map_err(|e| e.to_string())?;
        }
        harden_private_file(&tmp_path);
        fs::rename(&tmp_path, path).map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn active_profile(&self) -> Option<&BrowserProfile> {
        self.profiles
            .iter()
            .find(|p| p.id == self.active_profile_id)
            .or_else(|| self.profiles.first())
    }

    pub fn active_profile_mut(&mut self) -> Option<&mut BrowserProfile> {
        let idx = self
            .profiles
            .iter()
            .position(|p| p.id == self.active_profile_id)
            .or(if self.profiles.is_empty() {
                None
            } else {
                Some(0)
            })?;
        Some(&mut self.profiles[idx])
    }

    pub fn create_profile(&mut self, name: &str, is_temporary: bool) -> String {
        let clean = name.trim();
        let display_name = if clean.is_empty() {
            if is_temporary {
                "Ospite (Solo RAM)"
            } else {
                "Nuovo Utente"
            }
        } else {
            clean
        };

        let id = next_id(if is_temporary { "tmp" } else { "prof" });

        let palette = ["#7B8CFF", "#4ADE80", "#F59E0B", "#38BDF8", "#FB7185"];
        let accent = if is_temporary {
            "#F59E0B".to_string()
        } else {
            palette[self.profiles.len() % palette.len()].to_string()
        };

        let profile = BrowserProfile {
            id: id.clone(),
            name: display_name.to_string(),
            is_temporary,
            accent_color: accent,
            workspaces: Vec::new(),
            active_workspace_id: String::new(),
            folders: Vec::new(),
            visited_sites: Vec::new(),
            pinned_shortcuts: Vec::new(),
            stats: ShieldStats::default(),
            avatar_path: None,
            news_interest_scores: std::collections::HashMap::new(),
        };

        self.profiles.push(profile);
        self.active_profile_id = id.clone();
        id
    }

    pub fn switch_profile(&mut self, id: &str) -> bool {
        if self.profiles.iter().any(|p| p.id == id) {
            self.active_profile_id = id.to_string();
            true
        } else {
            false
        }
    }

    pub fn delete_profile(&mut self, id: &str) -> bool {
        let before = self.profiles.len();
        self.profiles.retain(|p| p.id != id);
        if self.profiles.len() == before {
            return false;
        }
        if !self.profiles.iter().any(|p| p.id == self.active_profile_id) {
            self.active_profile_id = self
                .profiles
                .first()
                .map(|p| p.id.clone())
                .unwrap_or_default();
        }
        true
    }

    pub fn create_workspace(&mut self, name: &str) -> String {
        let clean = name.trim();
        let ws_name = if clean.is_empty() {
            "Nuovo Spazio"
        } else {
            clean
        };
        let id = next_id("ws");
        let Some(prof) = self.active_profile_mut() else {
            return String::new();
        };
        prof.workspaces.push(WorkspaceSection {
            id: id.clone(),
            name: ws_name.to_string(),
            icon_name: "folder-symbolic".to_string(),
        });
        prof.active_workspace_id = id.clone();
        id
    }

    pub fn switch_workspace(&mut self, ws_id: &str) -> bool {
        let Some(prof) = self.active_profile_mut() else {
            return false;
        };
        if prof.workspaces.iter().any(|w| w.id == ws_id) {
            prof.active_workspace_id = ws_id.to_string();
            true
        } else {
            false
        }
    }

    pub fn create_folder(&mut self, name: &str) -> String {
        let clean = name.trim();
        let fld_name = if clean.is_empty() {
            "Nuova Cartella"
        } else {
            clean
        };
        let id = next_id("fld");
        let Some(prof) = self.active_profile_mut() else {
            return String::new();
        };
        prof.folders.push(BookmarkFolder {
            id: id.clone(),
            name: fld_name.to_string(),
            collapsed: false,
            bookmarks: Vec::new(),
        });
        id
    }

    pub fn toggle_folder_collapsed(&mut self, folder_id: &str) {
        let Some(prof) = self.active_profile_mut() else {
            return;
        };
        if let Some(fld) = prof.folders.iter_mut().find(|f| f.id == folder_id) {
            fld.collapsed = !fld.collapsed;
        }
    }

    pub fn add_bookmark(&mut self, folder_id: Option<&str>, title: &str, url: &str) -> String {
        let id = next_id("bm");
        let clean_title = title.trim();
        let clean_url = url.trim();
        let item = BookmarkItem {
            id: id.clone(),
            title: if clean_title.is_empty() {
                clean_url.to_string()
            } else {
                clean_title.to_string()
            },
            url: clean_url.to_string(),
        };
        let Some(prof) = self.active_profile_mut() else {
            return String::new();
        };
        if prof.folders.is_empty() {
            prof.folders.push(BookmarkFolder {
                id: next_id("fld"),
                name: "Preferiti".to_string(),
                collapsed: false,
                bookmarks: vec![item],
            });
            return id;
        }
        if let Some(fid) = folder_id {
            if let Some(fld) = prof.folders.iter_mut().find(|f| f.id == fid) {
                fld.bookmarks.push(item);
                return id;
            }
        }
        prof.folders[0].bookmarks.push(item);
        id
    }

    pub fn update_bookmark(
        &mut self,
        folder_id: &str,
        bookmark_id: &str,
        new_title: &str,
        new_url: &str,
    ) -> bool {
        let clean_url = new_url.trim();
        if clean_url.is_empty() {
            return false;
        }
        let clean_title = new_title.trim();
        let Some(prof) = self.active_profile_mut() else {
            return false;
        };
        if let Some(fld) = prof.folders.iter_mut().find(|f| f.id == folder_id) {
            if let Some(bm) = fld.bookmarks.iter_mut().find(|b| b.id == bookmark_id) {
                bm.title = if clean_title.is_empty() {
                    clean_url.to_string()
                } else {
                    clean_title.to_string()
                };
                bm.url = clean_url.to_string();
                return true;
            }
        }
        false
    }

    pub fn remove_bookmark(&mut self, folder_id: &str, bookmark_id: &str) -> bool {
        let Some(prof) = self.active_profile_mut() else {
            return false;
        };
        if let Some(fld) = prof.folders.iter_mut().find(|f| f.id == folder_id) {
            let before = fld.bookmarks.len();
            fld.bookmarks.retain(|b| b.id != bookmark_id);
            return fld.bookmarks.len() != before;
        }
        false
    }

    pub fn add_shortcut(&mut self, title: &str, raw_url: &str) -> String {
        let trimmed_url = raw_url.trim();
        if trimmed_url.is_empty() {
            return String::new();
        }
        let normalized_url = if trimmed_url.starts_with("http://")
            || trimmed_url.starts_with("https://")
            || trimmed_url.starts_with("panda://")
        {
            trimmed_url.to_string()
        } else {
            format!("https://{}", trimmed_url)
        };
        let clean_title = title.trim();
        let display_title = if clean_title.is_empty() {
            normalized_url
                .trim_start_matches("https://")
                .trim_start_matches("http://")
                .trim_start_matches("www.")
                .split('/')
                .next()
                .unwrap_or(&normalized_url)
                .to_string()
        } else {
            clean_title.to_string()
        };
        let id = next_id("sc");
        let Some(prof) = self.active_profile_mut() else {
            return String::new();
        };
        prof.pinned_shortcuts.retain(|s| s.url != normalized_url);
        prof.pinned_shortcuts.push(BookmarkItem {
            id: id.clone(),
            title: display_title,
            url: normalized_url,
        });
        if prof.pinned_shortcuts.len() > 24 {
            prof.pinned_shortcuts.remove(0);
        }
        id
    }

    pub fn reorder_shortcut(&mut self, from_idx: usize, to_idx: usize) -> bool {
        let Some(prof) = self.active_profile_mut() else {
            return false;
        };
        if from_idx >= prof.pinned_shortcuts.len()
            || to_idx >= prof.pinned_shortcuts.len()
            || from_idx == to_idx
        {
            return false;
        }
        let item = prof.pinned_shortcuts.remove(from_idx);
        prof.pinned_shortcuts.insert(to_idx, item);
        true
    }

    /// Imports bookmarks into a dedicated folder (e.g. `"Importati da Chrome"`), deduplicating by URL.
    pub fn import_bookmarks_dedup(
        &mut self,
        folder_name: &str,
        items: &[(String, String)],
    ) -> usize {
        if items.is_empty() {
            return 0;
        }
        let folder_id = self
            .active_profile()
            .and_then(|p| {
                p.folders
                    .iter()
                    .find(|f| f.name.eq_ignore_ascii_case(folder_name.trim()))
                    .map(|f| f.id.clone())
            })
            .unwrap_or_else(|| self.create_folder(folder_name));
        let Some(prof) = self.active_profile_mut() else {
            return 0;
        };
        let mut existing: std::collections::HashSet<String> = prof
            .folders
            .iter()
            .flat_map(|f| f.bookmarks.iter().map(|b| b.url.clone()))
            .collect();
        let Some(folder) = prof.folders.iter_mut().find(|f| f.id == folder_id) else {
            return 0;
        };
        let mut added = 0usize;
        for (title, url) in items {
            let clean_url = url.trim();
            if !(clean_url.starts_with("http://") || clean_url.starts_with("https://")) {
                continue;
            }
            if existing.insert(clean_url.to_string()) {
                folder.bookmarks.push(BookmarkItem {
                    id: next_id("bm"),
                    title: if title.trim().is_empty() {
                        clean_url.to_string()
                    } else {
                        title.trim().to_string()
                    },
                    url: clean_url.to_string(),
                });
                added += 1;
            }
        }
        added
    }

    /// Imports history origins deduplicating by `(origin, last_visited_unix)`.
    pub fn import_history_dedup(&mut self, items: &[(String, u64)]) -> usize {
        let Some(prof) = self.active_profile_mut() else {
            return 0;
        };
        let mut added = 0usize;
        for (raw_url, ts) in items {
            let trimmed = raw_url.trim();
            let Some((scheme, rest)) = trimmed
                .strip_prefix("https://")
                .map(|r| ("https", r))
                .or_else(|| trimmed.strip_prefix("http://").map(|r| ("http", r)))
            else {
                continue;
            };
            let authority = rest.split(['/', '?', '#']).next().unwrap_or("").trim();
            if authority.is_empty() {
                continue;
            }
            let origin = format!("{}://{}", scheme, authority.to_ascii_lowercase());
            if let Some(existing) = prof.visited_sites.iter_mut().find(|v| v.origin == origin) {
                if *ts > existing.last_visited_unix {
                    existing.last_visited_unix = *ts;
                }
            } else {
                prof.visited_sites.push(VisitedSite {
                    origin,
                    visit_count: 1,
                    last_visited_unix: *ts,
                });
                added += 1;
            }
        }
        prof.visited_sites
            .sort_by_key(|a| std::cmp::Reverse(a.last_visited_unix));
        if prof.visited_sites.len() > 250 {
            prof.visited_sites.truncate(250);
        }
        added
    }

    /// Fills empty shortcut slots up to `max_slots` (capped at 24) without overwriting user pins.
    pub fn fill_empty_shortcuts(&mut self, sites: &[(String, String)], max_slots: usize) -> usize {
        let cap = max_slots.min(24);
        let Some(prof) = self.active_profile_mut() else {
            return 0;
        };
        let mut existing: std::collections::HashSet<String> = prof
            .pinned_shortcuts
            .iter()
            .map(|s| s.url.clone())
            .collect();
        let mut added = 0usize;
        for (title, url) in sites {
            if prof.pinned_shortcuts.len() >= cap {
                break;
            }
            let clean_url = url.trim();
            if !(clean_url.starts_with("http://") || clean_url.starts_with("https://")) {
                continue;
            }
            if existing.insert(clean_url.to_string()) {
                prof.pinned_shortcuts.push(BookmarkItem {
                    id: next_id("sc"),
                    title: if title.trim().is_empty() {
                        clean_url.to_string()
                    } else {
                        title.trim().to_string()
                    },
                    url: clean_url.to_string(),
                });
                added += 1;
            }
        }
        added
    }

    pub fn remove_shortcut(&mut self, shortcut_id: &str) -> bool {
        let Some(prof) = self.active_profile_mut() else {
            return false;
        };
        let before = prof.pinned_shortcuts.len();
        prof.pinned_shortcuts.retain(|s| s.id != shortcut_id);
        prof.pinned_shortcuts.len() != before
    }

    pub fn record_shield_savings(&mut self, blocked: u64, bytes: u64, secs: u64) {
        let Some(prof) = self.active_profile_mut() else {
            return;
        };
        prof.stats.ads_trackers_blocked = prof.stats.ads_trackers_blocked.saturating_add(blocked);
        prof.stats.bandwidth_saved_bytes = prof.stats.bandwidth_saved_bytes.saturating_add(bytes);
        prof.stats.time_saved_secs = prof.stats.time_saved_secs.saturating_add(secs);
    }

    pub fn record_site_visit(&mut self, url: &str) {
        let trimmed = url.trim();
        let (scheme, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
            ("https", r)
        } else if let Some(r) = trimmed.strip_prefix("http://") {
            ("http", r)
        } else {
            return;
        };
        let authority = rest.split(['/', '?', '#']).next().unwrap_or("").trim();
        if authority.is_empty() {
            return;
        }
        let origin = format!("{}://{}", scheme, authority.to_lowercase());
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);

        let Some(prof) = self.active_profile_mut() else {
            return;
        };
        let next_count =
            if let Some(pos) = prof.visited_sites.iter().position(|s| s.origin == origin) {
                prof.visited_sites.remove(pos).visit_count.saturating_add(1)
            } else {
                1
            };
        prof.visited_sites.insert(
            0,
            VisitedSite {
                origin,
                visit_count: next_count,
                last_visited_unix: now_unix,
            },
        );
        prof.visited_sites
            .sort_by_key(|a| std::cmp::Reverse(a.last_visited_unix));
        if prof.visited_sites.len() > 100 {
            prof.visited_sites.truncate(100);
        }
    }
}
