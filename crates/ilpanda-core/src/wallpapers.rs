// SPDX-License-Identifier: GPL-3.0-or-later
//! Dynamic free-license New Tab wallpapers with local offline cache and mandatory attribution.

use crate::config::WallpaperRotation;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_WALLPAPER_BYTES: u64 = 8 * 1024 * 1024;
const MAX_CACHED_WALLPAPERS: usize = 10;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WallpaperAttribution {
    pub local_path: String,
    pub author_name: String,
    pub source_site: String,
    pub source_url: String,
    pub license: String,
    pub remote_url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct WallpaperCacheIndex {
    entries: Vec<WallpaperAttribution>,
}

const FREE_CATALOG: &[(&str, &str, &str, &str, &str)] = &[
    (
        "https://images.unsplash.com/photo-1511497584788-876760111969?auto=format&fit=crop&w=1920&q=82",
        "Sergei Akulich",
        "Unsplash",
        "https://unsplash.com/photos/green-pine-trees-covered-with-fog-5sR8j2T2-oI",
        "Unsplash Free License",
    ),
    (
        "https://images.unsplash.com/photo-1448375240586-882707db888b?auto=format&fit=crop&w=1920&q=82",
        "Sebastian Unrau",
        "Unsplash",
        "https://unsplash.com/photos/trees-on-forest-with-sun-rays-sp-p7uuT0tw",
        "Unsplash Free License",
    ),
    (
        "https://images.unsplash.com/photo-1470071459604-3b5ec3a7fe05?auto=format&fit=crop&w=1920&q=82",
        "Lukasz Szmigiel",
        "Unsplash",
        "https://unsplash.com/photos/foggy-mountain-summit-1vB2-M_4h9A",
        "Unsplash Free License",
    ),
    (
        "https://images.unsplash.com/photo-1506744038136-46273834b3fb?auto=format&fit=crop&w=1920&q=82",
        "Bailey Zindel",
        "Unsplash",
        "https://unsplash.com/photos/body-of-water-surrounded-by-trees-NRQV-hBF10M",
        "Unsplash Free License",
    ),
    (
        "https://images.unsplash.com/photo-1464822759023-fed622ff2c3b?auto=format&fit=crop&w=1920&q=82",
        "Kalen Emsley",
        "Unsplash",
        "https://unsplash.com/photos/green-mountain-across-body-of-water-Bkci_8qcdvQ",
        "Unsplash Free License",
    ),
    (
        "https://images.unsplash.com/photo-1501854140801-50d01698950b?auto=format&fit=crop&w=1920&q=82",
        "Qingbao Meng",
        "Unsplash",
        "https://unsplash.com/photos/birds-eye-view-photography-of-green-mountains-01_igFr7hd4",
        "Unsplash Free License",
    ),
    (
        "https://images.unsplash.com/photo-1441974231531-c6227db76b6e?auto=format&fit=crop&w=1920&q=82",
        "Filip Zrnzevic",
        "Unsplash",
        "https://unsplash.com/photos/landscape-photo-of-forest-during-daytime-QsWG0kjPQRY",
        "Unsplash Free License",
    ),
    (
        "https://images.unsplash.com/photo-1519681393784-d120267933ba?auto=format&fit=crop&w=1920&q=82",
        "Benjamin Voros",
        "Unsplash",
        "https://unsplash.com/photos/snow-mountain-under-stars-phIFdC6lA4E",
        "Unsplash Free License",
    ),
    (
        "https://images.unsplash.com/photo-1472214103451-9374bd1c798e?auto=format&fit=crop&w=1920&q=82",
        "Robert Lukeman",
        "Unsplash",
        "https://unsplash.com/photos/_RBcxo9AU-U",
        "Unsplash Free License",
    ),
    (
        "https://images.unsplash.com/photo-1433086966358-54859d0ed716?auto=format&fit=crop&w=1920&q=82",
        "Blake Verdoorn",
        "Unsplash",
        "https://unsplash.com/photos/concrete-bridge-and-waterfalls-cssvEZacHvQ",
        "Unsplash Free License",
    ),
    (
        "https://images.unsplash.com/photo-1500534314209-a25ddb2bd429?auto=format&fit=crop&w=1920&q=82",
        "Paul Gilmore",
        "Unsplash",
        "https://unsplash.com/photos/aerial-view-of-mountain-range-during-golden-hour-Q7wDdMGCBFg",
        "Unsplash Free License",
    ),
    (
        "https://images.unsplash.com/photo-1469474968028-56623f02e42e?auto=format&fit=crop&w=1920&q=82",
        "David Marcu",
        "Unsplash",
        "https://unsplash.com/photos/landscape-photography-of-mountains-hit-by-sun-rays-78A265wPiO4",
        "Unsplash Free License",
    ),
];

/// Verifies supported raster image magic bytes (`image/jpeg`, `image/png`, `image/webp`).
pub fn detect_safe_image_mime(bytes: &[u8]) -> Option<&'static str> {
    if bytes.len() >= 3 && bytes[0] == 0xFF && bytes[1] == 0xD8 && bytes[2] == 0xFF {
        Some("image/jpeg")
    } else if bytes.len() >= 8 && &bytes[..8] == b"\x89PNG\r\n\x1a\n" {
        Some("image/png")
    } else if bytes.len() >= 12 && &bytes[..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        Some("image/webp")
    } else {
        None
    }
}

fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

#[derive(Clone)]
pub struct WallpaperManager {
    cache_dir: PathBuf,
}

impl WallpaperManager {
    pub fn new(cache_dir: PathBuf) -> Self {
        Self { cache_dir }
    }

    pub fn cache_dir(&self) -> &Path {
        &self.cache_dir
    }

    fn index_path(&self) -> PathBuf {
        self.cache_dir.join("metadata.json")
    }

    fn load_index(&self) -> WallpaperCacheIndex {
        let p = self.index_path();
        if let Ok(raw) = fs::read_to_string(&p) {
            if let Ok(idx) = serde_json::from_str::<WallpaperCacheIndex>(&raw) {
                return idx;
            }
        }
        WallpaperCacheIndex::default()
    }

    fn save_index(&self, idx: &WallpaperCacheIndex) {
        let _ = fs::create_dir_all(&self.cache_dir);
        let tmp = self.cache_dir.join("metadata.json.tmp");
        if let Ok(bytes) = serde_json::to_vec_pretty(idx) {
            if fs::write(&tmp, bytes).is_ok() {
                let _ = fs::rename(&tmp, self.index_path());
            }
        }
    }

    pub fn catalog_len() -> usize {
        FREE_CATALOG.len()
    }

    fn slot_for_rotation(rotation: &WallpaperRotation, tab_nonce: u64, len: usize) -> usize {
        if len == 0 {
            return 0;
        }
        let unix_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let seed = match rotation {
            WallpaperRotation::EveryNewTab => tab_nonce.wrapping_add(unix_secs / 5),
            WallpaperRotation::Daily => unix_secs / 86_400,
            WallpaperRotation::Weekly => unix_secs / (86_400 * 7),
            WallpaperRotation::Static => 0,
        };
        let mixed = seed
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407)
            >> 32;
        (mixed as usize) % len
    }

    pub fn select_for_rotation(
        &self,
        rotation: &WallpaperRotation,
        tab_nonce: u64,
    ) -> WallpaperAttribution {
        let cached: Vec<WallpaperAttribution> = self
            .load_index()
            .entries
            .into_iter()
            .filter(|e| !e.local_path.is_empty() && Path::new(&e.local_path).is_file())
            .collect();
        if !cached.is_empty() {
            let idx = Self::slot_for_rotation(rotation, tab_nonce, cached.len());
            return cached[idx].clone();
        }
        let idx = Self::slot_for_rotation(rotation, tab_nonce, FREE_CATALOG.len());
        let (remote_url, author_name, source_site, source_url, license) = FREE_CATALOG[idx];
        WallpaperAttribution {
            local_path: String::new(),
            author_name: author_name.to_string(),
            source_site: source_site.to_string(),
            source_url: source_url.to_string(),
            license: license.to_string(),
            remote_url: remote_url.to_string(),
        }
    }

    /// Downloads a free-license wallpaper over HTTPS, validates magic bytes,
    /// stores it atomically in the local offline cache, and trims old files (max 10).
    pub fn refresh_local_cache_entry(&self, attr: &WallpaperAttribution) -> Option<PathBuf> {
        if !attr.remote_url.starts_with("https://") {
            return None;
        }
        fs::create_dir_all(&self.cache_dir).ok()?;
        let out = Command::new("curl")
            .args([
                "-fsSL",
                "--proto",
                "=https",
                "--proto-redir",
                "=https",
                "--max-redirs",
                "3",
                "--connect-timeout",
                "10",
                "--max-time",
                "25",
                "--max-filesize",
                &MAX_WALLPAPER_BYTES.to_string(),
                "--",
                &attr.remote_url,
            ])
            .output()
            .ok()?;
        if !out.status.success() || out.stdout.is_empty() {
            return None;
        }
        let mime = detect_safe_image_mime(&out.stdout)?;
        let ext = match mime {
            "image/png" => "png",
            "image/webp" => "webp",
            _ => "jpg",
        };
        let key_hash = {
            let mut h: u64 = 1469598103934665603;
            for b in attr.remote_url.bytes() {
                h ^= b as u64;
                h = h.wrapping_mul(1099511628211);
            }
            format!("{:016x}", h)
        };
        let final_path = self.cache_dir.join(format!("wp_{}.{}", key_hash, ext));
        let tmp_path = self.cache_dir.join(format!("wp_{}.{}.tmp", key_hash, ext));
        fs::write(&tmp_path, &out.stdout).ok()?;
        fs::rename(&tmp_path, &final_path).ok()?;

        let mut idx = self.load_index();
        idx.entries.retain(|e| e.remote_url != attr.remote_url);
        let mut stored = attr.clone();
        stored.local_path = final_path.to_string_lossy().to_string();
        idx.entries.push(stored);
        while idx.entries.len() > MAX_CACHED_WALLPAPERS {
            let old = idx.entries.remove(0);
            if !old.local_path.is_empty() {
                let _ = fs::remove_file(old.local_path);
            }
        }
        self.save_index(&idx);
        Some(final_path)
    }

    /// Converts a cached local wallpaper file inside `self.cache_dir` into a safe `data:` URI.
    pub fn to_css_background_url_checked(&self, attr: &WallpaperAttribution) -> Option<String> {
        if attr.local_path.is_empty() {
            return None;
        }
        let canon_dir = fs::canonicalize(&self.cache_dir).ok()?;
        let canon_file = fs::canonicalize(&attr.local_path).ok()?;
        if !canon_file.starts_with(&canon_dir) {
            return None;
        }
        Self::read_safe_wallpaper_data_uri(&canon_file)
    }

    /// Converts a cached local wallpaper file into a safe `data:` URI for offline `panda://newtab`.
    pub fn to_css_background_url(attr: &WallpaperAttribution) -> Option<String> {
        if attr.local_path.is_empty() {
            return None;
        }
        let p = Path::new(&attr.local_path);
        if p.components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return None;
        }
        let sym_meta = fs::symlink_metadata(p).ok()?;
        if sym_meta.file_type().is_symlink() || !sym_meta.is_file() {
            return None;
        }
        Self::read_safe_wallpaper_data_uri(p)
    }

    fn read_safe_wallpaper_data_uri(p: &Path) -> Option<String> {
        let meta = fs::metadata(p).ok()?;
        if !meta.is_file() || meta.len() == 0 || meta.len() > MAX_WALLPAPER_BYTES {
            return None;
        }
        let bytes = fs::read(p).ok()?;
        let mime = detect_safe_image_mime(&bytes)?;
        Some(format!("data:{};base64,{}", mime, encode_base64(&bytes)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wallpaper_magic_byte_validation() {
        assert_eq!(
            detect_safe_image_mime(&[0xFF, 0xD8, 0xFF, 0xE0]),
            Some("image/jpeg")
        );
        assert_eq!(
            detect_safe_image_mime(b"\x89PNG\r\n\x1a\nxxxx"),
            Some("image/png")
        );
        assert_eq!(
            detect_safe_image_mime(b"RIFF\x00\x00\x00\x00WEBP"),
            Some("image/webp")
        );
        assert_eq!(detect_safe_image_mime(b"<svg onload=alert(1)>"), None);
    }

    #[test]
    fn wallpaper_offline_cache_and_attribution() {
        let tmp = tempfile::tempdir().unwrap();
        let mgr = WallpaperManager::new(tmp.path().to_path_buf());
        let img_path = tmp.path().join("sample.png");
        let fake_png = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR";
        fs::write(&img_path, fake_png).unwrap();
        let idx = WallpaperCacheIndex {
            entries: vec![WallpaperAttribution {
                local_path: img_path.to_string_lossy().to_string(),
                author_name: "Test Author".into(),
                source_site: "Wikimedia Commons".into(),
                source_url: "https://commons.wikimedia.org/wiki/Main_Page".into(),
                license: "CC0".into(),
                remote_url: "https://example.org/sample.png".into(),
            }],
        };
        mgr.save_index(&idx);

        let selected = mgr.select_for_rotation(&WallpaperRotation::Daily, 1);
        assert_eq!(selected.author_name, "Test Author");
        assert_eq!(
            selected.source_url,
            "https://commons.wikimedia.org/wiki/Main_Page"
        );
        let data_url = WallpaperManager::to_css_background_url(&selected).unwrap();
        assert!(data_url.starts_with("data:image/png;base64,"));
    }

    #[test]
    fn wallpaper_rotation_static_is_deterministic() {
        let tmp = tempfile::tempdir().unwrap();
        let mgr = WallpaperManager::new(tmp.path().to_path_buf());
        let a = mgr.select_for_rotation(&WallpaperRotation::Static, 1);
        let b = mgr.select_for_rotation(&WallpaperRotation::Static, 999);
        assert_eq!(a.remote_url, b.remote_url);
        assert!(a.source_url.starts_with("https://"));
    }
}
