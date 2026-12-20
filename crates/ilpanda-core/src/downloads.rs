//! IlPanda Native Multi-Connection HTTP & Torrent/Magnet Download Engine
//!
//! Pure-Rust RFC 3174 SHA-1, Bencode `.torrent` parser, Magnet URI parser,
//! parallel HTTP byte-range downloader, and BitTorrent peer/tracker coordinator.
//!
//! Copyright (C) 2026 d4ruerk <https://github.com/d4ruerk/IlPanda>
//! Licensed under the GNU General Public License v3.0.

use serde::{Deserialize, Serialize};
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

static DL_SEQ: AtomicU64 = AtomicU64::new(1);

fn next_dl_id() -> String {
    let seq = DL_SEQ.fetch_add(1, Ordering::Relaxed);
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    format!("dl-{}-{}", ts, seq)
}

/// Pure-Rust RFC 3174 SHA-1 digest (used for BitTorrent v1 info_hash & peer handshakes).
pub fn sha1_digest(data: &[u8]) -> [u8; 20] {
    let mut h0: u32 = 0x67452301;
    let mut h1: u32 = 0xEFCDAB89;
    let mut h2: u32 = 0x98BADCFE;
    let mut h3: u32 = 0x10325476;
    let mut h4: u32 = 0xC3D2E1F0;

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 80];
        for (i, word) in chunk.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*word);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }

        let (mut a, mut b, mut c, mut d, mut e) = (h0, h1, h2, h3, h4);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDCu32),
                _ => (b ^ c ^ d, 0xCA62C1D6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }

    let mut out = [0u8; 20];
    out[0..4].copy_from_slice(&h0.to_be_bytes());
    out[4..8].copy_from_slice(&h1.to_be_bytes());
    out[8..12].copy_from_slice(&h2.to_be_bytes());
    out[12..16].copy_from_slice(&h3.to_be_bytes());
    out[16..20].copy_from_slice(&h4.to_be_bytes());
    out
}

fn to_hex_lower(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

fn from_hex_20(hex: &str) -> Option<[u8; 20]> {
    if hex.len() != 40 || !hex.is_ascii() {
        return None;
    }
    let mut out = [0u8; 20];
    for i in 0..20 {
        out[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

fn decode_base32_to_20(s: &str) -> Option<[u8; 20]> {
    let cleaned = s.trim().trim_end_matches('=').to_ascii_uppercase();
    if cleaned.len() != 32 {
        return None;
    }
    let mut out = [0u8; 20];
    let mut buffer: u32 = 0;
    let mut bits_left: u8 = 0;
    let mut idx = 0;
    for ch in cleaned.bytes() {
        let val = match ch {
            b'A'..=b'Z' => (ch - b'A') as u32,
            b'2'..=b'7' => (ch - b'2' + 26) as u32,
            _ => return None,
        };
        buffer = (buffer << 5) | val;
        bits_left += 5;
        if bits_left >= 8 {
            bits_left -= 8;
            if idx < 20 {
                out[idx] = ((buffer >> bits_left) & 0xFF) as u8;
                idx += 1;
            }
        }
    }
    if idx == 20 {
        Some(out)
    } else {
        None
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct TorrentMeta {
    pub name: String,
    pub info_hash_hex: String,
    pub info_hash_raw: [u8; 20],
    pub trackers: Vec<String>,
    pub total_length: u64,
}

#[derive(Debug)]
enum BVal<'a> {
    Int(i64),
    Bytes(&'a [u8]),
    List(Vec<(usize, usize, BVal<'a>)>),
    Dict(Vec<(&'a [u8], usize, usize, BVal<'a>)>),
}

const MAX_BENCODE_DEPTH: usize = 64;
const MAX_BENCODE_ITEMS: usize = 50_000;
const MAX_ACTIVE_DOWNLOADS: usize = 8;
const MAX_LOCAL_TORRENT_BYTES: u64 = 10 * 1024 * 1024;
static ACTIVE_DOWNLOAD_COUNT: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

fn parse_bencode_at(data: &[u8], pos: usize) -> Result<(BVal<'_>, usize), String> {
    let mut total_items = 0usize;
    parse_bencode_at_depth(data, pos, 0, &mut total_items)
}

fn parse_bencode_at_depth<'a>(
    data: &'a [u8],
    pos: usize,
    depth: usize,
    total_items: &mut usize,
) -> Result<(BVal<'a>, usize), String> {
    *total_items = total_items.saturating_add(1);
    if *total_items > MAX_BENCODE_ITEMS {
        return Err("Global bencode item limit exceeded".into());
    }
    if depth > MAX_BENCODE_DEPTH {
        return Err("Maximum bencode nesting depth exceeded".into());
    }
    if pos >= data.len() {
        return Err("Unexpected EOF in bencode".into());
    }
    match data[pos] {
        b'i' => {
            let end = data[pos + 1..]
                .iter()
                .position(|&b| b == b'e')
                .map(|rel| pos + 1 + rel)
                .ok_or_else(|| "Unterminated bencode int".to_string())?;
            let num_str = std::str::from_utf8(&data[pos + 1..end]).map_err(|e| e.to_string())?;
            let num = num_str.parse::<i64>().map_err(|e| e.to_string())?;
            Ok((BVal::Int(num), end + 1))
        }
        b'0'..=b'9' => {
            let colon = data[pos..]
                .iter()
                .position(|&b| b == b':')
                .map(|rel| pos + rel)
                .ok_or_else(|| "Missing colon in bencode string".to_string())?;
            let len_str = std::str::from_utf8(&data[pos..colon]).map_err(|e| e.to_string())?;
            let len = len_str.parse::<usize>().map_err(|e| e.to_string())?;
            let start = colon + 1;
            let end = start
                .checked_add(len)
                .ok_or_else(|| "Bencode overflow".to_string())?;
            if end > data.len() {
                return Err("Bencode byte string out of bounds".into());
            }
            Ok((BVal::Bytes(&data[start..end]), end))
        }
        b'l' => {
            let mut cur = pos + 1;
            let mut items = Vec::new();
            while cur < data.len() && data[cur] != b'e' {
                if items.len() >= MAX_BENCODE_ITEMS {
                    return Err("Bencode list exceeds item limit".into());
                }
                let item_start = cur;
                let (val, next) = parse_bencode_at_depth(data, cur, depth + 1, total_items)?;
                items.push((item_start, next, val));
                cur = next;
            }
            if cur >= data.len() {
                return Err("Unterminated bencode list".into());
            }
            Ok((BVal::List(items), cur + 1))
        }
        b'd' => {
            let mut cur = pos + 1;
            let mut entries = Vec::new();
            while cur < data.len() && data[cur] != b'e' {
                if entries.len() >= MAX_BENCODE_ITEMS {
                    return Err("Bencode dict exceeds item limit".into());
                }
                let (k_val, after_key) = parse_bencode_at_depth(data, cur, depth + 1, total_items)?;
                let key_bytes = match k_val {
                    BVal::Bytes(b) => b,
                    _ => return Err("Bencode dict key must be bytes".into()),
                };
                let val_start = after_key;
                let (v_val, next) =
                    parse_bencode_at_depth(data, val_start, depth + 1, total_items)?;
                entries.push((key_bytes, val_start, next, v_val));
                cur = next;
            }
            if cur >= data.len() {
                return Err("Unterminated bencode dict".into());
            }
            Ok((BVal::Dict(entries), cur + 1))
        }
        other => Err(format!("Unexpected bencode token byte: {}", other)),
    }
}

/// Parses a `.torrent` file buffer and computes its SHA-1 `info_hash`.
pub fn parse_torrent_bytes(data: &[u8]) -> Result<TorrentMeta, String> {
    let (root, _) = parse_bencode_at(data, 0)?;
    let entries = match root {
        BVal::Dict(d) => d,
        _ => return Err("Torrent root must be a bencode dictionary".into()),
    };

    let mut trackers: Vec<String> = Vec::new();
    let mut info_slice: Option<(&[u8], &BVal<'_>)> = None;

    for (k, v_start, v_end, ref v) in &entries {
        if *k == b"announce" {
            if let BVal::Bytes(b) = v {
                if let Ok(s) = std::str::from_utf8(b) {
                    if !trackers.contains(&s.to_string()) {
                        trackers.push(s.to_string());
                    }
                }
            }
        } else if *k == b"announce-list" {
            if let BVal::List(tiers) = v {
                for (_, _, tier) in tiers {
                    if let BVal::List(urls) = tier {
                        for (_, _, u) in urls {
                            if let BVal::Bytes(b) = u {
                                if let Ok(s) = std::str::from_utf8(b) {
                                    let st = s.to_string();
                                    if !trackers.contains(&st) {
                                        trackers.push(st);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        } else if *k == b"info" {
            info_slice = Some((&data[*v_start..*v_end], v));
        }
    }

    let (raw_info, info_val) =
        info_slice.ok_or_else(|| "Missing `info` dict in torrent".to_string())?;
    let info_hash_raw = sha1_digest(raw_info);
    let info_hash_hex = to_hex_lower(&info_hash_raw);

    let mut name = format!("torrent-{}", &info_hash_hex[..8]);
    let mut total_length: u64 = 0;

    if let BVal::Dict(info_entries) = info_val {
        let mut single_len: Option<u64> = None;
        let mut multi_len: u64 = 0;
        for (ik, _, _, ref iv) in info_entries {
            if *ik == b"name" {
                if let BVal::Bytes(b) = iv {
                    if let Ok(s) = std::str::from_utf8(b) {
                        if !s.trim().is_empty() {
                            name = s.trim().to_string();
                        }
                    }
                }
            } else if *ik == b"length" {
                if let BVal::Int(n) = iv {
                    if *n > 0 {
                        single_len = Some(*n as u64);
                    }
                }
            } else if *ik == b"files" {
                if let BVal::List(files) = iv {
                    for (_, _, fentry) in files {
                        if let BVal::Dict(fd) = fentry {
                            for (fk, _, _, ref fv) in fd {
                                if *fk == b"length" {
                                    if let BVal::Int(n) = fv {
                                        if *n > 0 {
                                            multi_len = multi_len.saturating_add(*n as u64);
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        total_length = single_len.unwrap_or(multi_len);
    }

    Ok(TorrentMeta {
        name,
        info_hash_hex,
        info_hash_raw,
        trackers,
        total_length,
    })
}

/// Parses a BitTorrent `magnet:?xt=urn:btih:...` URI (40-char hex or 32-char Base32).
pub fn parse_magnet_uri(uri: &str) -> Result<TorrentMeta, String> {
    let trimmed = uri.trim();
    let query = trimmed
        .strip_prefix("magnet:?")
        .ok_or_else(|| "Not a magnet:? URI".to_string())?;

    let mut info_hash_raw: Option<[u8; 20]> = None;
    let mut name: Option<String> = None;
    let mut trackers: Vec<String> = Vec::new();
    let mut tracker_seen = std::collections::HashSet::new();
    const MAX_TRACKERS: usize = 32;

    for (k, v) in url::form_urlencoded::parse(query.as_bytes()) {
        match k.as_ref() {
            "xt" => {
                if let Some(hash_part) = v.strip_prefix("urn:btih:") {
                    info_hash_raw =
                        from_hex_20(hash_part).or_else(|| decode_base32_to_20(hash_part));
                }
            }
            "dn" => {
                let clean = v.trim();
                if !clean.is_empty() {
                    name = Some(clean.to_string());
                }
            }
            "tr" => {
                let tr = v.trim().to_string();
                if trackers.len() < MAX_TRACKERS
                    && !tr.is_empty()
                    && tracker_seen.insert(tr.clone())
                {
                    trackers.push(tr);
                }
            }
            _ => {}
        }
    }

    let raw =
        info_hash_raw.ok_or_else(|| "Missing or invalid xt=urn:btih in magnet URI".to_string())?;
    let hex = to_hex_lower(&raw);
    Ok(TorrentMeta {
        name: name.unwrap_or_else(|| format!("magnet-{}", &hex[..10])),
        info_hash_hex: hex,
        info_hash_raw: raw,
        trackers,
        total_length: 0,
    })
}

/// Splits `total_bytes` into `connections` contiguous inclusive `(start, end)` byte ranges.
pub fn plan_byte_ranges(total_bytes: u64, connections: u8) -> Vec<(u64, u64)> {
    let count = (connections as u64).clamp(1, 16);
    if total_bytes == 0 {
        return Vec::new();
    }
    if total_bytes < count {
        return vec![(0, total_bytes - 1)];
    }
    let chunk = total_bytes / count;
    let mut ranges = Vec::with_capacity(count as usize);
    let mut start = 0;
    for i in 0..count {
        let end = if i == count - 1 {
            total_bytes - 1
        } else {
            start + chunk - 1
        };
        ranges.push((start, end));
        start = end + 1;
    }
    ranges
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
pub enum DownloadCategory {
    Video,
    Music,
    Images,
    #[default]
    Files,
}

impl DownloadCategory {
    pub fn classify(filename: &str, mime: Option<&str>) -> Self {
        if let Some(m) = mime.map(|s| s.trim().to_ascii_lowercase()) {
            if m.starts_with("video/") {
                return Self::Video;
            }
            if m.starts_with("audio/") {
                return Self::Music;
            }
            if m.starts_with("image/") {
                return Self::Images;
            }
        }
        let ext = filename
            .rsplit_once('.')
            .map(|(_, e)| e.trim().to_ascii_lowercase())
            .unwrap_or_default();
        match ext.as_str() {
            "mp4" | "mkv" | "webm" | "avi" | "mov" | "m4v" => Self::Video,
            "mp3" | "flac" | "wav" | "ogg" | "m4a" | "aac" | "opus" => Self::Music,
            "png" | "jpg" | "jpeg" | "webp" | "gif" | "svg" | "avif" | "bmp" => Self::Images,
            _ => Self::Files,
        }
    }

    pub fn resolve_dir(&self, cfg: &crate::config::DownloadsConfig) -> PathBuf {
        let specific = match self {
            Self::Video => &cfg.video_dir,
            Self::Music => &cfg.music_dir,
            Self::Images => &cfg.images_dir,
            Self::Files => &cfg.files_dir,
        };
        let chosen = if !specific.trim().is_empty() {
            specific.trim()
        } else {
            cfg.default_dir.trim()
        };
        PathBuf::from(chosen)
    }

    pub fn label_it(&self) -> &'static str {
        match self {
            Self::Video => "Video",
            Self::Music => "Musica",
            Self::Images => "Immagini",
            Self::Files => "File",
        }
    }
}

/// Computes a deterministic canonical deduplication key from a URL (strips `#fragment`).
pub fn compute_dedup_key(raw_url: &str) -> String {
    let trimmed = raw_url.trim();
    if let Ok(mut parsed) = url::Url::parse(trimmed) {
        parsed.set_fragment(None);
        return parsed.to_string();
    }
    trimmed
        .split('#')
        .next()
        .unwrap_or(trimmed)
        .to_ascii_lowercase()
}

/// Formats explicit downloaded / total / remaining human-readable progress per v1.1.3 §9.2.
pub fn format_bytes_human(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = 1024.0 * 1024.0;
    const GB: f64 = 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if b >= GB {
        format!("{:.2} GB", b / GB)
    } else if b >= MB {
        format!("{:.1} MB", b / MB)
    } else if b >= KB {
        format!("{:.1} KB", b / KB)
    } else {
        format!("{} B", bytes)
    }
}

pub fn format_progress_summary(downloaded_bytes: u64, total_bytes: u64) -> String {
    if total_bytes > 0 {
        let remaining = total_bytes.saturating_sub(downloaded_bytes);
        format!(
            "{} su {} · Mancano {}",
            format_bytes_human(downloaded_bytes),
            format_bytes_human(total_bytes),
            format_bytes_human(remaining)
        )
    } else {
        format!(
            "{} scaricati (dimensione totale non dichiarata dal server)",
            format_bytes_human(downloaded_bytes)
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DownloadStartOutcome {
    Started(String),
    DuplicateActive(String),
    DuplicateCompleted { existing_id: String, path: String },
    PendingApproval(String),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum DownloadKind {
    HttpSegmented {
        connections: u8,
    },
    TorrentMagnet {
        info_hash: String,
        trackers: Vec<String>,
        peers_discovered: usize,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum DownloadStatus {
    PendingApproval,
    Queued,
    Downloading,
    WaitingForNetwork,
    Paused,
    Completed,
    Failed(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DownloadItem {
    pub id: String,
    pub filename: String,
    pub source_url: String,
    pub dest_path: String,
    pub kind: DownloadKind,
    pub status: DownloadStatus,
    pub total_bytes: u64,
    pub downloaded_bytes: u64,
    pub detail_note: String,
    #[serde(default)]
    pub dedup_key: String,
    #[serde(default)]
    pub category: DownloadCategory,
    #[serde(default)]
    pub etag: Option<String>,
    #[serde(default)]
    pub last_modified: Option<String>,
    #[serde(default)]
    pub supports_range: bool,
    #[serde(default)]
    pub sha256_hex: Option<String>,
    #[serde(default)]
    pub mime_type: Option<String>,
}

fn part_path_for(dest: &Path) -> PathBuf {
    let name = dest
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("download.bin");
    dest.with_file_name(format!("{}.ilpanda.part", name))
}

fn meta_path_for(dest: &Path) -> PathBuf {
    let name = dest
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("download.bin");
    dest.with_file_name(format!("{}.ilpanda.meta.json", name))
}

fn write_atomic_file_sync(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_file_name(format!(
        "{}.tmp.{}",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("state"),
        std::process::id()
    ));
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(&tmp)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    drop(f);
    fs::rename(&tmp, path)?;
    Ok(())
}

fn write_sidecar_atomic(item: &DownloadItem) {
    let dest = Path::new(&item.dest_path);
    let meta_path = meta_path_for(dest);
    if let Ok(json) = serde_json::to_vec_pretty(item) {
        let _ = write_atomic_file_sync(&meta_path, &json);
    }
}

fn remove_sidecar(dest: &Path) {
    let _ = fs::remove_file(meta_path_for(dest));
}

fn compute_file_sha256_hex(path: &Path) -> Option<String> {
    use sha2::{Digest, Sha256};
    let mut f = fs::File::open(path).ok()?;
    let len = f.metadata().ok()?.len();
    if len > 512 * 1024 * 1024 {
        return None;
    }
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65_536];
    loop {
        let n = f.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    Some(digest.iter().map(|b| format!("{:02x}", b)).collect())
}

#[derive(Clone, Default)]
pub struct DownloadManager {
    items: Arc<RwLock<Vec<DownloadItem>>>,
    journal_path: Arc<RwLock<Option<PathBuf>>>,
}

impl DownloadManager {
    pub fn new() -> Self {
        Self {
            items: Arc::new(RwLock::new(Vec::new())),
            journal_path: Arc::new(RwLock::new(None)),
        }
    }

    /// Creates a persistent DownloadManager that loads interrupted downloads from
    /// `journal_path` and restores them in `Paused` ("Pronto per la ripresa") state.
    pub fn with_journal(journal_path: PathBuf) -> Self {
        let mgr = Self {
            items: Arc::new(RwLock::new(Vec::new())),
            journal_path: Arc::new(RwLock::new(Some(journal_path.clone()))),
        };
        if let Ok(raw) = fs::read_to_string(&journal_path) {
            if let Ok(mut loaded) = serde_json::from_str::<Vec<DownloadItem>>(&raw) {
                for it in &mut loaded {
                    if matches!(
                        it.status,
                        DownloadStatus::Downloading
                            | DownloadStatus::Queued
                            | DownloadStatus::WaitingForNetwork
                    ) {
                        let p_path = part_path_for(Path::new(&it.dest_path));
                        if let Ok(meta) = fs::metadata(&p_path) {
                            it.downloaded_bytes = meta.len();
                        }
                        it.status = DownloadStatus::Paused;
                        it.detail_note = "Pronto per la ripresa".to_string();
                    }
                }
                *mgr.items.write().unwrap_or_else(|e| e.into_inner()) = loaded;
            }
        }
        mgr
    }

    fn persist_journal(&self) {
        let path_opt = self
            .journal_path
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let Some(path) = path_opt else {
            return;
        };
        let snap = self.list_downloads();
        if let Ok(json) = serde_json::to_vec_pretty(&snap) {
            let _ = write_atomic_file_sync(&path, &json);
        }
    }

    pub fn list_downloads(&self) -> Vec<DownloadItem> {
        self.items.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    pub fn remove_download(&self, id: &str) {
        let removed: Vec<DownloadItem> = {
            let mut guard = self.items.write().unwrap_or_else(|e| e.into_inner());
            let mut rem = Vec::new();
            guard.retain(|d| {
                if d.id == id {
                    rem.push(d.clone());
                    false
                } else {
                    true
                }
            });
            rem
        };
        for it in removed {
            let dest = Path::new(&it.dest_path);
            let _ = fs::remove_file(part_path_for(dest));
            remove_sidecar(dest);
        }
        self.persist_journal();
    }

    pub fn clear_completed(&self) {
        self.items
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|d| {
                matches!(
                    d.status,
                    DownloadStatus::PendingApproval
                        | DownloadStatus::Queued
                        | DownloadStatus::Downloading
                        | DownloadStatus::WaitingForNetwork
                        | DownloadStatus::Paused
                )
            });
        self.persist_journal();
    }

    fn update_item(&self, id: &str, f: impl FnOnce(&mut DownloadItem)) {
        let snapshot = {
            let mut guard = self.items.write().unwrap_or_else(|e| e.into_inner());
            if let Some(item) = guard.iter_mut().find(|d| d.id == id) {
                f(item);
                Some(item.clone())
            } else {
                None
            }
        };
        if let Some(it) = snapshot {
            if matches!(
                it.status,
                DownloadStatus::Downloading
                    | DownloadStatus::WaitingForNetwork
                    | DownloadStatus::Paused
                    | DownloadStatus::PendingApproval
            ) {
                write_sidecar_atomic(&it);
            }
            if matches!(
                it.status,
                DownloadStatus::Completed
                    | DownloadStatus::Failed(_)
                    | DownloadStatus::Paused
                    | DownloadStatus::WaitingForNetwork
                    | DownloadStatus::PendingApproval
            ) {
                self.persist_journal();
            }
        }
    }

    /// Deduplication-aware HTTP download entry point (§8).
    pub fn start_http_download_checked(
        &self,
        raw_url: &str,
        download_dir: &Path,
        connections: u8,
        force_new: bool,
    ) -> DownloadStartOutcome {
        let dedup_key = compute_dedup_key(raw_url);
        if !force_new {
            let guard = self.items.read().unwrap_or_else(|e| e.into_inner());
            if let Some(existing) = guard.iter().find(|d| d.dedup_key == dedup_key) {
                match existing.status {
                    DownloadStatus::PendingApproval => {
                        return DownloadStartOutcome::PendingApproval(existing.id.clone());
                    }
                    DownloadStatus::Queued
                    | DownloadStatus::Downloading
                    | DownloadStatus::WaitingForNetwork
                    | DownloadStatus::Paused => {
                        return DownloadStartOutcome::DuplicateActive(existing.id.clone());
                    }
                    DownloadStatus::Completed => {
                        if Path::new(&existing.dest_path).exists() {
                            return DownloadStartOutcome::DuplicateCompleted {
                                existing_id: existing.id.clone(),
                                path: existing.dest_path.clone(),
                            };
                        }
                    }
                    DownloadStatus::Failed(_) => {}
                }
            }
        }
        let id =
            self.start_http_download_inner(raw_url, download_dir, connections, dedup_key, true);
        DownloadStartOutcome::Started(id)
    }

    /// Adds a `.torrent` or `magnet:` source in mandatory `PendingApproval` state (§10).
    /// Performs ZERO network or P2P connections until `approve_p2p_download` is called.
    pub fn enqueue_p2p_pending(
        &self,
        raw_source: &str,
        download_dir: &Path,
    ) -> Result<DownloadStartOutcome, String> {
        let trimmed = raw_source.trim();
        let dedup_key = compute_dedup_key(trimmed);
        {
            let guard = self.items.read().unwrap_or_else(|e| e.into_inner());
            if let Some(existing) = guard.iter().find(|d| d.dedup_key == dedup_key) {
                return Ok(match existing.status {
                    DownloadStatus::PendingApproval => {
                        DownloadStartOutcome::PendingApproval(existing.id.clone())
                    }
                    _ => DownloadStartOutcome::DuplicateActive(existing.id.clone()),
                });
            }
        }
        let (display_name, info_hash, trackers) = if trimmed.starts_with("magnet:") {
            let meta = parse_magnet_uri(trimmed)?;
            (meta.name, meta.info_hash_hex, meta.trackers)
        } else {
            let guessed = trimmed
                .split(['?', '#'])
                .next()
                .unwrap_or(trimmed)
                .rsplit('/')
                .next()
                .unwrap_or("download.torrent");
            (guessed.to_string(), "pending".to_string(), Vec::new())
        };
        let id = next_dl_id();
        let safe_name = sanitize_filename(&display_name);
        let dest = unique_dest_path(download_dir, &safe_name);
        let item = DownloadItem {
            id: id.clone(),
            filename: safe_name,
            source_url: trimmed.to_string(),
            dest_path: dest.to_string_lossy().to_string(),
            kind: DownloadKind::TorrentMagnet {
                info_hash,
                trackers,
                peers_discovered: 0,
            },
            status: DownloadStatus::PendingApproval,
            total_bytes: 0,
            downloaded_bytes: 0,
            detail_note: "Richiede autorizzazione manuale prima di connettersi ai peer P2P"
                .to_string(),
            dedup_key,
            category: DownloadCategory::Files,
            etag: None,
            last_modified: None,
            supports_range: false,
            sha256_hex: None,
            mime_type: Some("application/x-bittorrent".to_string()),
        };
        self.items
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(0, item);
        self.persist_journal();
        Ok(DownloadStartOutcome::PendingApproval(id))
    }

    /// Explicitly approves and starts a `PendingApproval` Torrent/Magnet entry.
    pub fn approve_p2p_download(&self, id: &str) -> Result<String, String> {
        let (src, dir) = {
            let mut guard = self.items.write().unwrap_or_else(|e| e.into_inner());
            let Some(pos) = guard.iter().position(|d| d.id == id) else {
                return Err("Download P2P non trovato".into());
            };
            if guard[pos].status != DownloadStatus::PendingApproval {
                return Err("L'elemento non è in attesa di approvazione".into());
            }
            let item = guard.remove(pos);
            let dir = Path::new(&item.dest_path)
                .parent()
                .map(Path::to_path_buf)
                .unwrap_or_else(|| PathBuf::from("."));
            (item.source_url, dir)
        };
        self.persist_journal();
        self.start_magnet_or_torrent(&src, &dir)
    }

    /// Resumes a `Paused`, `WaitingForNetwork`, or `Failed` HTTP download from `.ilpanda.part`.
    pub fn resume_download(&self, id: &str) -> Result<(), String> {
        let item = {
            let guard = self.items.read().unwrap_or_else(|e| e.into_inner());
            guard
                .iter()
                .find(|d| d.id == id)
                .cloned()
                .ok_or_else(|| "Download non trovato".to_string())?
        };
        if !matches!(item.kind, DownloadKind::HttpSegmented { .. }) {
            return Err("Usa Autorizza per avviare download P2P".into());
        }
        let dest = PathBuf::from(&item.dest_path);
        let dir = dest
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."));
        let existing_offset = fs::metadata(part_path_for(&dest))
            .map(|m| m.len())
            .unwrap_or(item.downloaded_bytes);
        let mgr = self.clone();
        let id_c = id.to_string();
        let url_s = item.source_url.clone();
        let etag = item.etag.clone();
        let last_mod = item.last_modified.clone();
        self.update_item(&id_c, |it| {
            it.status = DownloadStatus::Downloading;
            it.downloaded_bytes = existing_offset;
            it.detail_note = format!("Ripresa da {}", format_bytes_human(existing_offset));
        });
        std::thread::spawn(move || {
            mgr.run_resumable_single_stream(
                &id_c,
                &url_s,
                &dir,
                &dest,
                existing_offset,
                etag.as_deref(),
                last_mod.as_deref(),
                true,
            );
        });
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn run_resumable_single_stream(
        &self,
        id_c: &str,
        url_s: &str,
        dir_p: &Path,
        dest: &Path,
        mut offset: u64,
        etag: Option<&str>,
        last_mod: Option<&str>,
        auto_resume: bool,
    ) {
        let (valid_url_parsed, pinned_addr) = match validate_public_http_url_pinned(url_s) {
            Ok(pair) => pair,
            Err(msg) => {
                self.update_item(id_c, |it| {
                    it.status = DownloadStatus::Failed(msg.clone());
                    it.detail_note = msg;
                });
                return;
            }
        };
        let valid_url = valid_url_parsed.to_string();
        let resolve_arg = format_curl_resolve(&valid_url_parsed, &pinned_addr);
        let _ = fs::create_dir_all(dir_p);
        let part_path = part_path_for(dest);
        let backoffs = [2u64, 5, 15, 30, 60];
        let max_attempts = if auto_resume { backoffs.len() + 1 } else { 1 };

        for attempt in 0..max_attempts {
            let mut cmd = Command::new("curl");
            cmd.args([
                "-fsS",
                "--max-redirs",
                "0",
                "--proto",
                "=http,https",
                "--connect-timeout",
                "15",
                "--speed-limit",
                "1024",
                "--speed-time",
                "30",
                "--resolve",
                &resolve_arg,
            ]);
            let part_str = part_path.to_string_lossy().to_string();
            if offset > 0 && part_path.is_file() {
                cmd.args(["-C", &offset.to_string()]);
                let safe_hdr_val =
                    |s: &str| !s.is_empty() && !s.chars().any(|c| matches!(c, '\r' | '\n' | '\0'));
                if let Some(tag) = etag.filter(|s| safe_hdr_val(s)) {
                    cmd.args(["--header", &format!("If-Range: {}", tag)]);
                } else if let Some(lm) = last_mod.filter(|s| safe_hdr_val(s)) {
                    cmd.args(["--header", &format!("If-Range: {}", lm)]);
                }
            }
            cmd.args(["-o", &part_str, "--", &valid_url]);

            match cmd.status() {
                Ok(st) if st.success() => {
                    if let Ok(f) = fs::OpenOptions::new().write(true).open(&part_path) {
                        let _ = f.sync_all();
                    }
                    strip_execute_permissions(&part_path);
                    let final_dest = if dest.exists() {
                        unique_dest_path(
                            dir_p,
                            dest.file_name()
                                .and_then(|n| n.to_str())
                                .unwrap_or("download.bin"),
                        )
                    } else {
                        dest.to_path_buf()
                    };
                    if let Err(e) = fs::rename(&part_path, &final_dest) {
                        let msg = e.to_string();
                        self.update_item(id_c, |it| {
                            it.status = DownloadStatus::Failed(msg.clone());
                            it.detail_note = msg;
                        });
                    } else {
                        let size = fs::metadata(&final_dest).map(|m| m.len()).unwrap_or(0);
                        let sha = compute_file_sha256_hex(&final_dest);
                        remove_sidecar(dest);
                        self.update_item(id_c, |it| {
                            it.dest_path = final_dest.to_string_lossy().to_string();
                            it.downloaded_bytes = size;
                            it.total_bytes = it.total_bytes.max(size);
                            it.sha256_hex = sha;
                            it.status = DownloadStatus::Completed;
                            it.detail_note = "Completato".to_string();
                        });
                    }
                    return;
                }
                Ok(st) => {
                    let cur_len = fs::metadata(&part_path).map(|m| m.len()).unwrap_or(0);
                    offset = cur_len;
                    if st.code() == Some(33) {
                        // Server rejected HTTP Range (200 OK instead of 206): restart cleanly into .part.new
                        let new_part = part_path.with_extension("part.new");
                        let _ = fs::remove_file(&new_part);
                        offset = 0;
                        let _ = fs::remove_file(&part_path);
                        self.update_item(id_c, |it| {
                            it.downloaded_bytes = 0;
                            it.detail_note =
                                "Il server non supporta la ripresa: riavvio pulito da 0 MB"
                                    .to_string();
                        });
                        continue;
                    }
                    if let Some(&wait) =
                        backoffs.get(attempt).filter(|_| attempt + 1 < max_attempts)
                    {
                        self.update_item(id_c, |it| {
                            it.downloaded_bytes = offset;
                            it.status = DownloadStatus::WaitingForNetwork;
                            it.detail_note =
                                format!("In attesa di rete — ripresa automatica tra {}s", wait);
                        });
                        std::thread::sleep(Duration::from_secs(wait));
                        continue;
                    }
                    let msg = format!("Errore rete (code {:?}) — ripresa pronta", st.code());
                    self.update_item(id_c, |it| {
                        it.downloaded_bytes = offset;
                        it.status = DownloadStatus::Paused;
                        it.detail_note = msg;
                    });
                    return;
                }
                Err(e) => {
                    let msg = e.to_string();
                    self.update_item(id_c, |it| {
                        it.status = DownloadStatus::Failed(msg.clone());
                        it.detail_note = msg;
                    });
                    return;
                }
            }
        }
    }

    pub fn start_http_download(
        &self,
        raw_url: &str,
        download_dir: &Path,
        connections: u8,
    ) -> String {
        let dedup_key = compute_dedup_key(raw_url);
        self.start_http_download_inner(raw_url, download_dir, connections, dedup_key, true)
    }

    fn start_http_download_inner(
        &self,
        raw_url: &str,
        download_dir: &Path,
        connections: u8,
        dedup_key: String,
        auto_resume: bool,
    ) -> String {
        let conns = connections.clamp(2, 16);
        let id = next_dl_id();
        let filename = url::Url::parse(raw_url)
            .ok()
            .and_then(|u| {
                u.path_segments()
                    .and_then(|mut s| s.next_back())
                    .filter(|s| !s.is_empty())
                    .map(|s| s.to_string())
            })
            .unwrap_or_else(|| format!("download_{}.bin", &id[3..8.min(id.len())]));
        let safe_name = sanitize_filename(&filename);
        let category = DownloadCategory::classify(&safe_name, None);
        let dest = unique_dest_path(download_dir, &safe_name);
        let final_name = dest
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(&safe_name)
            .to_string();

        let item = DownloadItem {
            id: id.clone(),
            filename: final_name,
            source_url: raw_url.to_string(),
            dest_path: dest.to_string_lossy().to_string(),
            kind: DownloadKind::HttpSegmented { connections: conns },
            status: DownloadStatus::Queued,
            total_bytes: 0,
            downloaded_bytes: 0,
            detail_note: format!("Inizializzazione {} connessioni...", conns),
            dedup_key,
            category,
            etag: None,
            last_modified: None,
            supports_range: false,
            sha256_hex: None,
            mime_type: None,
        };
        self.items
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(0, item);
        self.persist_journal();

        let mgr = self.clone();
        let id_c = id.clone();
        let url_s = raw_url.to_string();
        let dir_p = download_dir.to_path_buf();

        std::thread::spawn(move || {
            struct ActiveDlGuard;
            impl Drop for ActiveDlGuard {
                fn drop(&mut self) {
                    ACTIVE_DOWNLOAD_COUNT.fetch_sub(1, Ordering::AcqRel);
                }
            }
            let prev = ACTIVE_DOWNLOAD_COUNT.fetch_add(1, Ordering::AcqRel);
            let _active_guard = ActiveDlGuard;
            if prev >= MAX_ACTIVE_DOWNLOADS {
                let msg = format!(
                    "Limite download simultanei raggiunto ({})",
                    MAX_ACTIVE_DOWNLOADS
                );
                mgr.update_item(&id_c, |it| {
                    it.status = DownloadStatus::Failed(msg.clone());
                    it.detail_note = msg;
                });
                return;
            }

            let (valid_url_parsed, pinned_addr) = match validate_public_http_url_pinned(&url_s) {
                Ok(pair) => pair,
                Err(msg) => {
                    mgr.update_item(&id_c, |it| {
                        it.status = DownloadStatus::Failed(msg.clone());
                        it.detail_note = msg;
                    });
                    return;
                }
            };
            let valid_url = valid_url_parsed.to_string();
            let resolve_arg = format_curl_resolve(&valid_url_parsed, &pinned_addr);

            let _ = fs::create_dir_all(&dir_p);
            mgr.update_item(&id_c, |it| {
                it.status = DownloadStatus::Downloading;
            });

            let (content_len, supports_ranges) = probe_http_head(&valid_url, &resolve_arg);
            if let Some(total) = content_len {
                mgr.update_item(&id_c, |it| {
                    it.total_bytes = total;
                });
            }

            if let (true, Some(total)) = (supports_ranges, content_len.filter(|&n| n >= 1_048_576))
            {
                let ranges = plan_byte_ranges(total, conns);
                mgr.update_item(&id_c, |it| {
                    it.detail_note = format!("Download parallelo ({} segmenti HTTP)", ranges.len());
                });

                let progress = Arc::new(AtomicU64::new(0));
                let mut part_paths = Vec::with_capacity(ranges.len());
                let mut handles = Vec::with_capacity(ranges.len());

                for (idx, (start, end)) in ranges.iter().copied().enumerate() {
                    let expected_len = end - start + 1;
                    let part_path = dir_p.join(format!(".{}.part{}", id_c, idx));
                    part_paths.push(part_path.clone());
                    let u_clone = valid_url.clone();
                    let r_clone = resolve_arg.clone();
                    let p_clone = progress.clone();
                    handles.push(std::thread::spawn(move || -> Result<(), String> {
                        let range_arg = format!("{}-{}", start, end);
                        let p_str = part_path.to_string_lossy().to_string();
                        let st = Command::new("curl")
                            .args([
                                "-fsS",
                                "--max-redirs",
                                "0",
                                "--proto",
                                "=http,https",
                                "--connect-timeout",
                                "15",
                                "--speed-limit",
                                "1024",
                                "--speed-time",
                                "30",
                                "--resolve",
                                &r_clone,
                                "-r",
                                &range_arg,
                                "-o",
                                &p_str,
                                "--",
                                &u_clone,
                            ])
                            .status()
                            .map_err(|e| e.to_string())?;
                        if !st.success() {
                            return Err(format!("Segmento {} fallito", idx));
                        }
                        let actual_len = fs::metadata(&part_path).map(|m| m.len()).unwrap_or(0);
                        if actual_len != expected_len {
                            return Err(format!(
                                "Segmento {} incompleto ({} != {} bytes)",
                                idx, actual_len, expected_len
                            ));
                        }
                        p_clone.fetch_add(actual_len, Ordering::Relaxed);
                        Ok(())
                    }));
                }

                let mut ok_all = true;
                let mut err_msg = String::new();
                for h in handles {
                    match h.join() {
                        Ok(Ok(())) => {}
                        Ok(Err(e)) => {
                            ok_all = false;
                            err_msg = e;
                        }
                        Err(_) => {
                            ok_all = false;
                            err_msg = "Thread segment panickato".into();
                        }
                    }
                    mgr.update_item(&id_c, |it| {
                        it.downloaded_bytes = progress.load(Ordering::Relaxed);
                    });
                }

                if ok_all {
                    match merge_parts(&part_paths, &dest) {
                        Ok(final_bytes) if final_bytes == total => {
                            mgr.update_item(&id_c, |it| {
                                it.downloaded_bytes = final_bytes;
                                it.total_bytes = final_bytes;
                                it.status = DownloadStatus::Completed;
                                it.detail_note = format!("Completato ({} connessioni)", conns);
                            });
                        }
                        Ok(final_bytes) => {
                            let _ = fs::remove_file(&dest);
                            let msg = format!(
                                "Dimensione finale mismatch ({} != {} bytes)",
                                final_bytes, total
                            );
                            mgr.update_item(&id_c, |it| {
                                it.status = DownloadStatus::Failed(msg.clone());
                                it.detail_note = msg;
                            });
                        }
                        Err(e) => {
                            mgr.update_item(&id_c, |it| {
                                it.status = DownloadStatus::Failed(e.clone());
                                it.detail_note = e;
                            });
                        }
                    }
                } else {
                    mgr.update_item(&id_c, |it| {
                        it.status = DownloadStatus::Failed(err_msg.clone());
                        it.detail_note = err_msg;
                    });
                }
                for p in part_paths {
                    let _ = fs::remove_file(p);
                }
            } else {
                mgr.update_item(&id_c, |it| {
                    it.kind = DownloadKind::HttpSegmented { connections: 1 };
                    it.detail_note =
                        "Download stream singolo resiliente (.ilpanda.part)".to_string();
                });
                mgr.run_resumable_single_stream(
                    &id_c,
                    &valid_url,
                    &dir_p,
                    &dest,
                    0,
                    None,
                    None,
                    auto_resume,
                );
            }
        });

        id
    }

    pub fn start_magnet_or_torrent(
        &self,
        source: &str,
        download_dir: &Path,
    ) -> Result<String, String> {
        let mut temp_torrent_file: Option<PathBuf> = None;
        let meta = if source.trim().starts_with("magnet:") {
            parse_magnet_uri(source)?
        } else {
            let bytes = if source.starts_with("http://") || source.starts_with("https://") {
                let (validated_url, pinned_addr) = validate_public_http_url_pinned(source)?;
                let resolve_arg = format_curl_resolve(&validated_url, &pinned_addr);
                let out = Command::new("curl")
                    .args([
                        "-fsS",
                        "--max-redirs",
                        "0",
                        "--proto",
                        "=http,https",
                        "--connect-timeout",
                        "15",
                        "--max-time",
                        "25",
                        "--max-filesize",
                        "10485760",
                        "--resolve",
                        &resolve_arg,
                        "--",
                        validated_url.as_str(),
                    ])
                    .output()
                    .map_err(|e| e.to_string())?;
                if !out.status.success() {
                    return Err("Download .torrent fallito".into());
                }
                let local_t = download_dir.join(format!(".{}.torrent", next_dl_id()));
                let _ = fs::create_dir_all(download_dir);
                fs::write(&local_t, &out.stdout).map_err(|e| e.to_string())?;
                temp_torrent_file = Some(local_t);
                out.stdout
            } else {
                let clean_path = source.strip_prefix("file://").unwrap_or(source);
                let meta = fs::symlink_metadata(clean_path).map_err(|e| e.to_string())?;
                if !meta.file_type().is_file() {
                    return Err("Il percorso .torrent non è un file regolare (M-01)".into());
                }
                if meta.len() > MAX_LOCAL_TORRENT_BYTES {
                    return Err("Il file .torrent supera il limite massimo di 10 MB (M-01)".into());
                }
                fs::read(clean_path).map_err(|e| e.to_string())?
            };
            parse_torrent_bytes(&bytes)?
        };

        let id = next_dl_id();
        let safe_name = sanitize_filename(&meta.name);
        let dest_dir = download_dir.to_path_buf();
        let safe_dest = unique_dest_path(&dest_dir, &safe_name);

        let item = DownloadItem {
            id: id.clone(),
            filename: safe_dest
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or(&safe_name)
                .to_string(),
            source_url: source.to_string(),
            dest_path: safe_dest.to_string_lossy().to_string(),
            kind: DownloadKind::TorrentMagnet {
                info_hash: meta.info_hash_hex.clone(),
                trackers: meta.trackers.clone(),
                peers_discovered: 0,
            },
            status: DownloadStatus::Downloading,
            total_bytes: meta.total_length,
            downloaded_bytes: 0,
            detail_note: format!("Announce BitTorrent ({})...", &meta.info_hash_hex[..10]),
            dedup_key: compute_dedup_key(source),
            category: DownloadCategory::Files,
            etag: None,
            last_modified: None,
            supports_range: false,
            sha256_hex: None,
            mime_type: Some("application/x-bittorrent".to_string()),
        };
        self.items
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(0, item);

        let mgr = self.clone();
        let id_c = id.clone();
        let src_owned = if let Some(ref tf) = temp_torrent_file {
            tf.to_string_lossy().to_string()
        } else {
            source.strip_prefix("file://").unwrap_or(source).to_string()
        };

        std::thread::spawn(move || {
            let _ = fs::create_dir_all(&dest_dir);

            // Step A: Discover public swarm peers via native HTTP tracker announce & verify handshake (SSRF-guarded)
            let mut peers: Vec<SocketAddr> = Vec::new();
            let mut peer_set = std::collections::HashSet::new();
            for tr in meta.trackers.iter().take(12) {
                if peers.len() >= 128 {
                    break;
                }
                if (tr.starts_with("http://") || tr.starts_with("https://"))
                    && validate_public_http_url(tr).is_ok()
                {
                    if let Ok(found) = announce_http_tracker(tr, &meta.info_hash_raw) {
                        for addr in found {
                            if !is_disallowed_ip(addr.ip()) && peer_set.insert(addr) {
                                peers.push(addr);
                                if peers.len() >= 128 {
                                    break;
                                }
                            }
                        }
                    }
                }
            }

            let mut verified_handshakes = 0usize;
            for addr in peers.iter().take(3) {
                if test_bt_handshake(*addr, &meta.info_hash_raw) {
                    verified_handshakes += 1;
                }
            }

            mgr.update_item(&id_c, |it| {
                it.kind = DownloadKind::TorrentMagnet {
                    info_hash: meta.info_hash_hex.clone(),
                    trackers: meta.trackers.clone(),
                    peers_discovered: peers.len(),
                };
                it.detail_note = format!(
                    "InfoHash {} • {} peer trovati ({} handshake OK)",
                    &meta.info_hash_hex[..10],
                    peers.len(),
                    verified_handshakes
                );
            });

            // Step B: If aria2c is available on host, run hardened download (no unsolicited DHT/LPD, '--' arg boundary)
            let aria_res = if src_owned.starts_with('-') {
                Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "Source inizia con '-'",
                ))
            } else {
                Command::new("aria2c")
                    .args([
                        "--seed-time=0",
                        "--max-connection-per-server=8",
                        "--bt-enable-lpd=false",
                        "--enable-dht=false",
                        "-d",
                        &dest_dir.to_string_lossy(),
                        "--",
                        &src_owned,
                    ])
                    .status()
            };

            if let Some(tf) = temp_torrent_file {
                let _ = fs::remove_file(tf);
            }

            match aria_res {
                Ok(st) if st.success() => {
                    mgr.update_item(&id_c, |it| {
                        it.status = DownloadStatus::Completed;
                        it.downloaded_bytes = it.total_bytes;
                        it.detail_note = format!("Torrent completato ({} peer)", peers.len());
                    });
                }
                Ok(st) => {
                    let msg = format!("Swarm chiuso con codice {:?}", st.code());
                    mgr.update_item(&id_c, |it| {
                        it.status = DownloadStatus::Failed(msg.clone());
                        it.detail_note = msg;
                    });
                }
                Err(_) => {
                    let msg = format!(
                        "Metadata BT pronti ({} peer, {} handshake), ma binario 'aria2c' non installato per scaricare i file",
                        peers.len(),
                        verified_handshakes
                    );
                    mgr.update_item(&id_c, |it| {
                        it.status = DownloadStatus::Failed(msg.clone());
                        it.detail_note = msg;
                    });
                }
            }
        });

        Ok(id)
    }
}

fn is_bidi_or_control(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
        )
}

fn sanitize_filename(name: &str) -> String {
    let mut cleaned: String = name
        .chars()
        .filter(|&c| !is_bidi_or_control(c))
        .map(|c| match c {
            '/' | '\\' | '\0' | ':' | '*' | '?' | '"' | '<' | '>' | '|' => '_',
            other => other,
        })
        .collect();
    while cleaned.starts_with('.') {
        cleaned.remove(0);
    }
    let cleaned = cleaned.trim().trim_end_matches('.').to_string();
    let stem = cleaned.split('.').next().unwrap_or("").to_ascii_uppercase();
    let is_win_reserved = matches!(
        stem.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    );
    if cleaned.is_empty() || cleaned == "." || cleaned == ".." || is_win_reserved {
        "ilpanda_download.bin".to_string()
    } else {
        cleaned
    }
}

fn unique_dest_path(dir: &Path, filename: &str) -> PathBuf {
    let candidate = dir.join(filename);
    if !candidate.exists() {
        return candidate;
    }
    let (stem, ext) = match filename.rsplit_once('.') {
        Some((s, e)) if !s.is_empty() => (s, format!(".{}", e)),
        _ => (filename, String::new()),
    };
    for i in 1..=999 {
        let next = dir.join(format!("{} ({}){}", stem, i, ext));
        if !next.exists() {
            return next;
        }
    }
    dir.join(format!("{}-{}{}", stem, next_dl_id(), ext))
}

const DANGEROUS_EXTS: &[&str] = &[
    ".exe",
    ".msi",
    ".msix",
    ".bat",
    ".cmd",
    ".ps1",
    ".vbs",
    ".vbe",
    ".scr",
    ".pif",
    ".com",
    ".hta",
    ".cpl",
    ".jar",
    ".sh",
    ".run",
    ".bin",
    ".appimage",
    ".dmg",
    ".pkg",
    ".desktop",
    ".deb",
    ".rpm",
    ".flatpakref",
    ".py",
    ".js",
    ".mjs",
    ".wsf",
    ".wsh",
    ".lnk",
    ".reg",
    ".dll",
    ".sys",
    ".drv",
    ".elf",
    ".iso",
    ".img",
    ".cab",
    ".gadget",
    ".inf",
    ".sct",
    ".apk",
    ".jnlp",
    ".command",
    ".tool",
    ".workflow",
];

fn has_dangerous_ext(name_or_path: &str) -> bool {
    let trimmed = name_or_path
        .trim()
        .trim_end_matches(|c: char| c == '.' || c.is_whitespace())
        .to_ascii_lowercase();
    DANGEROUS_EXTS.iter().any(|ext| trimmed.ends_with(ext))
}

fn split_semicolon_quote_aware(input: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut in_quotes = false;
    let mut escaped = false;
    let mut start = 0usize;
    for (idx, ch) in input.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_quotes => escaped = true,
            '"' => in_quotes = !in_quotes,
            ';' if !in_quotes => {
                parts.push(&input[start..idx]);
                start = idx + 1;
            }
            _ => {}
        }
    }
    parts.push(&input[start..]);
    parts
}

/// Checks a Content-Disposition header value for dangerous executable filenames (quote-aware, M-04).
pub fn is_dangerous_content_disposition(header_val: &str) -> bool {
    for part in split_semicolon_quote_aware(header_val) {
        let p = part.trim();
        let lower = p.to_ascii_lowercase();
        if let Some(rest) = lower
            .strip_prefix("filename=")
            .or_else(|| lower.strip_prefix("filename*="))
        {
            let cleaned = rest
                .trim()
                .trim_start_matches("utf-8''")
                .trim_matches('"')
                .trim_matches('\'');
            let decoded = url::form_urlencoded::parse(cleaned.as_bytes())
                .map(|(k, v)| {
                    if v.is_empty() {
                        k.into_owned()
                    } else {
                        format!("{}={}", k, v)
                    }
                })
                .next()
                .unwrap_or_else(|| cleaned.to_string());
            if has_dangerous_ext(cleaned) || has_dangerous_ext(&decoded) {
                return true;
            }
        }
    }
    false
}

/// Detects potentially dangerous executable/script URLs (including percent-encoded paths,
/// trailing dots, and query `file=`/`filename=` params) to protect users from drive-by exploits.
pub fn is_dangerous_download_url(raw_url: &str) -> bool {
    if let Ok(parsed) = url::Url::parse(raw_url.trim()) {
        if let Some(mut segs) = parsed.path_segments() {
            if let Some(last) = segs.next_back() {
                if has_dangerous_ext(last) {
                    return true;
                }
                let pct_decoded: String = url::form_urlencoded::parse(last.as_bytes())
                    .map(|(k, v)| {
                        if v.is_empty() {
                            k.into_owned()
                        } else {
                            format!("{}={}", k, v)
                        }
                    })
                    .collect();
                if has_dangerous_ext(&pct_decoded) {
                    return true;
                }
            }
        }
        for (k, v) in parsed.query_pairs() {
            let kl = k.to_ascii_lowercase();
            if matches!(
                kl.as_str(),
                "file" | "filename" | "name" | "download" | "attachment"
            ) && has_dangerous_ext(&v)
            {
                return true;
            }
        }
    }
    let path = raw_url.split(['?', '#']).next().unwrap_or("").trim();
    has_dangerous_ext(path)
}

fn is_disallowed_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || o[0] == 0
                || (o[0] == 100 && (o[1] & 0xC0) == 64) // CGNAT 100.64.0.0/10
                || (o[0] == 192 && o[1] == 0 && (o[2] == 0 || o[2] == 2)) // IETF/TEST-NET-1
                || (o[0] == 198 && (o[1] == 18 || o[1] == 19)) // Benchmarking 198.18.0.0/15
                || (o[0] == 198 && o[1] == 51 && o[2] == 100) // TEST-NET-2
                || (o[0] == 203 && o[1] == 0 && o[2] == 113) // TEST-NET-3
                || o[0] >= 240 // Reserved 240.0.0.0/4
        }
        std::net::IpAddr::V6(v6) => {
            let seg = v6.segments();
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_disallowed_ip(std::net::IpAddr::V4(mapped));
            }
            if let Some(compat) = v6.to_ipv4() {
                return is_disallowed_ip(std::net::IpAddr::V4(compat));
            }
            // NAT64 well-known/local prefix 64:ff9b::/96, 64:ff9b:1::/48
            if seg[0] == 0x0064 && seg[1] == 0xff9b {
                return true;
            }
            // Teredo tunneling 2001:0000::/32 (can encapsulate private IPv4 targets)
            if seg[0] == 0x2001 && seg[1] == 0x0000 {
                return true;
            }
            // 6to4 2002::/16 carrying private IPv4
            if seg[0] == 0x2002 {
                let embedded = std::net::Ipv4Addr::new(
                    (seg[1] >> 8) as u8,
                    (seg[1] & 0xFF) as u8,
                    (seg[2] >> 8) as u8,
                    (seg[2] & 0xFF) as u8,
                );
                if is_disallowed_ip(std::net::IpAddr::V4(embedded)) {
                    return true;
                }
            }
            // Documentation 2001:db8::/32 and deprecated site-local fec0::/10
            if (seg[0] == 0x2001 && seg[1] == 0x0db8) || (seg[0] & 0xFFC0) == 0xFEC0 {
                return true;
            }
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || v6.is_unique_local()
                || v6.is_unicast_link_local()
        }
    }
}

fn validate_public_http_url_pinned(raw_url: &str) -> Result<(url::Url, SocketAddr), String> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() || trimmed.starts_with('-') {
        return Err("URL non valido".into());
    }
    let parsed = url::Url::parse(trimmed).map_err(|e| format!("URL malformato: {}", e))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err("Solo schema http/https consentito".into());
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| "Host mancante nell'URL".to_string())?;
    let host_l = host.trim_end_matches('.').to_ascii_lowercase();
    if host_l == "localhost"
        || host_l.ends_with(".localhost")
        || host_l.ends_with(".local")
        || host_l.ends_with(".internal")
    {
        return Err("Host locale bloccato da politica anti-SSRF".into());
    }
    let port = parsed.port_or_known_default().unwrap_or(80);
    if let Ok(ip) = host.trim_matches(['[', ']']).parse::<std::net::IpAddr>() {
        if is_disallowed_ip(ip) {
            return Err("Indirizzo IP privato/locale bloccato (SSRF)".into());
        }
        return Ok((parsed, SocketAddr::new(ip, port)));
    }
    use std::net::ToSocketAddrs;
    let addrs: Vec<SocketAddr> = (host, port)
        .to_socket_addrs()
        .map_err(|e| format!("Risoluzione DNS fallita (fail-closed SSRF): {}", e))?
        .collect();
    if addrs.is_empty() {
        return Err("Nessun indirizzo IP risolto (fail-closed SSRF)".into());
    }
    for addr in &addrs {
        if is_disallowed_ip(addr.ip()) {
            return Err("Host risolto su rete privata/loopback bloccato (SSRF)".into());
        }
    }
    Ok((parsed, addrs[0]))
}

fn format_curl_resolve(url: &url::Url, addr: &SocketAddr) -> String {
    let host = url.host_str().unwrap_or("").trim_matches(['[', ']']);
    let port = addr.port();
    match addr.ip() {
        std::net::IpAddr::V4(v4) => format!("{}:{}:{}", host, port, v4),
        std::net::IpAddr::V6(v6) => format!("{}:{}:[{}]", host, port, v6),
    }
}

fn validate_public_http_url(raw_url: &str) -> Result<url::Url, String> {
    validate_public_http_url_pinned(raw_url).map(|(u, _)| u)
}

fn strip_execute_permissions(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o644));
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

fn probe_http_head(url: &str, resolve_arg: &str) -> (Option<u64>, bool) {
    if url.trim().starts_with('-') {
        return (None, false);
    }
    let out = match Command::new("curl")
        .args([
            "-fsSI",
            "--max-redirs",
            "0",
            "--proto",
            "=http,https",
            "--connect-timeout",
            "10",
            "--max-time",
            "15",
            "--resolve",
            resolve_arg,
            "--",
            url,
        ])
        .output()
    {
        Ok(o) if o.status.success() => o,
        _ => return (None, false),
    };
    let text = String::from_utf8_lossy(&out.stdout);
    let mut len: Option<u64> = None;
    let mut accept_bytes = false;
    for line in text.lines() {
        let lower = line.to_ascii_lowercase();
        if let Some(rest) = lower.strip_prefix("content-length:") {
            if let Ok(n) = rest.trim().parse::<u64>() {
                len = Some(n);
            }
        } else if let Some(rest) = lower.strip_prefix("accept-ranges:") {
            if rest.contains("bytes") {
                accept_bytes = true;
            }
        }
    }
    (len, accept_bytes)
}

fn merge_parts(parts: &[PathBuf], dest: &Path) -> Result<u64, String> {
    let tmp_dest = dest.with_extension(format!("merging.tmp.{}", std::process::id()));
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut out = opts.open(&tmp_dest).map_err(|e| e.to_string())?;
    let mut total: u64 = 0;
    let mut buf = [0u8; 65536];
    for p in parts {
        let mut f = fs::File::open(p).map_err(|e| {
            let _ = fs::remove_file(&tmp_dest);
            e.to_string()
        })?;
        loop {
            let n = f.read(&mut buf).map_err(|e| {
                let _ = fs::remove_file(&tmp_dest);
                e.to_string()
            })?;
            if n == 0 {
                break;
            }
            out.write_all(&buf[..n]).map_err(|e| {
                let _ = fs::remove_file(&tmp_dest);
                e.to_string()
            })?;
            total += n as u64;
        }
    }
    let _ = out.sync_all();
    drop(out);
    strip_execute_permissions(&tmp_dest);
    fs::rename(&tmp_dest, dest).map_err(|e| {
        let _ = fs::remove_file(&tmp_dest);
        e.to_string()
    })?;
    Ok(total)
}

fn pct_encode_bytes(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 3);
    for &b in bytes {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            s.push(b as char);
        } else {
            s.push_str(&format!("%{:02X}", b));
        }
    }
    s
}

fn announce_http_tracker(
    tracker_url: &str,
    info_hash: &[u8; 20],
) -> Result<Vec<SocketAddr>, String> {
    let (validated, pinned_addr) = validate_public_http_url_pinned(tracker_url)?;
    let resolve_arg = format_curl_resolve(&validated, &pinned_addr);
    let sep = if validated.as_str().contains('?') {
        '&'
    } else {
        '?'
    };
    let full = format!(
        "{}{}info_hash={}&peer_id=-MP0100-ILPANDA00001&port=6881&uploaded=0&downloaded=0&left=1000&compact=1&event=started",
        validated.as_str(),
        sep,
        pct_encode_bytes(info_hash)
    );
    let out = Command::new("curl")
        .args([
            "-fsS",
            "--max-redirs",
            "0",
            "--proto",
            "=http,https",
            "--connect-timeout",
            "5",
            "--max-time",
            "8",
            "--max-filesize",
            "524288",
            "--resolve",
            &resolve_arg,
            "--",
            &full,
        ])
        .output()
        .map_err(|e| e.to_string())?;
    if !out.status.success() {
        return Err("Tracker HTTP non raggiungibile".into());
    }
    let (root, _) = parse_bencode_at(&out.stdout, 0)?;
    let dict = match root {
        BVal::Dict(d) => d,
        _ => return Err("Risposta tracker invalida".into()),
    };
    let mut peers = Vec::new();
    for (k, _, _, v) in dict {
        if k == b"peers" {
            match v {
                BVal::Bytes(compact) => {
                    for chunk in compact.as_chunks::<6>().0 {
                        let ip = std::net::Ipv4Addr::new(chunk[0], chunk[1], chunk[2], chunk[3]);
                        let port = u16::from_be_bytes([chunk[4], chunk[5]]);
                        peers.push(SocketAddr::from((ip, port)));
                    }
                }
                BVal::List(list) => {
                    for (_, _, entry) in list {
                        if let BVal::Dict(pd) = entry {
                            let mut ip_s: Option<String> = None;
                            let mut port_v: Option<u16> = None;
                            for (pk, _, _, pv) in pd {
                                if pk == b"ip" {
                                    if let BVal::Bytes(b) = pv {
                                        ip_s = std::str::from_utf8(b).ok().map(|s| s.to_string());
                                    }
                                } else if pk == b"port" {
                                    if let BVal::Int(n) = pv {
                                        if n > 0 && n <= 65535 {
                                            port_v = Some(n as u16);
                                        }
                                    }
                                }
                            }
                            if let (Some(ip), Some(port)) = (ip_s, port_v) {
                                if let Ok(parsed_ip) = ip.parse::<std::net::IpAddr>() {
                                    peers.push(SocketAddr::new(parsed_ip, port));
                                }
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }
    Ok(peers)
}

fn test_bt_handshake(addr: SocketAddr, info_hash: &[u8; 20]) -> bool {
    let mut stream = match TcpStream::connect_timeout(&addr, Duration::from_millis(900)) {
        Ok(s) => s,
        Err(_) => return false,
    };
    let _ = stream.set_read_timeout(Some(Duration::from_millis(900)));
    let mut hs = Vec::with_capacity(68);
    hs.push(19u8);
    hs.extend_from_slice(b"BitTorrent protocol");
    hs.extend_from_slice(&[0u8; 8]);
    hs.extend_from_slice(info_hash);
    hs.extend_from_slice(b"-MP0100-ILPANDA00001");
    if stream.write_all(&hs).is_err() {
        return false;
    }
    let mut reply = [0u8; 68];
    if stream.read_exact(&mut reply).is_err() {
        return false;
    }
    reply[0] == 19 && &reply[1..20] == b"BitTorrent protocol" && &reply[28..48] == info_hash
}

#[cfg(test)]
mod spec_v113_tests {
    use super::*;

    #[test]
    fn download_category_classification_and_dir_resolution() {
        assert_eq!(
            DownloadCategory::classify("movie.mkv", None),
            DownloadCategory::Video
        );
        assert_eq!(
            DownloadCategory::classify("song.flac", None),
            DownloadCategory::Music
        );
        assert_eq!(
            DownloadCategory::classify("photo.webp", None),
            DownloadCategory::Images
        );
        assert_eq!(
            DownloadCategory::classify("archive.tar.gz", None),
            DownloadCategory::Files
        );
        assert_eq!(
            DownloadCategory::classify("blob", Some("video/mp4")),
            DownloadCategory::Video
        );
        let cfg = crate::config::DownloadsConfig {
            default_dir: "/dl/default".into(),
            video_dir: "/dl/videos".into(),
            ..Default::default()
        };
        assert_eq!(
            DownloadCategory::Video.resolve_dir(&cfg),
            PathBuf::from("/dl/videos")
        );
        assert_eq!(
            DownloadCategory::Music.resolve_dir(&cfg),
            PathBuf::from("/dl/default")
        );
    }

    #[test]
    fn dedup_key_normalizes_fragment_and_scheme() {
        assert_eq!(
            compute_dedup_key("HTTPS://Example.COM/file.zip#section1"),
            compute_dedup_key("https://example.com/file.zip#other")
        );
    }

    #[test]
    fn progress_summary_formats_remaining_and_unknown() {
        let s = format_progress_summary(100 * 1024 * 1024, 1024 * 1024 * 1024);
        assert!(s.contains("100.0 MB su 1.00 GB"));
        assert!(s.contains("Mancano 924.0 MB"));
        let u = format_progress_summary(100 * 1024 * 1024, 0);
        assert!(u.contains("dimensione totale non dichiarata"));
    }

    #[test]
    fn journal_recovery_restores_interrupted_part_bytes() {
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path().join("big.iso");
        let part = part_path_for(&dest);
        fs::write(&part, vec![42u8; 4096]).unwrap();
        let journal = tmp.path().join("downloads_journal.json");
        let item = DownloadItem {
            id: "dl-test-1".into(),
            filename: "big.iso".into(),
            source_url: "https://example.com/big.iso".into(),
            dest_path: dest.to_string_lossy().to_string(),
            kind: DownloadKind::HttpSegmented { connections: 1 },
            status: DownloadStatus::Downloading,
            total_bytes: 1024 * 1024,
            downloaded_bytes: 1024,
            detail_note: "in corso".into(),
            dedup_key: compute_dedup_key("https://example.com/big.iso"),
            category: DownloadCategory::Files,
            etag: Some("\"abc\"".into()),
            last_modified: None,
            supports_range: true,
            sha256_hex: None,
            mime_type: None,
        };
        fs::write(&journal, serde_json::to_vec(&vec![item]).unwrap()).unwrap();
        let mgr = DownloadManager::with_journal(journal);
        let list = mgr.list_downloads();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].status, DownloadStatus::Paused);
        assert_eq!(list[0].downloaded_bytes, 4096);
    }

    #[test]
    fn p2p_magnet_requires_manual_approval_and_deduplicates() {
        let tmp = tempfile::tempdir().unwrap();
        let mgr = DownloadManager::new();
        let magnet = "magnet:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567&dn=linux.iso";
        let o1 = mgr.enqueue_p2p_pending(magnet, tmp.path()).unwrap();
        let id1 = match o1 {
            DownloadStartOutcome::PendingApproval(id) => id,
            other => panic!("Expected PendingApproval, got {:?}", other),
        };
        let o2 = mgr.enqueue_p2p_pending(magnet, tmp.path()).unwrap();
        assert_eq!(o2, DownloadStartOutcome::PendingApproval(id1.clone()));
        assert_eq!(mgr.list_downloads().len(), 1);
        assert_eq!(
            mgr.list_downloads()[0].status,
            DownloadStatus::PendingApproval
        );
    }
}
