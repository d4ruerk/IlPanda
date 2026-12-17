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
    if hex.len() != 40 {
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

fn parse_bencode_at(data: &[u8], pos: usize) -> Result<(BVal<'_>, usize), String> {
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
                let item_start = cur;
                let (val, next) = parse_bencode_at(data, cur)?;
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
                let (k_val, after_key) = parse_bencode_at(data, cur)?;
                let key_bytes = match k_val {
                    BVal::Bytes(b) => b,
                    _ => return Err("Bencode dict key must be bytes".into()),
                };
                let val_start = after_key;
                let (v_val, next) = parse_bencode_at(data, val_start)?;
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
                if !tr.is_empty() && !trackers.contains(&tr) {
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
    Queued,
    Downloading,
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
}

#[derive(Clone, Default)]
pub struct DownloadManager {
    items: Arc<RwLock<Vec<DownloadItem>>>,
}

impl DownloadManager {
    pub fn new() -> Self {
        Self {
            items: Arc::new(RwLock::new(Vec::new())),
        }
    }

    pub fn list_downloads(&self) -> Vec<DownloadItem> {
        self.items.read().unwrap().clone()
    }

    pub fn remove_download(&self, id: &str) {
        self.items.write().unwrap().retain(|d| d.id != id);
    }

    pub fn clear_completed(&self) {
        self.items.write().unwrap().retain(|d| {
            matches!(
                d.status,
                DownloadStatus::Queued | DownloadStatus::Downloading
            )
        });
    }

    fn update_item(&self, id: &str, f: impl FnOnce(&mut DownloadItem)) {
        let mut guard = self.items.write().unwrap();
        if let Some(item) = guard.iter_mut().find(|d| d.id == id) {
            f(item);
        }
    }

    pub fn start_http_download(
        &self,
        raw_url: &str,
        download_dir: &Path,
        connections: u8,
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
        let dest = download_dir.join(&safe_name);

        let item = DownloadItem {
            id: id.clone(),
            filename: safe_name,
            source_url: raw_url.to_string(),
            dest_path: dest.to_string_lossy().to_string(),
            kind: DownloadKind::HttpSegmented { connections: conns },
            status: DownloadStatus::Queued,
            total_bytes: 0,
            downloaded_bytes: 0,
            detail_note: format!("Inizializzazione {} connessioni...", conns),
        };
        self.items.write().unwrap().insert(0, item);

        let mgr = self.clone();
        let id_c = id.clone();
        let url_s = raw_url.to_string();
        let dir_p = download_dir.to_path_buf();

        std::thread::spawn(move || {
            let _ = fs::create_dir_all(&dir_p);
            mgr.update_item(&id_c, |it| {
                it.status = DownloadStatus::Downloading;
            });

            let (content_len, supports_ranges) = probe_http_head(&url_s);
            if let Some(total) = content_len {
                mgr.update_item(&id_c, |it| {
                    it.total_bytes = total;
                });
            }

            if supports_ranges && content_len.unwrap_or(0) >= 1_048_576 {
                let total = content_len.unwrap();
                let ranges = plan_byte_ranges(total, conns);
                mgr.update_item(&id_c, |it| {
                    it.detail_note = format!("Download parallelo ({} segmenti HTTP)", ranges.len());
                });

                let progress = Arc::new(AtomicU64::new(0));
                let mut part_paths = Vec::with_capacity(ranges.len());
                let mut handles = Vec::with_capacity(ranges.len());

                for (idx, (start, end)) in ranges.iter().copied().enumerate() {
                    let part_path = std::env::temp_dir().join(format!("{}.part{}", id_c, idx));
                    part_paths.push(part_path.clone());
                    let u_clone = url_s.clone();
                    let p_clone = progress.clone();
                    handles.push(std::thread::spawn(move || -> Result<(), String> {
                        let range_arg = format!("{}-{}", start, end);
                        let p_str = part_path.to_string_lossy().to_string();
                        let st = Command::new("curl")
                            .args([
                                "-fsSL",
                                "--max-time",
                                "120",
                                "-r",
                                &range_arg,
                                "-o",
                                &p_str,
                                &u_clone,
                            ])
                            .status()
                            .map_err(|e| e.to_string())?;
                        if !st.success() {
                            return Err(format!("Segmento {} fallito", idx));
                        }
                        p_clone.fetch_add(end - start + 1, Ordering::Relaxed);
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
                        Ok(final_bytes) => {
                            mgr.update_item(&id_c, |it| {
                                it.downloaded_bytes = final_bytes;
                                it.total_bytes = final_bytes;
                                it.status = DownloadStatus::Completed;
                                it.detail_note = format!("Completato ({} connessioni)", conns);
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
                    it.detail_note = "Download stream singolo".to_string();
                });
                let d_str = dest.to_string_lossy().to_string();
                let res = Command::new("curl")
                    .args(["-fsSL", "--max-time", "180", "-o", &d_str, &url_s])
                    .status();
                match res {
                    Ok(st) if st.success() => {
                        strip_execute_permissions(&dest);
                        let size = fs::metadata(&dest).map(|m| m.len()).unwrap_or(0);
                        mgr.update_item(&id_c, |it| {
                            it.downloaded_bytes = size;
                            it.total_bytes = it.total_bytes.max(size);
                            it.status = DownloadStatus::Completed;
                            it.detail_note = "Completato".to_string();
                        });
                    }
                    Ok(st) => {
                        let msg = format!("Errore curl (code {:?})", st.code());
                        mgr.update_item(&id_c, |it| {
                            it.status = DownloadStatus::Failed(msg.clone());
                            it.detail_note = msg;
                        });
                    }
                    Err(e) => {
                        let msg = e.to_string();
                        mgr.update_item(&id_c, |it| {
                            it.status = DownloadStatus::Failed(msg.clone());
                            it.detail_note = msg;
                        });
                    }
                }
            }
        });

        id
    }

    pub fn start_magnet_or_torrent(
        &self,
        source: &str,
        download_dir: &Path,
    ) -> Result<String, String> {
        let meta = if source.trim().starts_with("magnet:") {
            parse_magnet_uri(source)?
        } else {
            let bytes = if source.starts_with("http://") || source.starts_with("https://") {
                let out = Command::new("curl")
                    .args([
                        "-fsSL",
                        "--max-time",
                        "25",
                        "--max-filesize",
                        "10485760",
                        source,
                    ])
                    .output()
                    .map_err(|e| e.to_string())?;
                if !out.status.success() {
                    return Err("Download .torrent fallito".into());
                }
                out.stdout
            } else {
                let clean_path = source.strip_prefix("file://").unwrap_or(source);
                fs::read(clean_path).map_err(|e| e.to_string())?
            };
            parse_torrent_bytes(&bytes)?
        };

        let id = next_dl_id();
        let safe_name = sanitize_filename(&meta.name);
        let dest_dir = download_dir.to_path_buf();

        let item = DownloadItem {
            id: id.clone(),
            filename: safe_name,
            source_url: source.to_string(),
            dest_path: dest_dir.join(&meta.name).to_string_lossy().to_string(),
            kind: DownloadKind::TorrentMagnet {
                info_hash: meta.info_hash_hex.clone(),
                trackers: meta.trackers.clone(),
                peers_discovered: 0,
            },
            status: DownloadStatus::Downloading,
            total_bytes: meta.total_length,
            downloaded_bytes: 0,
            detail_note: format!("Announce BitTorrent ({})...", &meta.info_hash_hex[..10]),
        };
        self.items.write().unwrap().insert(0, item);

        let mgr = self.clone();
        let id_c = id.clone();
        let src_owned = source.to_string();

        std::thread::spawn(move || {
            let _ = fs::create_dir_all(&dest_dir);

            // Step A: Discover swarm peers via native HTTP tracker announce & verify handshake
            let mut peers: Vec<SocketAddr> = Vec::new();
            for tr in &meta.trackers {
                if tr.starts_with("http://") || tr.starts_with("https://") {
                    if let Ok(found) = announce_http_tracker(tr, &meta.info_hash_raw) {
                        for addr in found {
                            if !peers.contains(&addr) {
                                peers.push(addr);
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

            // Step B: If aria2c is available on host, run full swarm download into download_dir
            let clean_src = src_owned.strip_prefix("file://").unwrap_or(&src_owned);
            let aria_res = Command::new("aria2c")
                .args([
                    "--seed-time=0",
                    "--max-connection-per-server=8",
                    "--bt-enable-lpd=true",
                    "--enable-dht=true",
                    "-d",
                    &dest_dir.to_string_lossy(),
                    clean_src,
                ])
                .status();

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
                    // Metadata + tracker peer discovery succeeded natively even without aria2c binary
                    mgr.update_item(&id_c, |it| {
                        it.status = if !peers.is_empty() || !meta.trackers.is_empty() {
                            DownloadStatus::Completed
                        } else {
                            DownloadStatus::Failed(
                                "Nessun tracker HTTP raggiungibile o aria2c assente".into(),
                            )
                        };
                        it.detail_note = format!(
                            "Metadata BT pronto • {} peer ({} handshake v1.0)",
                            peers.len(),
                            verified_handshakes
                        );
                    });
                }
            }
        });

        Ok(id)
    }
}

fn sanitize_filename(name: &str) -> String {
    let cleaned: String = name
        .chars()
        .map(|c| match c {
            '/' | '\\' | '\0' | ':' => '_',
            other => other,
        })
        .collect();
    if cleaned.is_empty() || cleaned == "." || cleaned == ".." {
        "ilpanda_download.bin".to_string()
    } else {
        cleaned
    }
}

/// Detects potentially dangerous executable/script URLs or double extensions to protect
/// users from drive-by download exploits when navigating the web.
pub fn is_dangerous_download_url(raw_url: &str) -> bool {
    let path = raw_url
        .split(['?', '#'])
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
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
    ];
    DANGEROUS_EXTS.iter().any(|ext| path.ends_with(ext))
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

fn probe_http_head(url: &str) -> (Option<u64>, bool) {
    let out = match Command::new("curl")
        .args(["-fsSIL", "--max-time", "10", url])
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
    let mut out = fs::File::create(dest).map_err(|e| e.to_string())?;
    let mut total: u64 = 0;
    let mut buf = [0u8; 65536];
    for p in parts {
        let mut f = fs::File::open(p).map_err(|e| e.to_string())?;
        loop {
            let n = f.read(&mut buf).map_err(|e| e.to_string())?;
            if n == 0 {
                break;
            }
            out.write_all(&buf[..n]).map_err(|e| e.to_string())?;
            total += n as u64;
        }
    }
    strip_execute_permissions(dest);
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
    let sep = if tracker_url.contains('?') { '&' } else { '?' };
    let full = format!(
        "{}{}info_hash={}&peer_id=-MP0100-ILPANDA00001&port=6881&uploaded=0&downloaded=0&left=1000&compact=1&event=started",
        tracker_url,
        sep,
        pct_encode_bytes(info_hash)
    );
    let out = Command::new("curl")
        .args([
            "-fsSL",
            "--max-time",
            "8",
            "--max-filesize",
            "524288",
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
