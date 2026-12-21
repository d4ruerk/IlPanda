use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SearchEngineOption {
    pub name: String,
    pub search_url: String,
    pub privacy_rating: String,
    pub zero_tracking: bool,
}

pub fn get_privacy_search_engines() -> Vec<SearchEngineOption> {
    vec![
        SearchEngineOption {
            name: "DuckDuckGo".to_string(),
            search_url: "https://duckduckgo.com/?q=%s".to_string(),
            privacy_rating: "A+".to_string(),
            zero_tracking: true,
        },
        SearchEngineOption {
            name: "Brave Search".to_string(),
            search_url: "https://search.brave.com/search?q=%s".to_string(),
            privacy_rating: "A+".to_string(),
            zero_tracking: true,
        },
        SearchEngineOption {
            name: "Qwant".to_string(),
            search_url: "https://www.qwant.com/?q=%s".to_string(),
            privacy_rating: "A".to_string(),
            zero_tracking: true,
        },
        SearchEngineOption {
            name: "Ecosia".to_string(),
            search_url: "https://www.ecosia.org/search?q=%s".to_string(),
            privacy_rating: "A".to_string(),
            zero_tracking: true,
        },
    ]
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExportableUserData {
    pub profile_id: String,
    pub exported_at_utc: String,
    pub bookmarks: Vec<BookmarkItem>,
    pub history: Vec<HistoryItem>,
    pub preferences: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BookmarkItem {
    pub title: String,
    pub url: String,
    pub date_added: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HistoryItem {
    pub title: String,
    pub url: String,
    pub last_visit: String,
    pub visit_count: u32,
}

fn html_escape_strict(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

fn safe_export_href(raw: &str) -> String {
    let trimmed = raw.trim();
    let lower: String = trimmed
        .chars()
        .filter(|c| !c.is_control() && !c.is_whitespace())
        .collect::<String>()
        .to_ascii_lowercase();
    // BUG-142: Allow strictly http:// and https:// in exported bookmarks (never panda://action/)
    if lower.starts_with("http://") || lower.starts_with("https://") {
        html_escape_strict(trimmed)
    } else {
        "#blocked-unsafe-scheme".to_string()
    }
}

fn csv_escape_cell(input: &str) -> String {
    let needs_prefix = input
        .chars()
        .next()
        .is_some_and(|c| matches!(c, '=' | '+' | '-' | '@' | '\t' | '\r'));
    let neutralized = if needs_prefix {
        format!("'{}", input)
    } else {
        input.to_string()
    };
    neutralized.replace('"', "\"\"")
}

/// Export user profile data in GDPR Art. 20 standard formats (JSON, HTML, CSV).
/// Only tightens permissions on newly created export directories, never mutating pre-existing
/// shared parent directories like `~/Downloads` (M-13).
pub fn export_profile_gdpr(data: &ExportableUserData, export_dir: &Path) -> anyhow::Result<()> {
    // BUG-141: Create export_dir with 0o700 atomically via DirBuilderExt (no TOCTOU window)
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        let mut b = fs::DirBuilder::new();
        b.recursive(true).mode(0o700);
        b.create(export_dir)?;
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(export_dir)?;
    }

    // 1. Export JSON
    let json_str = serde_json::to_string_pretty(data)?;
    write_private_export(&export_dir.join("gdpr_export.json"), json_str.as_bytes())?;

    // 2. Export HTML (Human-readable Netscape Bookmarks standard, XSS-escaped & scheme-filtered)
    let mut html_str = String::from("<!DOCTYPE NETSCAPE-Bookmark-file-1>\n<META HTTP-EQUIV=\"Content-Type\" CONTENT=\"text/html; charset=UTF-8\">\n<TITLE>Bookmarks - IlPanda</TITLE>\n<H1>Bookmarks</H1>\n<DL><p>\n");
    for bm in &data.bookmarks {
        html_str.push_str(&format!(
            "  <DT><A HREF=\"{}\">{}</A>\n",
            safe_export_href(&bm.url),
            html_escape_strict(&bm.title)
        ));
    }
    html_str.push_str("</DL><p>\n");
    write_private_export(&export_dir.join("bookmarks.html"), html_str.as_bytes())?;

    // 3. Export CSV (Tabular data portability, formula-injection neutralized)
    let mut csv_str = String::from("Type,Title,URL,Date,VisitCount\n");
    for bm in &data.bookmarks {
        csv_str.push_str(&format!(
            "Bookmark,\"{}\",\"{}\",\"{}\",0\n",
            csv_escape_cell(&bm.title),
            csv_escape_cell(&bm.url),
            csv_escape_cell(&bm.date_added)
        ));
    }
    for h in &data.history {
        csv_str.push_str(&format!(
            "History,\"{}\",\"{}\",\"{}\",{}\n",
            csv_escape_cell(&h.title),
            csv_escape_cell(&h.url),
            csv_escape_cell(&h.last_visit),
            h.visit_count
        ));
    }
    write_private_export(
        &export_dir.join("history_and_bookmarks.csv"),
        csv_str.as_bytes(),
    )?;

    Ok(())
}

fn write_private_export(path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    use std::io::Write;
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    Ok(())
}

/// GDPR Art. 17 "Distruggi tutti i miei dati" (1-Click Data Shredding)
/// Never follows symlinks; overwrites regular files with CSPRNG bytes + zero pass before unlinking.
/// Note (L-11): On CoW filesystems (Btrfs/ZFS/APFS) or SSDs with wear-leveling, logical overwrites
/// do not guarantee physical erasure of previous blocks; full-disk encryption is recommended.
pub fn shred_directory(path: &Path) -> anyhow::Result<()> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e.into()),
    };

    if meta.file_type().is_symlink() {
        fs::remove_file(path)?;
        return Ok(());
    }

    let mut last_err: Option<anyhow::Error> = None;
    if meta.is_dir() {
        match fs::read_dir(path) {
            Ok(entries) => {
                for entry in entries {
                    match entry {
                        Ok(ent) => {
                            if let Err(e) = shred_directory(&ent.path()) {
                                last_err = Some(e);
                            }
                        }
                        Err(e) => last_err = Some(e.into()),
                    }
                }
            }
            Err(e) => last_err = Some(e.into()),
        }
        if let Err(e) = fs::remove_dir(path) {
            last_err = Some(e.into());
        }
    } else if let Err(e) = shred_file(path) {
        last_err = Some(e);
    }

    match last_err {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

fn shred_file(path: &Path) -> anyhow::Result<()> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink() {
        fs::remove_file(path)?;
        return Ok(());
    }
    let len = metadata.len();
    if len > 0 {
        let buf_len = len.min(256 * 1024) as usize;
        let mut rand_buf = vec![0u8; buf_len];
        let mut file = fs::OpenOptions::new().write(true).open(path)?;
        use std::io::{Seek, SeekFrom, Write};

        // Pass 1: CSPRNG random bytes
        let mut written = 0u64;
        while written < len {
            let chunk_len = ((len - written) as usize).min(rand_buf.len());
            crate::crypto::try_generate_random_bytes(&mut rand_buf[..chunk_len])
                .map_err(|e| anyhow::anyhow!(e))?;
            file.write_all(&rand_buf[..chunk_len])?;
            written += chunk_len as u64;
        }
        file.sync_all()?;

        // Pass 2: zero-fill
        file.seek(SeekFrom::Start(0))?;
        rand_buf.fill(0u8);
        written = 0;
        while written < len {
            let chunk_len = ((len - written) as usize).min(rand_buf.len());
            file.write_all(&rand_buf[..chunk_len])?;
            written += chunk_len as u64;
        }
        file.sync_all()?;
    }
    fs::remove_file(path)?;
    Ok(())
}
