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

/// Export user profile data in GDPR Art. 20 standard formats (JSON, HTML, CSV)
pub fn export_profile_gdpr(data: &ExportableUserData, export_dir: &Path) -> anyhow::Result<()> {
    fs::create_dir_all(export_dir)?;

    // 1. Export JSON
    let json_str = serde_json::to_string_pretty(data)?;
    fs::write(export_dir.join("gdpr_export.json"), json_str)?;

    // 2. Export HTML (Human-readable Netscape Bookmarks standard)
    let mut html_str = String::from("<!DOCTYPE NETSCAPE-Bookmark-file-1>\n<META HTTP-EQUIV=\"Content-Type\" CONTENT=\"text/html; charset=UTF-8\">\n<TITLE>Bookmarks - IlPanda</TITLE>\n<H1>Bookmarks</H1>\n<DL><p>\n");
    for bm in &data.bookmarks {
        html_str.push_str(&format!("  <DT><A HREF=\"{}\">{}</A>\n", bm.url, bm.title));
    }
    html_str.push_str("</DL><p>\n");
    fs::write(export_dir.join("bookmarks.html"), html_str)?;

    // 3. Export CSV (Tabular data portability)
    let mut csv_str = String::from("Type,Title,URL,Date,VisitCount\n");
    for bm in &data.bookmarks {
        csv_str.push_str(&format!(
            "Bookmark,\"{}\",\"{}\",\"{}\",0\n",
            bm.title.replace('"', "\"\""),
            bm.url,
            bm.date_added
        ));
    }
    for h in &data.history {
        csv_str.push_str(&format!(
            "History,\"{}\",\"{}\",\"{}\",{}\n",
            h.title.replace('"', "\"\""),
            h.url,
            h.last_visit,
            h.visit_count
        ));
    }
    fs::write(export_dir.join("history_and_bookmarks.csv"), csv_str)?;

    Ok(())
}

/// GDPR Art. 17 "Distruggi tutti i miei dati" (1-Click Data Shredding)
/// Recursively overwrites all files with random/zero bytes before unlinking them.
pub fn shred_directory(path: &Path) -> anyhow::Result<()> {
    if !path.exists() {
        return Ok(());
    }

    if path.is_dir() {
        for entry in fs::read_dir(path)? {
            let entry = entry?;
            let sub_path = entry.path();
            if sub_path.is_dir() {
                shred_directory(&sub_path)?;
            } else {
                shred_file(&sub_path)?;
            }
        }
        let _ = fs::remove_dir(path);
    } else {
        shred_file(path)?;
    }

    Ok(())
}

fn shred_file(path: &Path) -> anyhow::Result<()> {
    let metadata = fs::metadata(path)?;
    let len = metadata.len();
    if len > 0 {
        // Overwrite pass 1: random / pattern
        let zeros = vec![0xAAu8; len.min(1024 * 1024) as usize];
        let mut written = 0;
        let mut file = fs::OpenOptions::new().write(true).open(path)?;
        use std::io::Write;
        while written < len {
            let chunk_len = ((len - written) as usize).min(zeros.len());
            file.write_all(&zeros[..chunk_len])?;
            written += chunk_len as u64;
        }
        file.sync_all()?;
    }
    fs::remove_file(path)?;
    Ok(())
}
