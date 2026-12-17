//! Free Zero-Paywall RSS/Atom News Feed Reader for `panda://newtab`
//!
//! Fetches public RSS/Atom headlines only when explicitly opted-in by the user,
//! requiring zero API keys, zero accounts, and zero payments.
//!
//! Copyright (C) 2026 d4ruerk <https://github.com/d4ruerk/IlPanda>
//! Licensed under the GNU General Public License v3.0.

use serde::{Deserialize, Serialize};
use std::process::Command;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NewsItem {
    pub title: String,
    pub link: String,
    pub source: String,
    pub published: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NewsFeedSpec {
    pub key: &'static str,
    pub label: &'static str,
    pub url: &'static str,
    pub source_name: &'static str,
}

pub const NEWS_CATEGORIES: &[NewsFeedSpec] = &[
    NewsFeedSpec {
        key: "tecnologia",
        label: "Tecnologia",
        url: "https://www.ansa.it/sito/notizie/tecnologia/tecnologia_rss.xml",
        source_name: "ANSA Tech",
    },
    NewsFeedSpec {
        key: "italia",
        label: "Italia",
        url: "https://www.ansa.it/sito/notizie/cronaca/cronaca_rss.xml",
        source_name: "ANSA Italia",
    },
    NewsFeedSpec {
        key: "mondo",
        label: "Mondo",
        url: "https://www.ansa.it/sito/notizie/mondo/mondo_rss.xml",
        source_name: "ANSA Mondo",
    },
    NewsFeedSpec {
        key: "scienza",
        label: "Scienza",
        url: "https://www.ansa.it/canale_scienza/notizie/scienza_rss.xml",
        source_name: "ANSA Scienza",
    },
    NewsFeedSpec {
        key: "linux",
        label: "Linux",
        url: "https://www.phoronix.com/rss.php",
        source_name: "Phoronix",
    },
];

pub fn feed_for_category(category: &str) -> &'static NewsFeedSpec {
    let lower = category.trim().to_lowercase();
    NEWS_CATEGORIES
        .iter()
        .find(|c| c.key == lower)
        .unwrap_or(&NEWS_CATEGORIES[0])
}

fn decode_xml_entities(input: &str) -> String {
    let stripped = input
        .trim()
        .strip_prefix("<![CDATA[")
        .and_then(|s| s.strip_suffix("]]>"))
        .unwrap_or(input.trim());

    stripped
        .replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&apos;", "'")
        .replace("&#8217;", "'")
        .replace("&#8220;", "\"")
        .replace("&#8221;", "\"")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

fn extract_tag_text<'a>(block: &'a str, tag: &str) -> Option<&'a str> {
    let open_prefix = format!("<{}", tag);
    let close_tag = format!("</{}>", tag);
    let start_pos = block.find(&open_prefix)?;
    let after_prefix = &block[start_pos + open_prefix.len()..];
    let gt_rel = after_prefix.find('>')?;
    let content_start = start_pos + open_prefix.len() + gt_rel + 1;
    let end_rel = block[content_start..].find(&close_tag)?;
    Some(&block[content_start..content_start + end_rel])
}

fn extract_atom_link(block: &str) -> Option<String> {
    for part in block.split("<link") {
        let end = match part.find('>') {
            Some(pos) => pos,
            None => continue,
        };
        let attrs = &part[..end];
        if let Some(idx) = attrs.find("href=\"") {
            let rest = &attrs[idx + 6..];
            if let Some(q) = rest.find('"') {
                let candidate = &rest[..q];
                if candidate.starts_with("http://") || candidate.starts_with("https://") {
                    return Some(candidate.to_string());
                }
            }
        }
    }
    None
}

/// Parses RSS 2.0 (`<item>`) or Atom (`<entry>`) XML feeds without external XML crates.
pub fn parse_rss_xml(xml: &str, source_name: &str, max_items: usize) -> Vec<NewsItem> {
    let mut items = Vec::new();
    let is_rss = xml.contains("<item");
    let (open_tag, close_tag) = if is_rss {
        ("<item", "</item>")
    } else {
        ("<entry", "</entry>")
    };

    let mut cursor = xml;
    while items.len() < max_items {
        let Some(start) = cursor.find(open_tag) else {
            break;
        };
        let after_start = &cursor[start..];
        let Some(end_rel) = after_start.find(close_tag) else {
            break;
        };
        let block = &after_start[..end_rel + close_tag.len()];
        cursor = &after_start[end_rel + close_tag.len()..];

        let title = extract_tag_text(block, "title")
            .map(decode_xml_entities)
            .unwrap_or_default();
        let link = extract_tag_text(block, "link")
            .map(decode_xml_entities)
            .filter(|l| l.starts_with("http://") || l.starts_with("https://"))
            .or_else(|| extract_atom_link(block))
            .unwrap_or_default();
        let published = extract_tag_text(block, "pubDate")
            .or_else(|| extract_tag_text(block, "updated"))
            .map(decode_xml_entities)
            .unwrap_or_default();

        if !title.is_empty() && (link.starts_with("http://") || link.starts_with("https://")) {
            items.push(NewsItem {
                title,
                link,
                source: source_name.to_string(),
                published,
            });
        }
    }

    items
}

/// Fetches headlines synchronously via system `curl` without shell interpolation.
pub fn fetch_news_sync(category: &str, max_items: usize) -> Vec<NewsItem> {
    let spec = feed_for_category(category);
    let output = Command::new("curl")
        .args([
            "-fsSL",
            "--max-time",
            "4",
            "-A",
            "IlPanda/1.1.0 (RSS Reader)",
            spec.url,
        ])
        .output();

    let Ok(out) = output else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    let xml = String::from_utf8_lossy(&out.stdout);
    parse_rss_xml(&xml, spec.source_name, max_items)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_rss_and_atom_feeds() {
        let rss = r#"<rss><channel>
          <item>
            <title><![CDATA[Rust 1.100 &amp; Novita]]></title>
            <link>https://example.org/rust</link>
            <pubDate>Thu, 17 Dec 2026 10:00:00 GMT</pubDate>
          </item>
          <item>
            <title>Linux Kernel 6.x</title>
            <link>https://example.org/linux</link>
          </item>
        </channel></rss>"#;
        let items = parse_rss_xml(rss, "ANSA Tech", 6);
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].title, "Rust 1.100 & Novita");
        assert_eq!(items[0].link, "https://example.org/rust");
        assert_eq!(items[1].source, "ANSA Tech");

        let atom = r#"<feed>
          <entry>
            <title>Atom Headline</title>
            <link rel="alternate" href="https://example.org/atom"/>
            <updated>2026-12-17T10:00:00Z</updated>
          </entry>
        </feed>"#;
        let atom_items = parse_rss_xml(atom, "Phoronix", 6);
        assert_eq!(atom_items.len(), 1);
        assert_eq!(atom_items[0].link, "https://example.org/atom");
    }
}
