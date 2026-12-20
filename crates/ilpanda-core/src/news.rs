//! Free Zero-Paywall Global RSS/Atom News Feed Reader for `panda://newtab`
//!
//! Fetches public international and regional RSS/Atom headlines only when
//! explicitly activated or scrolled to by the user, with 15-minute TTL caching
//! to avoid network spam, requiring zero API keys and zero payments.
//!
//! Copyright (C) 2026 d4ruerk <https://github.com/d4ruerk/IlPanda>
//! Licensed under the GNU General Public License v3.0.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::process::Command;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

pub const NEWS_REFRESH_INTERVAL_SECS: u64 = 900; // 15 minutes

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct NewsItem {
    pub title: String,
    pub link: String,
    pub source: String,
    pub published: String,
    pub image_url: Option<String>,
    pub summary: String,
    pub category: String,
}

impl Default for NewsItem {
    fn default() -> Self {
        Self {
            title: String::new(),
            link: String::new(),
            source: String::new(),
            published: String::new(),
            image_url: None,
            summary: String::new(),
            category: "mondo".to_string(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NewsFeedSpec {
    pub key: &'static str,
    pub label: &'static str,
    pub url: &'static str,
    pub source_name: &'static str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NewsLanguageSpec {
    pub code: &'static str,
    pub label: &'static str,
}

pub const NEWS_LANGUAGES: &[NewsLanguageSpec] = &[
    NewsLanguageSpec {
        code: "int",
        label: "Internazionale",
    },
    NewsLanguageSpec {
        code: "it",
        label: "Italiano",
    },
    NewsLanguageSpec {
        code: "de",
        label: "Deutsch",
    },
    NewsLanguageSpec {
        code: "fr",
        label: "Français",
    },
    NewsLanguageSpec {
        code: "es",
        label: "Español",
    },
];

pub const NEWS_CATEGORIES: &[NewsFeedSpec] = &[
    NewsFeedSpec {
        key: "mondo",
        label: "Mondo",
        url: "https://feeds.bbci.co.uk/news/world/rss.xml",
        source_name: "BBC World",
    },
    NewsFeedSpec {
        key: "tecnologia",
        label: "Tecnologia",
        url: "https://feeds.arstechnica.com/arstechnica/technology-lab",
        source_name: "Ars Technica",
    },
    NewsFeedSpec {
        key: "scienza",
        label: "Scienza",
        url: "https://feeds.bbci.co.uk/news/science_and_environment/rss.xml",
        source_name: "BBC Science",
    },
    NewsFeedSpec {
        key: "economia",
        label: "Economia",
        url: "https://feeds.bbci.co.uk/news/business/rss.xml",
        source_name: "BBC Business",
    },
    NewsFeedSpec {
        key: "cultura",
        label: "Cultura",
        url: "https://feeds.npr.org/1008/rss.xml",
        source_name: "NPR Culture",
    },
    NewsFeedSpec {
        key: "sport",
        label: "Sport",
        url: "https://feeds.bbci.co.uk/sport/rss.xml",
        source_name: "BBC Sport",
    },
    NewsFeedSpec {
        key: "salute",
        label: "Salute",
        url: "https://feeds.bbci.co.uk/news/health/rss.xml",
        source_name: "BBC Health",
    },
    NewsFeedSpec {
        key: "gaming",
        label: "Gaming",
        url: "https://www.gamespot.com/feeds/mashup/",
        source_name: "GameSpot",
    },
    NewsFeedSpec {
        key: "opensource",
        label: "Open Source",
        url: "https://www.phoronix.com/rss.php",
        source_name: "Phoronix",
    },
];

pub fn feed_for_category(category: &str) -> &'static NewsFeedSpec {
    let lower = category.trim().to_lowercase();
    let normalized = match lower.as_str() {
        "italia" => "mondo",
        "linux" => "opensource",
        other => other,
    };
    NEWS_CATEGORIES
        .iter()
        .find(|c| c.key == normalized)
        .unwrap_or(&NEWS_CATEGORIES[0])
}

pub fn feed_for_category_and_lang(category: &str, lang: &str) -> NewsFeedSpec {
    let base = *feed_for_category(category);
    match (lang.trim().to_lowercase().as_str(), base.key) {
        ("it", "mondo") => NewsFeedSpec {
            url: "https://www.ansa.it/sito/notizie/mondo/mondo_rss.xml",
            source_name: "ANSA Mondo",
            ..base
        },
        ("it", "tecnologia") => NewsFeedSpec {
            url: "https://www.ansa.it/sito/notizie/tecnologia/tecnologia_rss.xml",
            source_name: "ANSA Tech",
            ..base
        },
        ("it", "scienza") => NewsFeedSpec {
            url: "https://www.ansa.it/canale_scienza/notizie/scienza_rss.xml",
            source_name: "ANSA Scienza",
            ..base
        },
        ("it", "economia") => NewsFeedSpec {
            url: "https://www.ansa.it/sito/notizie/economia/economia_rss.xml",
            source_name: "ANSA Economia",
            ..base
        },
        ("it", "cultura") => NewsFeedSpec {
            url: "https://www.ansa.it/sito/notizie/cultura/cultura_rss.xml",
            source_name: "ANSA Cultura",
            ..base
        },
        ("it", "sport") => NewsFeedSpec {
            url: "https://www.ansa.it/sito/notizie/sport/sport_rss.xml",
            source_name: "ANSA Sport",
            ..base
        },
        ("it", "salute") => NewsFeedSpec {
            url: "https://www.ansa.it/canale_saluteebenessere/notizie/saluteebenessere_rss.xml",
            source_name: "ANSA Salute",
            ..base
        },
        ("de", "mondo") => NewsFeedSpec {
            url: "https://www.tagesschau.de/ausland/index~rss2.xml",
            source_name: "Tagesschau",
            ..base
        },
        ("de", "economia") => NewsFeedSpec {
            url: "https://www.tagesschau.de/wirtschaft/index~rss2.xml",
            source_name: "Tagesschau Wirtschaft",
            ..base
        },
        ("fr", "mondo") => NewsFeedSpec {
            url: "https://www.france24.com/fr/monde/rss",
            source_name: "France 24",
            ..base
        },
        ("fr", "tecnologia") => NewsFeedSpec {
            url: "https://www.france24.com/fr/eco-tech/rss",
            source_name: "France 24 Tech",
            ..base
        },
        ("es", "mondo") => NewsFeedSpec {
            url: "https://feeds.elpais.com/mrss-s/pages/ep/site/elpais.com/section/internacional/portada",
            source_name: "El País",
            ..base
        },
        ("es", "tecnologia") => NewsFeedSpec {
            url: "https://feeds.elpais.com/mrss-s/pages/ep/site/elpais.com/section/tecnologia/portada",
            source_name: "El País Tech",
            ..base
        },
        _ => base,
    }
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
        .replace("&nbsp;", " ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

fn strip_html_tags(input: &str) -> String {
    let trimmed = input
        .trim()
        .strip_prefix("<![CDATA[")
        .and_then(|s| s.strip_suffix("]]>"))
        .unwrap_or(input);
    let mut out = String::with_capacity(trimmed.len());
    let mut in_tag = false;
    for ch in trimmed.chars() {
        match ch {
            '<' => in_tag = true,
            '>' => {
                in_tag = false;
                out.push(' ');
            }
            _ if !in_tag => out.push(ch),
            _ => {}
        }
    }
    decode_xml_entities(&out)
        .chars()
        .take(150)
        .collect::<String>()
        .trim()
        .to_string()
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

fn extract_attr_value(tag_fragment: &str, attr: &str) -> Option<String> {
    for quote in ['"', '\''] {
        let needle = format!("{}={}", attr, quote);
        if let Some(pos) = tag_fragment.find(&needle) {
            let rest = &tag_fragment[pos + needle.len()..];
            if let Some(end) = rest.find(quote) {
                return Some(rest[..end].trim().to_string());
            }
        }
    }
    None
}

fn upscale_news_image_url(url: &str) -> String {
    let mut s = url.trim().replace("&amp;", "&");
    if let Some(rest) = s.strip_prefix("http://") {
        s = format!("https://{}", rest);
    }
    // Upscale low-resolution BBC RSS thumbnails to crisp 976px
    if s.contains("ichef.bbci.co.uk/") {
        for small in [
            "/news/240/",
            "/news/320/",
            "/news/480/",
            "/ace/standard/240/",
            "/ace/standard/320/",
            "/ace/standard/480/",
        ] {
            if s.contains(small) {
                s = s.replace(
                    small,
                    &small
                        .replace("240", "976")
                        .replace("320", "976")
                        .replace("480", "976"),
                );
            }
        }
    }
    s
}

fn is_tracking_pixel(url: &str, width: u32) -> bool {
    if width > 0 && width <= 16 {
        return true;
    }
    let l = url.to_ascii_lowercase();
    l.contains("feedburner")
        || l.contains("doubleclick")
        || l.contains("/pixel")
        || l.contains("spacer.")
        || l.contains("1x1")
        || l.contains("transparent.gif")
}

fn validate_https_image(url: String) -> Option<String> {
    let upgraded = upscale_news_image_url(&url);
    if upgraded.starts_with("https://") && !is_tracking_pixel(&upgraded, 0) {
        Some(upgraded)
    } else {
        None
    }
}

fn push_image_candidate(out: &mut Vec<(u32, String)>, frag: &str, attr_names: &[&str]) {
    let width = extract_attr_value(frag, "width")
        .and_then(|w| w.trim_end_matches("px").parse::<u32>().ok())
        .unwrap_or(0);
    for attr in attr_names {
        if let Some(raw_url) = extract_attr_value(frag, attr) {
            let upgraded = upscale_news_image_url(&raw_url);
            if upgraded.starts_with("https://") && !is_tracking_pixel(&upgraded, width) {
                out.push((width, upgraded));
                break;
            }
        }
    }
}

fn extract_item_image(block: &str) -> Option<String> {
    let mut candidates: Vec<(u32, String)> = Vec::new();
    // Scan every <media:content / <media:thumbnail / <enclosure / <img occurrence
    for tag in ["<media:content", "<media:thumbnail"] {
        let mut offset = 0;
        while let Some(rel) = block[offset..].find(tag) {
            let start = offset + rel;
            let Some(end_rel) = block[start..].find('>') else {
                break;
            };
            push_image_candidate(&mut candidates, &block[start..start + end_rel], &["url"]);
            offset = start + end_rel + 1;
        }
    }
    {
        let mut offset = 0;
        while let Some(rel) = block[offset..].find("<enclosure") {
            let start = offset + rel;
            let Some(end_rel) = block[start..].find('>') else {
                break;
            };
            let frag = &block[start..start + end_rel];
            let mime = extract_attr_value(frag, "type").unwrap_or_default();
            if mime.is_empty() || mime.starts_with("image/") {
                push_image_candidate(&mut candidates, frag, &["url"]);
            }
            offset = start + end_rel + 1;
        }
    }
    let unescaped = block
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'");
    {
        let mut offset = 0;
        while let Some(rel) = unescaped[offset..].find("<img") {
            let start = offset + rel;
            let Some(end_rel) = unescaped[start..].find('>') else {
                break;
            };
            push_image_candidate(
                &mut candidates,
                &unescaped[start..start + end_rel],
                &["data-src", "src"],
            );
            offset = start + end_rel + 1;
        }
    }
    if let Some((_, best_url)) = candidates.into_iter().max_by_key(|(w, _)| {
        // Prefer explicitly sized large images over unknown-size thumbnails
        if *w > 0 {
            *w
        } else {
            100
        }
    }) {
        return validate_https_image(best_url);
    }
    None
}

/// Parses RSS 2.0 (`<item>`) or Atom (`<entry>`) XML feeds without external XML crates.
pub fn parse_rss_xml(xml: &str, source_name: &str, max_items: usize) -> Vec<NewsItem> {
    parse_rss_xml_with_category(xml, source_name, "mondo", max_items)
}

pub fn parse_rss_xml_with_category(
    xml: &str,
    source_name: &str,
    category: &str,
    max_items: usize,
) -> Vec<NewsItem> {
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
            .or_else(|| extract_tag_text(block, "published"))
            .map(decode_xml_entities)
            .unwrap_or_default();
        let summary = extract_tag_text(block, "description")
            .or_else(|| extract_tag_text(block, "summary"))
            .or_else(|| extract_tag_text(block, "content"))
            .map(strip_html_tags)
            .unwrap_or_default();
        let image_url = extract_item_image(block);

        if !title.is_empty() && (link.starts_with("http://") || link.starts_with("https://")) {
            items.push(NewsItem {
                title,
                link,
                source: source_name.to_string(),
                published,
                image_url,
                summary,
                category: category.to_string(),
            });
        }
    }

    items
}

struct CachedFeed {
    fetched_at: Instant,
    items: Vec<NewsItem>,
}

static NEWS_CACHE: OnceLock<Mutex<HashMap<(String, String), CachedFeed>>> = OnceLock::new();

fn news_cache() -> &'static Mutex<HashMap<(String, String), CachedFeed>> {
    NEWS_CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Fetches global headlines via system `curl` without shell interpolation, backed by a 15-minute TTL cache.
pub fn fetch_news_cached(
    category: &str,
    lang: &str,
    max_items: usize,
    force_refresh: bool,
) -> Vec<NewsItem> {
    let spec = feed_for_category_and_lang(category, lang);
    let cache_key = (spec.key.to_string(), lang.trim().to_lowercase());
    let ttl = Duration::from_secs(NEWS_REFRESH_INTERVAL_SECS);

    if !force_refresh {
        if let Ok(guard) = news_cache().lock() {
            if let Some(cached) = guard.get(&cache_key) {
                if cached.fetched_at.elapsed() < ttl {
                    return cached.items.iter().take(max_items).cloned().collect();
                }
            }
        }
    }

    let ua = format!("IlPanda/{} (Privacy RSS Reader)", crate::version());
    let fetch_one = |url: &str, src_name: &str, cat_key: &str, cap: usize| -> Vec<NewsItem> {
        let output = Command::new("curl")
            .args([
                "-fsSL",
                "--proto",
                "=https",
                "--proto-redir",
                "=https",
                "--max-redirs",
                "2",
                "--max-filesize",
                "2097152",
                "--connect-timeout",
                "5",
                "--max-time",
                "8",
                "-A",
                &ua,
                "--",
                url,
            ])
            .output();
        match output {
            Ok(out) if out.status.success() => {
                let xml = String::from_utf8_lossy(&out.stdout);
                parse_rss_xml_with_category(&xml, src_name, cat_key, cap)
            }
            _ => Vec::new(),
        }
    };

    let target_cap = max_items.max(60);
    let mut items = fetch_one(spec.url, spec.source_name, spec.key, target_cap);

    // Aggregate a secondary category/international feed if primary yields fewer than 45 headlines
    // so 15-item infinite scrolling always has multiple pages of news.
    if items.len() < 45 {
        let fallback_spec = match spec.key {
            "mondo" => NEWS_CATEGORIES.iter().find(|c| c.key == "tecnologia"),
            "tecnologia" => NEWS_CATEGORIES.iter().find(|c| c.key == "opensource"),
            "scienza" => NEWS_CATEGORIES.iter().find(|c| c.key == "tecnologia"),
            _ => NEWS_CATEGORIES.iter().find(|c| c.key == "mondo"),
        };
        if let Some(fb) = fallback_spec {
            if fb.url != spec.url {
                let mut seen: std::collections::HashSet<String> =
                    items.iter().map(|i| i.link.clone()).collect();
                for extra in fetch_one(fb.url, fb.source_name, spec.key, target_cap) {
                    if seen.insert(extra.link.clone()) {
                        items.push(extra);
                        if items.len() >= target_cap {
                            break;
                        }
                    }
                }
            }
        }
    }

    if !items.is_empty() {
        if let Ok(mut guard) = news_cache().lock() {
            guard.insert(
                cache_key,
                CachedFeed {
                    fetched_at: Instant::now(),
                    items: items.clone(),
                },
            );
        }
    } else if let Ok(guard) = news_cache().lock() {
        if let Some(stale) = guard.get(&cache_key) {
            return stale.items.iter().take(max_items).cloned().collect();
        }
    }

    items.into_iter().take(max_items).collect()
}

/// Ranks news items locally (zero cloud) by matching category and title keywords
/// against the user's on-device interest scores.
pub fn rank_news_for_interests(
    items: &mut [NewsItem],
    scores: &std::collections::HashMap<String, u32>,
) {
    if scores.is_empty() {
        return;
    }
    items.sort_by(|a, b| {
        let sa = scores
            .get(&a.category.to_ascii_lowercase())
            .copied()
            .unwrap_or(0)
            + scores
                .iter()
                .filter(|(k, _)| k.len() >= 4 && a.title.to_lowercase().contains(k.as_str()))
                .map(|(_, v)| *v)
                .sum::<u32>();
        let sb = scores
            .get(&b.category.to_ascii_lowercase())
            .copied()
            .unwrap_or(0)
            + scores
                .iter()
                .filter(|(k, _)| k.len() >= 4 && b.title.to_lowercase().contains(k.as_str()))
                .map(|(_, v)| *v)
                .sum::<u32>();
        sb.cmp(&sa)
    });
}

/// Legacy wrapper kept for callers targeting default international language.
pub fn fetch_news_sync(category: &str, max_items: usize) -> Vec<NewsItem> {
    fetch_news_cached(category, "int", max_items, false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_rss_atom_and_images() {
        let rss = r#"<rss><channel>
          <item>
            <title><![CDATA[Rust 1.100 &amp; News]]></title>
            <link>https://example.org/rust</link>
            <description><![CDATA[<p>Memory safe browser architecture.</p>]]></description>
            <media:thumbnail url="https://cdn.example.org/rust.jpg"/>
            <pubDate>Thu, 17 Dec 2026 10:00:00 GMT</pubDate>
          </item>
          <item>
            <title>Linux Kernel 6.x</title>
            <link>https://example.org/linux</link>
            <enclosure url="http://cdn.example.org/kernel.png" type="image/png" length="1024"/>
          </item>
        </channel></rss>"#;
        let items = parse_rss_xml_with_category(rss, "BBC World", "mondo", 12);
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].title, "Rust 1.100 & News");
        assert_eq!(items[0].link, "https://example.org/rust");
        assert_eq!(
            items[0].image_url.as_deref(),
            Some("https://cdn.example.org/rust.jpg")
        );
        assert_eq!(items[0].summary, "Memory safe browser architecture.");
        assert_eq!(
            items[1].image_url.as_deref(),
            Some("https://cdn.example.org/kernel.png")
        );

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

    #[test]
    fn supports_global_categories_and_languages() {
        assert!(NEWS_CATEGORIES.len() >= 8);
        assert_eq!(feed_for_category("opensource").key, "opensource");
        assert_eq!(
            feed_for_category_and_lang("mondo", "int").source_name,
            "BBC World"
        );
        assert_eq!(
            feed_for_category_and_lang("mondo", "it").source_name,
            "ANSA Mondo"
        );
        assert_eq!(
            feed_for_category_and_lang("mondo", "de").source_name,
            "Tagesschau"
        );
    }

    #[test]
    fn picks_highest_width_image_upscales_bbc_and_skips_pixels() {
        let xml = r#"<rss><channel><item>
          <title>HD Test</title>
          <link>https://bbc.co.uk/news/1</link>
          <media:thumbnail width="240" url="http://ichef.bbci.co.uk/news/240/cpsprodpb/a.jpg"/>
          <media:content width="1" url="https://tracker.example/1x1.gif"/>
          <media:content width="800" url="http://ichef.bbci.co.uk/news/480/cpsprodpb/big.jpg"/>
          <description>&lt;img src="https://cdn.example/small.jpg" width="60"/&gt;</description>
        </item></channel></rss>"#;
        let items = parse_rss_xml(xml, "BBC", 5);
        assert_eq!(items.len(), 1);
        assert_eq!(
            items[0].image_url.as_deref(),
            Some("https://ichef.bbci.co.uk/news/976/cpsprodpb/big.jpg")
        );
    }
}
