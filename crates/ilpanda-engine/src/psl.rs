//! Clean-Room Public Suffix List (PSL) Parser & eTLD+1 Resolver
//!
//! Built strictly from the official Public Suffix List Format specification:
//! <https://github.com/publicsuffix/list/wiki/Format>
//!
//! Loads both ICANN and PRIVATE sections from `data/public_suffix_list.dat`
//! and isolates host IDNA normalization behind `to_ascii_host()`.
//!
//! Copyright (C) 2026 d4ruerk <https://github.com/d4ruerk/IlPanda>
//! Licensed under the GNU General Public License v3.0.

#![forbid(unsafe_code)]

use std::borrow::Cow;
use std::collections::HashSet;
use std::sync::OnceLock;
use url::Host;

const PSL_RAW_DATA: &str = include_str!("../data/public_suffix_list.dat");

#[derive(Debug)]
struct PublicSuffixList {
    normal_rules: HashSet<Cow<'static, str>>,
    wildcard_rules: HashSet<Cow<'static, str>>,
    exception_rules: HashSet<Cow<'static, str>>,
}

static PSL_INSTANCE: OnceLock<PublicSuffixList> = OnceLock::new();

/// Spawns a background thread to parse and warm up the PSL lookup tables
/// without adding latency to UI startup.
pub fn warm_up() {
    if PSL_INSTANCE.get().is_some() {
        return;
    }
    let _ = std::thread::Builder::new()
        .name("must-psl-warmup".to_string())
        .spawn(|| {
            let _ = instance();
        });
}

fn instance() -> &'static PublicSuffixList {
    PSL_INSTANCE.get_or_init(|| PublicSuffixList::parse(PSL_RAW_DATA))
}

/// Isolated host normalization helper converting Unicode/IDN domains to lowercase ASCII Punycode.
/// Preserves trailing dot distinction when present in domain names (`PSL-2`).
pub fn to_ascii_host(raw_host: &str) -> Option<String> {
    let trimmed = raw_host.trim();
    if trimmed.is_empty() {
        return None;
    }
    // Strip IPv6 brackets if passed directly
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);

    // Reject obvious IP literals early or normalize them cleanly
    if let Ok(ip) = unbracketed.parse::<std::net::IpAddr>() {
        return Some(ip.to_string());
    }

    let has_trailing_dot = trimmed.ends_with('.');
    let without_trailing = if has_trailing_dot {
        &trimmed[..trimmed.len() - 1]
    } else {
        trimmed
    };
    if without_trailing.is_empty() || without_trailing.starts_with('.') {
        return None;
    }
    if without_trailing.split('.').any(|label| label.is_empty()) {
        return None;
    }

    match Host::parse(without_trailing).ok()? {
        Host::Domain(dom) => {
            let lower = dom.to_ascii_lowercase();
            if has_trailing_dot {
                Some(format!("{}.", lower))
            } else {
                Some(lower)
            }
        }
        Host::Ipv4(ip) => Some(ip.to_string()),
        Host::Ipv6(ip) => Some(ip.to_string()),
    }
}

fn normalize_rule_domain(raw_rule: &'static str) -> Option<Cow<'static, str>> {
    // Fast-path: ~95% of PSL rules are already lowercase ASCII with valid labels; borrow directly!
    if raw_rule.bytes().all(|b| {
        b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.' || b == b'_'
    }) && !raw_rule.starts_with('.')
        && !raw_rule.ends_with('.')
        && !raw_rule.contains("..")
    {
        return Some(Cow::Borrowed(raw_rule));
    }
    let mut parts = Vec::new();
    for label in raw_rule.split('.') {
        if label.is_empty() {
            return None;
        }
        if label == "*" {
            parts.push("*".to_string());
        } else {
            let ascii = to_ascii_host(label)?;
            parts.push(ascii);
        }
    }
    Some(Cow::Owned(parts.join(".")))
}

impl PublicSuffixList {
    fn parse(raw: &'static str) -> Self {
        let mut normal_rules = HashSet::with_capacity(11_000);
        let mut wildcard_rules = HashSet::with_capacity(512);
        let mut exception_rules = HashSet::with_capacity(64);

        for line in raw.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with("//") {
                continue;
            }
            // Per PSL Format spec: take first whitespace-delimited token
            let token = trimmed.split_whitespace().next().unwrap_or("");
            if token.is_empty() {
                continue;
            }

            if let Some(exc) = token.strip_prefix('!') {
                if let Some(norm) = normalize_rule_domain(exc) {
                    exception_rules.insert(norm);
                }
            } else if let Some(wild) = token.strip_prefix("*.") {
                if let Some(norm) = normalize_rule_domain(wild) {
                    wildcard_rules.insert(norm);
                }
            } else if token == "*" {
                wildcard_rules.insert(Cow::Borrowed(""));
            } else if let Some(norm) = normalize_rule_domain(token) {
                normal_rules.insert(norm);
            }
        }

        Self {
            normal_rules,
            wildcard_rules,
            exception_rules,
        }
    }

    /// Returns the number of rightmost labels belonging to the public suffix
    /// for a validated lowercase ASCII Punycode domain (without trailing dot).
    fn matching_suffix_label_count(&self, ascii_domain: &str) -> usize {
        let mut best_exception_labels: Option<usize> = None;
        let mut best_rule_labels: Option<usize> = None;

        // Scan suffixes right-to-left using rmatch_indices('.') with zero heap allocations.
        let mut dot_count = 0usize;
        for (dot_pos, _) in ascii_domain.rmatch_indices('.') {
            dot_count += 1;
            let suffix = &ascii_domain[dot_pos + 1..];
            let label_count = dot_count;
            if self.exception_rules.contains(suffix) && label_count > 1 {
                let exc_suffix_labels = label_count - 1;
                best_exception_labels = Some(
                    best_exception_labels
                        .map_or(exc_suffix_labels, |cur| cur.max(exc_suffix_labels)),
                );
            }
            if self.normal_rules.contains(suffix) {
                best_rule_labels =
                    Some(best_rule_labels.map_or(label_count, |cur| cur.max(label_count)));
            }
            // Wildcard `*.suffix` applies only because there is at least one label left of `dot_pos`.
            if self.wildcard_rules.contains(suffix) {
                let wild_labels = label_count + 1;
                best_rule_labels =
                    Some(best_rule_labels.map_or(wild_labels, |cur| cur.max(wild_labels)));
            }
        }

        let total_labels = dot_count + 1;
        // Check the full host itself against exception and normal rules
        // (cannot match `*.full_host` because there is no label to the left of full_host).
        if self.exception_rules.contains(ascii_domain) && total_labels > 1 {
            let exc_suffix_labels = total_labels - 1;
            best_exception_labels = Some(
                best_exception_labels.map_or(exc_suffix_labels, |cur| cur.max(exc_suffix_labels)),
            );
        }
        if self.normal_rules.contains(ascii_domain) {
            best_rule_labels =
                Some(best_rule_labels.map_or(total_labels, |cur| cur.max(total_labels)));
        }

        // PSL precedence: exception > longest normal/wildcard > default `*` (1 label)
        best_exception_labels
            .or(best_rule_labels)
            .unwrap_or(1)
            .min(total_labels)
    }
}

fn split_validated_domain(host: &str) -> Option<(String, String, bool)> {
    let trimmed = host.trim();
    if trimmed.is_empty() || trimmed.starts_with('.') {
        return None;
    }
    let has_trailing_dot = trimmed.ends_with('.');
    let without_trailing = if has_trailing_dot {
        &trimmed[..trimmed.len() - 1]
    } else {
        trimmed
    };
    if without_trailing.is_empty() || without_trailing.split('.').any(|l| l.is_empty()) {
        return None;
    }
    // IP addresses do not have a PSL registrable domain
    if without_trailing.parse::<std::net::IpAddr>().is_ok() {
        return None;
    }

    let ascii = to_ascii_host(without_trailing)?;
    if ascii.parse::<std::net::IpAddr>().is_ok() {
        return None;
    }
    let lower_orig = without_trailing.to_lowercase();
    // Ensure label counts match between lower_orig and ASCII Punycode
    if lower_orig.split('.').count() != ascii.split('.').count() {
        return None;
    }
    Some((lower_orig, ascii, has_trailing_dot))
}

/// Returns the rightmost `n` dot-separated labels from `domain`.
fn rightmost_labels(domain: &str, count: usize) -> Option<&str> {
    if count == 0 {
        return None;
    }
    let total = domain.bytes().filter(|&b| b == b'.').count() + 1;
    if count > total {
        return None;
    }
    if count == total {
        return Some(domain);
    }
    let mut seen = 0usize;
    for (idx, _) in domain.rmatch_indices('.') {
        seen += 1;
        if seen == count {
            return Some(&domain[idx + 1..]);
        }
    }
    None
}

/// Computes the public suffix for a domain (preserving Unicode if input was Unicode).
pub fn public_suffix(host: &str) -> Option<String> {
    let (lower_orig, ascii, has_trailing_dot) = split_validated_domain(host)?;
    let suffix_labels = instance().matching_suffix_label_count(&ascii);
    let suffix = rightmost_labels(&lower_orig, suffix_labels)?;
    if has_trailing_dot {
        Some(format!("{}.", suffix))
    } else {
        Some(suffix.to_string())
    }
}

/// Computes the registrable domain (eTLD+1) per the Public Suffix List specification.
/// Returns `None` if `host` is invalid, an IP literal, or equals/is under a public suffix.
/// Preserves Unicode labels when given Unicode input (matching `test_psl.txt` semantics).
pub fn registrable_domain(host: &str) -> Option<String> {
    let (lower_orig, ascii, has_trailing_dot) = split_validated_domain(host)?;
    let total_labels = ascii.bytes().filter(|&b| b == b'.').count() + 1;
    let suffix_labels = instance().matching_suffix_label_count(&ascii);
    if total_labels <= suffix_labels {
        return None;
    }
    let reg = rightmost_labels(&lower_orig, suffix_labels + 1)?;
    if has_trailing_dot {
        Some(format!("{}.", reg))
    } else {
        Some(reg.to_string())
    }
}

/// Computes the canonical ASCII Punycode registrable domain (eTLD+1) for site isolation.
pub fn registrable_domain_ascii(host: &str) -> Option<String> {
    let (_, ascii, has_trailing_dot) = split_validated_domain(host)?;
    let total_labels = ascii.bytes().filter(|&b| b == b'.').count() + 1;
    let suffix_labels = instance().matching_suffix_label_count(&ascii);
    if total_labels <= suffix_labels {
        return None;
    }
    let reg = rightmost_labels(&ascii, suffix_labels + 1)?;
    if has_trailing_dot {
        Some(format!("{}.", reg))
    } else {
        Some(reg.to_string())
    }
}
