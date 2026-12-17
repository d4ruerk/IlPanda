# Design Note: Canonical PSL & Schemeful Site Isolation (`PSL-1..4`)

- **Status:** Accepted (v1.1.0)
- **Owner / IP:** `d4ruerk` (clean-room original Rust implementation)
- **Target Module:** `crates/ilpanda-engine/src/psl.rs` & `OriginSiteIsolator`

## 1. Problem
In v1.0.0, `OriginSiteIsolator::extract_origin_key` naively took the last 2 dot-separated labels (`parts[len-2].parts[len-1]`). This caused severe isolation collisions:
- `a.example.co.uk` and `b.other.co.uk` collided on `co.uk`.
- `alice.github.io` and `bob.github.io` collided on `github.io`.
- `10.0.1.5` and `192.168.1.5` collided on `1.5`.
- `http://example.com` and `https://example.com` shared containers (no scheme separation).
- `example.com.` and `example.com` could collapse if normalized carelessly.
- All opaque origins (`about:blank`, `data:`, `file://`, malformed) shared `"opaque.origin"`.

## 2. Official Specifications & References
- Public Suffix List Format: <https://github.com/publicsuffix/list/wiki/Format>
- Canonical PSL Data (MPL-2.0): <https://publicsuffix.org/list/public_suffix_list.dat>
- Official PSL Test Vectors (CC0-1.0): <https://raw.githubusercontent.com/publicsuffix/list/master/tests/test_psl.txt>
- WHATWG HTML — Origins & Obtain a Site: <https://html.spec.whatwg.org/multipage/browsers.html#obtain-a-site>

## 3. Must Choice & Rationale
- Include unmodified `public_suffix_list.dat` (with MPL-2.0 header intact) in `crates/ilpanda-engine/data/` and `test_psl.txt` in `crates/ilpanda-engine/tests/data/` (GPL-3.0 Larger Work compatible per MPL-2.0 Sec. 3.3).
- Implement clean-room PSL matcher (`#![forbid(unsafe_code)]`) supporting ICANN + PRIVATE rules, wildcard `*.x`, exception `!x.y`, default `*`, IDN/Punycode normalization via isolated `to_ascii_host()`, and `OnceLock` + background `warm_up()`.
- Implement **PSL-1..4** in `OriginSiteIsolator`:
  - Key = `(space_id, scheme, registrable_domain_or_ip_with_trailing_dot_preserved)`.
  - Opaque origins mint unique per-call IDs (`opaque-<u64>`) via `AtomicU64`.
