# Intellectual Property & Clean-Room Provenance (`L. 633/1941`)

- **Project:** `d4ruerk/IlPanda` (`io.github.d4ruerk.IlPanda`)
- **Author & Sole Copyright Holder:** `d4ruerk`
- **License:** GNU General Public License v3.0 or later (`GPL-3.0-or-later`)

## Clean-Room Development Methodology
1. **Standards-First Engineering:** Engine components (`psl.rs`, `OriginSiteIsolator`, `MustShieldEngine`, `MustAntiFingerprintEngine`, `must-render-api`, `must-ipc`, `must-extensions`, `crypto.rs`) are original Rust code written directly from public technical specifications (WHATWG HTML/Origins, Public Suffix List Format, RFC 8439, RFC 6070, W3C WebExtensions).
2. **Conceptual UI Inspiration Only:** Workspace layout ergonomics and serene UI refinements in v1.1.0 were guided strictly at the conceptual product level. Zero lines of third-party code, CSS stylesheets, XUL/XHTML templates, images, or localization strings from any external browser project were copied or adapted into IlPanda.
3. **Standard Public Data:** Only canonical `public_suffix_list.dat` (MPL-2.0) and `test_psl.txt` (CC0-1.0) are included unmodified with intact license headers as documented in [NOTICE](../NOTICE) and `crates/ilpanda-engine/data/README.md`.
