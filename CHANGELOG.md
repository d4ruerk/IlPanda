# Changelog

All notable changes to **IlPanda** are documented in this file following [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/lang/en/).

## [1.1.0] - 2026-12-17

### New Features & Improvements
- **Architecture, FFI Confinement & Rendering Abstraction:** Centralized OS syscalls and WebKit FFI in `must-sys`, added `#![forbid(unsafe_code)]` across workspace crates, and introduced `must-render-api`, `must-backend-webkit`, `must-ipc`, and schemeful PSL Site Isolation (`crates/must-sys/`, `crates/must-render-api/`, `crates/must-backend-webkit/`, `crates/must-ipc/`, `crates/ilpanda-engine/src/psl.rs`).
- **Cohesive UI Redesign, Smart Startup & Native WebApps:** Unified dark surface theme across all screens, first-run onboarding and multi-profile startup logic, URL-bar site permissions lock, AdBlock naming, zero-junk default profiles/bookmarks, and chromeless native desktop WebApp runtime (`crates/ilpanda-ui/`, `crates/ilpanda-app/src/gui.rs`, `crates/ilpanda-webapp/`, `crates/ilpanda-core/src/profile.rs`).
- **Low-RAM Optimization & 15-Tab Active Suspension:** Added configurable active tab limit (`max_active_tabs = 15`), automatic LRU background tab suspension, compact release profile (`opt-level = "s"`, LTO), and stricter WebKit memory pressure controls (`crates/ilpanda-engine/`, `crates/ilpanda-core/src/config.rs`, `crates/must-sys/src/webkit.rs`, `Cargo.toml`).
- **Local DOM Page Translator & Free RSS News Dock:** Built privacy-first in-place DOM `TreeWalker` translation preserving original URLs (built-in English plus downloadable language packs in settings) and optional zero-cost RSS/Atom news dock on `panda://newtab` (`crates/ilpanda-core/src/translator.rs`, `crates/ilpanda-core/src/news.rs`, `crates/ilpanda-ui/`, `crates/ilpanda-app/src/gui.rs`).
- **Security Hardening & Multi-Platform Release Automation:** Enforced OS CSPRNG (`CRY-1..6`), Landlock/`PR_SET_NO_NEW_PRIVS` daemon confinement, anti-fingerprinting hardening, and automated GitHub Actions builds for Linux/CachyOS Flatpak, Windows 11 Portable, and macOS (`crates/ilpanda-core/src/crypto.rs`, `crates/ilpanda-vaultd/`, `crates/ilpanda-sandbox/`, `.github/workflows/release.yml`, `scripts/generate_release_notes.py`).

## [1.0.0] - 2026-12-12
- Initial release of IlPanda Browser with the Must architecture, adaptive UI, and `.crx`/`.xpi` extension runtime.
