# Design Note: v1.1.0 Serene Workspace UI Aesthetic (100% Clean-Room)

- **Status:** Accepted (v1.1.0)
- **Owner / IP:** `d4ruerk` (100% original HTML/CSS/GTK CSS by `d4ruerk`)
- **Target Crate:** `crates/ilpanda-ui` & `crates/ilpanda-core/src/config.rs`

## 1. Aesthetic & UX Goals
Refresh IlPanda's chrome and internal `panda://` surfaces to feel calm, cohesive, and ergonomic across workspaces:
- **Floating Viewport Surface:** Crisp 1px subtle border, soft elevation shadow, customizable corner radius, and adaptive chromatic accents that preserve WCAG AA (`>= 4.5:1`) contrast.
- **Compact Mode & Reduced Motion:** First-class toggles in `panda://settings` (`appearance.compact_mode`, `appearance.reduced_motion`) alongside `@media (prefers-reduced-motion: reduce)` and `:focus-visible` keyboard outlines (EU Accessibility Act Dir. UE 2019/882 & Italian Legge Stanca L. 4/2004).
- **Zero-Egress New Tab by Default (GDPR & INV-6):** Replace automatic requests to `images.unsplash.com` with an atmospheric, pure-CSS local ambient gradient (`appearance.ambient_gradient`). Remote daily wallpapers remain available **only as an explicit opt-in** (`appearance.remote_newtab_wallpaper`, default `false`) with transparent Art. 13 GDPR notice.
- **Categorized Settings & Live Shield/About Telemetry:** Structured sidebar navigation in `panda://settings` with instant search filter, visual layout selector cards, theme swatches, and live sandbox/LFR/crypto disclosures in `panda://shield` and `panda://about`.

## 2. Clean-Room IP Boundary (Italian Copyright Law L. 633/1941)
All CSS tokens, layouts, SVG icons, and Rust rendering code are authored originally for IlPanda by `d4ruerk`. No third-party browser stylesheets, XUL/XHTML templates, Fluent strings, or JS modules are copied or adapted.
