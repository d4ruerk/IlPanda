# Design Note: `must-backend-webkit` — Transitory WebKit2GTK Adapter

- **Status:** Accepted (v1.1.0)
- **Owner / IP:** `d4ruerk` (clean-room original Rust implementation)
- **Target Crate:** `crates/must-backend-webkit` (`#![forbid(unsafe_code)]`)

## 1. Problem
All 220 `webkit_*` symbol references in v1.0.0 lived inside `ilpanda-app/src/gui.rs`, mixing GTK3 UI layout with WebKit2GTK policy, sandboxing, ephemeral context management, and script injection. Additionally, `webkit_web_context_set_sandbox_enabled` was called unchecked outside Flatpak without verifying whether sandboxing actually activated.

## 2. Official Specifications & References
- WebKit2GTK 4.1 Reference Manual (WebContext, WebView, UserContentManager, WebsiteDataManager, Sandbox APIs)
- Flatpak Sandbox & `flatpak-spawn` documentation

## 3. Alternatives Considered
1. **Inline refactor inside `gui.rs`:** Leaves `webkit_` symbols in the app crate and makes future removal harder.
2. **Wrap via `must-backend-webkit` using `must-sys::webkit`:** Keeps `must-backend-webkit` completely `#![forbid(unsafe_code)]` while isolating every transitory WebKit detail behind `WebKitBackend` + `LegacyCompatHooks`.

## 4. Must Choice & Rationale
- `must-backend-webkit` is gated behind default feature `legacy-webkit`.
- Implements `ContentBackend` for headless/lifecycle control and provides safe bridge methods for `ilpanda-app`'s GTK3 viewport slot.
- Computes `WebKitSandboxReport` checking `/.flatpak-info`, `bwrap` availability, and `webkit_web_context_get_sandbox_enabled(ctx)` so `panda://shield` surfaces accurate sandbox status.
