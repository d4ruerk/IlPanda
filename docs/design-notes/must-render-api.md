# Design Note: `must-render-api` — Backend & Surface Abstraction + Strangler Routing

- **Status:** Accepted (v1.1.0)
- **Owner / IP:** `d4ruerk` (clean-room original Rust implementation)
- **Target Crate:** `crates/must-render-api` (`#![forbid(unsafe_code)]`)

## 1. Problem
In v1.0.0, UI chrome (`ilpanda-app/src/gui.rs`) was directly coupled to WebKit2GTK symbols and types, preventing headless engine/compatibility testing and blocking the incremental Strangler-pattern transition toward native Must rendering.

## 2. Official Specifications & References
- WHATWG HTML Standard (Navigation & Browsing Contexts): <https://html.spec.whatwg.org/multipage/browsing-the-web.html>
- Strangler Fig architecture pattern (Martin Fowler, public architectural literature)

## 3. Alternatives Considered
1. **Hard switch to custom renderer:** Impossible in 1.x without breaking real-world web compatibility.
2. **Keep WebKit2GTK directly in `ilpanda-app`:** Blocks headless testing (`NullBackend`), blocks LFR measurement, and couples UI layout to WebKit lifecycle.

## 4. Must Choice & Rationale
Define `must-render-api` with zero `unsafe` and zero OS/GUI dependencies:
- `Surface`: abstract host presentation contract (`size_px`, `scale_factor`, `present`, `set_cursor`).
- `ContentBackend`: unified engine contract (`navigate`, `input`, `resize`, `apply_policy`, `suspend`, `resume`, `stats`, `poll`), with `NullBackend` for headless CI tests.
- `compat`: Strangler router (`Verdict::Native` vs `Verdict::Legacy(Reason)`), `probe(head, prefix, memory)`, and local-only `LfrTracker` (Legacy Fallback Rate, zero telemetry).
- `dom`: compact generational arena types (`NodeId`, `#[repr(C)] Node` <= 32 bytes) establishing the invariant for future `must-dom` phases.
