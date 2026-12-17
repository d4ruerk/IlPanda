# Design Note: `must-ipc` — Versioned Length-Bounded IPC Framing

- **Status:** Accepted (v1.1.0 skeleton)
- **Owner / IP:** `d4ruerk` (clean-room original Rust implementation)
- **Target Crate:** `crates/must-ipc` (`#![forbid(unsafe_code)]`)

## 1. Problem
Multi-process isolation (Browser, Renderer, Network, Decoder, Vault, Extension host) requires a strict, host-safe IPC framing protocol where the trusted Browser process treats every inbound frame as hostile and never deadlocks or panics on malformed input.

## 2. Official Specifications & References
- Chromium Multi-Process & Mojo design docs (conceptual boundary reference only)
- Ladybird ProcessArchitecture.md (conceptual IPC separation reference only)

## 3. Alternatives Considered
1. **Ad-hoc newline JSON per daemon:** Already used in `vaultd`/`mcp` with inconsistent bounds and no protocol versioning.
2. **Third-party RPC framework (`tonic`/`tarpc`):** Massive dependency bloat incompatible with §6.1.

## 4. Must Choice & Rationale
Build `must-ipc` in `#![forbid(unsafe_code)]` Rust with:
- Explicit magic header + `IPC_PROTOCOL_VERSION` (`1`) + `IpcChannelKind` (`BrowserToRenderer`, `RendererToBrowser`, `BrowserToNetwork`, `BrowserToDecoder`, `BrowserToVault`).
- Hard `MAX_FRAME_BYTES` cap (4 MiB) enforced **before** buffer allocation to prevent DoS OOM (**INV-4**).
- Explicit `IpcError` enum covering `Truncated`, `InvalidMagic`, `UnsupportedVersion`, `PayloadTooLarge`, `InvalidUtf8`.
