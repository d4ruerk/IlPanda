# Dependencies Inventory — IlPanda v1.1.0

## Workspace Release Dependencies
| Crate | Purpose | Notes / v1.1.0 Action |
|---|---|---|
| `must-sys` | Local workspace FFI crate | Sole consumer of `libc` |
| `libc` | Unix syscall/dlopen ABI | Confined strictly to `must-sys` on Unix (`removed` from `ilpanda-core`, `ilpanda-sandbox`, `ilpanda-vaultd`, `ilpanda-app`) |
| `tokio` | Async runtime (`vaultd`, `mcp`, `sandbox`, `app`) | Trimmed from `"full"` to `["rt-multi-thread", "macros", "sync", "time", "net", "io-util", "io-std", "signal"]` |
| `serde` / `serde_json` / `toml` | Config, IPC/MCP JSON, persistence | Tracked in `EXCEPTIONS.md` until `must-codec` (D2) |
| `sha2` | SHA-256 / HMAC-SHA256 / PBKDF2 | Tracked in `EXCEPTIONS.md` (`R8`: audited primitive preferred) |
| `zeroize` | Memory wiping on `Drop` | Tracked in `EXCEPTIONS.md` (`R8`) |
| `url` | WHATWG URL / IDNA host parsing | Isolated behind `psl::to_ascii_host` (D1 `must-url` target) |
| `anyhow` | Error ergonomics in app/daemons | Scheduled for `MustError` migration |

## Dev-Dependencies Only (Excluded from Release Binaries)
- `tempfile` (`3`): Removed from release `[dependencies]` of `ilpanda-app` and `ilpanda-mcp`; strictly `[dev-dependencies]` only.

## SBOM (EU CRA Reg. 2024/2847)
- `Cargo.lock` is committed and shipped with the repository/archive for deterministic builds (`cargo build --locked`) and dependency provenance verification.
