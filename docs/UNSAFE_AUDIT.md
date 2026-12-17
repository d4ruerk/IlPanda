# `unsafe` & FFI Audit — IlPanda v1.1.0 (`R7`)

## 1. `#![forbid(unsafe_code)]` Enforced Crates (12 of 13 Workspace Crates)
- `ilpanda-core`
- `ilpanda-engine`
- `ilpanda-sandbox`
- `ilpanda-vaultd`
- `ilpanda-mcp`
- `ilpanda-ui`
- `ilpanda-updater`
- `ilpanda-webapp`
- `must-extensions`
- `must-render-api`
- `must-backend-webkit`
- `must-ipc`

## 2. `crates/must-sys` (Confined System & WebKit FFI)
All OS primitives (`malloc_trim`, volatile `secure_zeroize`, `getrandom`/`SecRandomCopyBytes`/`BCryptGenRandom`, `prctl`, `setrlimit`, `unshare`, Landlock syscalls, `inotify`, `mlock`/`VirtualLock`, `SO_PEERCRED`/`getpeereid`, `dlopen`/`dlsym`, and transitory WebKit2GTK symbol table) live inside `crates/must-sys` with explicit `// SAFETY:` comments on every `unsafe` block.

## 3. Tracked Exception: `crates/ilpanda-app/src/gui.rs`
- **Scope:** Dynamic GTK3/GDK/GIO widget calls and C signal handler callbacks (`unsafe extern "C" fn`).
- **Status:** Zero `webkit_*` symbols remain in `gui.rs`; all 29 global `AtomicPtr` statics were consolidated into `UiShellHandles`. Residual GTK3 widget FFI remains tracked in `docs/EXCEPTIONS.md` until the native Must shell replaces GTK3 `dlopen`.
