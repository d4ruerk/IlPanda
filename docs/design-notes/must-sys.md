# Design Note: `must-sys` — Confined FFI & OS Primitives Layer

- **Status:** Accepted (v1.1.0)
- **Owner / IP:** `d4ruerk` (clean-room original Rust implementation)
- **Target Crate:** `crates/must-sys`

## 1. Problem
In IlPanda v1.0.0, `unsafe` blocks and `extern "C"` declarations were scattered across 4 crates (`ilpanda-app`, `ilpanda-engine`, `ilpanda-sandbox`, `ilpanda-vaultd`), making auditing difficult and violating Rule **R7** (`unsafe` confinement). Additionally, `crypto.rs` lacked an OS CSPRNG binding on non-Unix targets and fell back to `SystemTime` + stack address hashing.

## 2. Official Specifications & References
- Linux `getrandom(2)`, `prctl(2)`, `inotify(7)`, `mlock(2)`, `landlock(7)`: Linux kernel man-pages / UAPI headers
- glibc `malloc_trim(3)`
- Windows CNG `BCryptGenRandom` (Microsoft Learn)
- Apple Security `SecRandomCopyBytes` (Apple Developer Documentation)
- WebKit2GTK 4.1 C API (GNOME / WebKitGTK documentation, transitory backend symbols only)

## 3. Alternatives Considered
1. **Keep `unsafe` inline per crate:** Fails R7, prevents `#![forbid(unsafe_code)]` on security-critical crates (`ilpanda-sandbox`, `ilpanda-vaultd`, `ilpanda-core`, `ilpanda-engine`).
2. **Adopt large third-party binding crates (`gtk-rs`, `webkit2gtk-rs`, `landlock-rs`):** Increases release dependency count and compile time unnecessarily for the few syscalls and symbols actually used.

## 4. Must Choice & Rationale
Create a single workspace crate `must-sys` that encapsulates:
- `mem`: `compact_host_heap()` (`malloc_trim(0)`) and `secure_zeroize()` (`write_volatile` + `compiler_fence(SeqCst)`).
- `random`: `fill_os_random()` (`getrandom` / `/dev/urandom` / `SecRandomCopyBytes` / `BCryptGenRandom`) with explicit error propagation and zero weak fallbacks.
- `sandbox`: Landlock LSM, `PR_SET_NO_NEW_PRIVS`, `rlimit`, namespace `unshare`, `kill_process_group`, `InotifyWatcher` RAII wrapper, `bwrap` & Flatpak probes, and `apply_daemon_confinement()`.
- `vault`: `PR_SET_DUMPABLE=0` / `PT_DENY_ATTACH`, `mlock` / `VirtualLock`, `current_uid()`, `SO_PEERCRED` / `getpeereid` UID verification.
- `webkit`: Safe opaque handles (`WebKitRuntime`, `WebContextHandle`, `WebViewHandle`, `WebKitSandboxState`) wrapping dynamic symbol resolution so `must-backend-webkit` remains `#![forbid(unsafe_code)]`.

Every `unsafe` block inside `must-sys` MUST carry an explicit `// SAFETY:` justification.
