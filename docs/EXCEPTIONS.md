# Architectural & Dependency Exceptions — IlPanda v1.1.0

1. **`ilpanda-app/src/gui.rs` GTK3/GIO C FFI (`R7` Tracked Exception):**
   - `gui.rs` retains `unsafe extern "C"` GTK3/GDK/GIO widget and signal handler calls while GTK3 serves as the Linux windowing shell. Zero `webkit_*` symbols and zero OS security syscalls remain in `gui.rs`.
2. **Foundational Release Crates (`R8` Security-Over-Haste Policy):**
   - `sha2`, `zeroize`: Retained rather than shipping unverified custom SHA-256 or non-audited memory wiping.
   - `serde`, `serde_json`, `toml`: Retained until clean-room `must-codec` passes differential fuzzing (D2).
   - `url`: Isolated behind `psl::to_ascii_host` until clean-room `must-url` passes WPT `urltestdata` (D1).
3. **Standard License-Compatible Data Files:**
   - `crates/ilpanda-engine/data/public_suffix_list.dat` (MPL-2.0, Sec. 3.3 Larger Work compatible with GPL-3.0-or-later).
   - `crates/ilpanda-engine/tests/data/test_psl.txt` (CC0-1.0).
4. **Transitory Rendering Backends (`R4`):**
   - `must-backend-webkit` (`WebKit2GTK 4.1`) on Linux and local TCP bridge (`127.0.0.1:0`) on Windows/macOS.
