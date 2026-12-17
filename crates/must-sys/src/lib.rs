//! Confined FFI & OS Primitives Layer (`must-sys`)
//!
//! By architectural rule **R7**, all OS-level `unsafe` and `extern "C"` bindings
//! (syscalls, `getrandom`, Landlock LSM, `mlock`, `malloc_trim`, `inotify`, and
//! transitory WebKit2GTK `dlopen` symbols) live here behind safe, audited APIs.
//!
//! Copyright (C) 2026 d4ruerk <https://github.com/d4ruerk/IlPanda>
//! Licensed under the GNU General Public License v3.0.

pub mod mem;
pub mod random;
pub mod sandbox;
pub mod vault;
pub mod webkit;

use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SysError {
    pub context: &'static str,
    pub code: i32,
    pub message: String,
}

impl SysError {
    pub fn new(context: &'static str, message: impl Into<String>) -> Self {
        Self {
            context,
            code: -1,
            message: message.into(),
        }
    }

    pub fn with_code(context: &'static str, code: i32, message: impl Into<String>) -> Self {
        Self {
            context,
            code,
            message: message.into(),
        }
    }
}

impl fmt::Display for SysError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} (code {}): {}", self.context, self.code, self.message)
    }
}

impl std::error::Error for SysError {}

/// Dynamically opens a shared library with `RTLD_LAZY | RTLD_GLOBAL` on Unix.
///
/// # Safety
/// Caller must pass a valid NUL-terminated library name and treat the returned handle as opaque.
#[cfg(unix)]
pub unsafe fn dlopen_lazy(name: &std::ffi::CStr) -> *mut std::ffi::c_void {
    libc::dlopen(name.as_ptr(), libc::RTLD_LAZY | libc::RTLD_GLOBAL)
}

/// Resolves a symbol from an open dynamic library handle on Unix.
///
/// # Safety
/// `handle` must be a valid handle returned by `dlopen_lazy`.
#[cfg(unix)]
pub unsafe fn dlsym(handle: *mut std::ffi::c_void, sym: &std::ffi::CStr) -> *mut std::ffi::c_void {
    libc::dlsym(handle, sym.as_ptr())
}
