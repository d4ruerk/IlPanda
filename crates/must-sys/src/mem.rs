//! Memory management and volatile zeroization primitives.

use std::sync::atomic::{compiler_fence, Ordering};

/// Compacts host allocator heap on Linux (glibc) using `malloc_trim(0)`.
pub fn compact_host_heap() {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    // SAFETY: `malloc_trim(0)` is a thread-safe glibc heap-trimming call taking an integer pad.
    unsafe {
        extern "C" {
            fn malloc_trim(pad: usize) -> std::ffi::c_int;
        }
        malloc_trim(0);
    }
}

/// Overwrites every byte of `buf` with zeros using volatile writes and a SeqCst compiler fence
/// so dead-store elimination cannot elide secret wiping.
pub fn secure_zeroize(buf: &mut [u8]) {
    for byte in buf.iter_mut() {
        // SAFETY: `byte` is a valid mutable reference to an initialized `u8` inside `buf`.
        unsafe {
            std::ptr::write_volatile(byte as *mut u8, 0);
        }
    }
    compiler_fence(Ordering::SeqCst);
}
