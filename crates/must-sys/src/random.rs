//! OS Cryptographically Secure Pseudorandom Number Generator (CSPRNG) bindings.
//!
//! Enforces **CRY-1**: zero weak timestamp/stack fallbacks on any platform.
//! If the OS CSPRNG fails or is unavailable, `fill_os_random` returns an explicit `Err`.

use crate::SysError;

/// Fills `buf` with cryptographically strong random bytes from the OS CSPRNG.
/// Fails explicitly (`Err(SysError)`) if the OS entropy source is unavailable.
pub fn fill_os_random(buf: &mut [u8]) -> Result<(), SysError> {
    if buf.is_empty() {
        return Ok(());
    }

    #[cfg(target_os = "linux")]
    {
        let mut offset = 0usize;
        while offset < buf.len() {
            let remaining = &mut buf[offset..];
            // SAFETY: `remaining` is a valid, initialized mutable slice of length `remaining.len()`.
            let res = unsafe {
                libc::getrandom(
                    remaining.as_mut_ptr() as *mut libc::c_void,
                    remaining.len(),
                    0,
                )
            };
            if res > 0 {
                offset += res as usize;
            } else if res == 0 {
                break;
            } else {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                // Fallback to /dev/urandom only if getrandom syscall is ENOSYS (very old kernels)
                if err.raw_os_error() == Some(libc::ENOSYS) {
                    return read_dev_urandom(&mut buf[offset..]);
                }
                return Err(SysError::with_code(
                    "getrandom",
                    err.raw_os_error().unwrap_or(-1),
                    err.to_string(),
                ));
            }
        }
        if offset == buf.len() {
            return Ok(());
        }
        read_dev_urandom(&mut buf[offset..])
    }

    #[cfg(all(unix, not(target_os = "linux"), not(target_os = "macos")))]
    {
        read_dev_urandom(buf)
    }

    #[cfg(target_os = "macos")]
    {
        #[link(name = "Security", kind = "framework")]
        extern "C" {
            fn SecRandomCopyBytes(
                rnd: *const std::ffi::c_void,
                count: usize,
                bytes: *mut u8,
            ) -> i32;
        }
        // SAFETY: `kSecRandomDefault` is NULL, and `buf` is a valid mutable slice of `buf.len()` bytes.
        let status = unsafe { SecRandomCopyBytes(std::ptr::null(), buf.len(), buf.as_mut_ptr()) };
        if status == 0 {
            return Ok(());
        }
        return Err(SysError::with_code(
            "SecRandomCopyBytes",
            status,
            "macOS OS CSPRNG returned non-zero status",
        ));
    }

    #[cfg(target_os = "windows")]
    {
        const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 0x0000_0002;
        #[link(name = "bcrypt")]
        extern "system" {
            fn BCryptGenRandom(
                hAlgorithm: *mut std::ffi::c_void,
                pbBuffer: *mut u8,
                cbBuffer: u32,
                dwFlags: u32,
            ) -> i32;
        }
        for chunk in buf.chunks_mut(u32::MAX as usize) {
            // SAFETY: `chunk` is a valid mutable slice <= u32::MAX bytes; NULL alg + flag uses OS CSPRNG.
            let status = unsafe {
                BCryptGenRandom(
                    std::ptr::null_mut(),
                    chunk.as_mut_ptr(),
                    chunk.len() as u32,
                    BCRYPT_USE_SYSTEM_PREFERRED_RNG,
                )
            };
            if status != 0 {
                return Err(SysError::with_code(
                    "BCryptGenRandom",
                    status,
                    "Windows OS CSPRNG returned non-zero NTSTATUS",
                ));
            }
        }
        return Ok(());
    }

    #[cfg(not(any(unix, target_os = "windows")))]
    {
        let _ = buf;
        Err(SysError::new(
            "os_csprng",
            "No audited OS CSPRNG available for target platform",
        ))
    }
}

#[cfg(unix)]
fn read_dev_urandom(buf: &mut [u8]) -> Result<(), SysError> {
    use std::io::Read;
    let mut f = std::fs::File::open("/dev/urandom")
        .map_err(|e| SysError::new("/dev/urandom", format!("Failed to open CSPRNG: {}", e)))?;
    f.read_exact(buf)
        .map_err(|e| SysError::new("/dev/urandom", format!("Failed to read CSPRNG: {}", e)))?;
    Ok(())
}
