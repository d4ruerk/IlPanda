//! Out-of-process vault daemon hardening & Unix peer credential verification.

/// Hardens the current process against ptrace attachment and core dumps.
pub fn apply_process_hardening() {
    #[cfg(target_os = "linux")]
    // SAFETY: `prctl(PR_SET_DUMPABLE, 0, ...)` safely clears the process dumpable flag.
    unsafe {
        libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
    }

    #[cfg(target_os = "macos")]
    // SAFETY: `ptrace(PT_DENY_ATTACH, 0, NULL, 0)` prevents debugger attach on macOS.
    unsafe {
        const PT_DENY_ATTACH: libc::c_int = 31;
        extern "C" {
            fn ptrace(
                req: libc::c_int,
                pid: libc::pid_t,
                addr: *mut libc::c_void,
                data: libc::c_int,
            ) -> libc::c_int;
        }
        ptrace(PT_DENY_ATTACH, 0, std::ptr::null_mut(), 0);
    }
}

/// Locks a memory slice in RAM (`mlock` / `VirtualLock`) to reduce swap exposure.
pub fn lock_memory_buffer(buffer: &[u8]) {
    if buffer.is_empty() {
        return;
    }
    #[cfg(unix)]
    // SAFETY: `buffer` is a valid slice in this process's address space for `buffer.len()` bytes.
    unsafe {
        let _ = libc::mlock(buffer.as_ptr() as *const libc::c_void, buffer.len());
        #[cfg(target_os = "linux")]
        {
            let _ = libc::madvise(
                buffer.as_ptr() as *mut libc::c_void,
                buffer.len(),
                libc::MADV_DONTDUMP,
            );
        }
    }
    #[cfg(windows)]
    // SAFETY: `buffer` is a valid slice in this process's address space for `buffer.len()` bytes.
    unsafe {
        extern "system" {
            fn VirtualLock(lpAddress: *const std::ffi::c_void, dwSize: usize) -> i32;
        }
        VirtualLock(buffer.as_ptr() as *const _, buffer.len());
    }
}

/// Returns the current real UID on Unix (0 on non-Unix).
pub fn current_uid() -> u32 {
    #[cfg(unix)]
    // SAFETY: `getuid()` is always safe and infallible on POSIX systems.
    unsafe {
        libc::getuid() as u32
    }
    #[cfg(not(unix))]
    {
        0
    }
}

/// Verifies via kernel socket peer credentials (`SO_PEERCRED` on Linux, `getpeereid` on macOS)
/// that the peer connected to `raw_fd` runs under the exact same UID as this daemon.
pub fn verify_unix_peer_uid(raw_fd: i32) -> bool {
    #[cfg(target_os = "linux")]
    // SAFETY: Queries `SO_PEERCRED` on a live Unix stream socket FD with properly sized `ucred`.
    unsafe {
        let mut ucred = libc::ucred {
            pid: 0,
            uid: 0,
            gid: 0,
        };
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        let expected_len = len;
        let res = libc::getsockopt(
            raw_fd,
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut ucred as *mut _ as *mut _,
            &mut len,
        );
        // BUG-009: Verify returned socklen_t and valid PID alongside UID
        res == 0 && len == expected_len && ucred.pid > 0 && ucred.uid == libc::getuid()
    }

    #[cfg(target_os = "macos")]
    // SAFETY: Queries `getpeereid` on a live Unix stream socket FD.
    unsafe {
        extern "C" {
            fn getpeereid(
                s: libc::c_int,
                euid: *mut libc::uid_t,
                egid: *mut libc::gid_t,
            ) -> libc::c_int;
        }
        let mut euid: libc::uid_t = 0;
        let mut egid: libc::gid_t = 0;
        let res = getpeereid(raw_fd, &mut euid, &mut egid);
        res == 0 && euid == libc::getuid()
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = raw_fd;
        // Fail-closed: never allow unauthenticated peer UID bypass on unsupported platforms.
        false
    }
}
