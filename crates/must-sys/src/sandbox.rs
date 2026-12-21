// SPDX-License-Identifier: GPL-3.0-or-later
//! OS Sandboxing, Landlock LSM, Daemon Confinement, and `inotify` Primitives.

#[cfg(target_os = "linux")]
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Configuration for isolating a child worker process via kernel primitives.
#[derive(Debug, Clone)]
pub struct ChildConfinementConfig {
    pub max_memory_mb: u64,
    pub max_open_files: u64,
    pub no_new_privs: bool,
    pub try_user_namespaces: bool,
    pub use_landlock: bool,
    pub allow_rw_rootfs: Option<PathBuf>,
}

/// Probes the supported Landlock ABI version (0 if unsupported).
pub fn probe_landlock_abi() -> i32 {
    #[cfg(target_os = "linux")]
    {
        const SYS_LANDLOCK_CREATE_RULESET: libc::c_long = 444;
        const LANDLOCK_CREATE_RULESET_VERSION: libc::c_uint = 1;
        // SAFETY: Querying Landlock ABI version passes NULL ruleset attr and 0 size.
        let abi = unsafe {
            libc::syscall(
                SYS_LANDLOCK_CREATE_RULESET,
                std::ptr::null::<libc::c_void>(),
                0usize,
                LANDLOCK_CREATE_RULESET_VERSION,
            )
        };
        if abi > 0 {
            abi as i32
        } else {
            0
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        0
    }
}

/// Attaches a `pre_exec` hook to `cmd` on Linux applying `PR_SET_NO_NEW_PRIVS`,
/// `RLIMIT_AS`, `RLIMIT_NOFILE`, and Landlock LSM fence.
pub fn configure_child_confinement(cmd: &mut Command, cfg: &ChildConfinementConfig) {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::process::CommandExt;
        let max_bytes = cfg.max_memory_mb.saturating_mul(1024 * 1024);
        let max_files = cfg.max_open_files;
        let no_new_privs = cfg.no_new_privs;
        let use_landlock = cfg.use_landlock;
        let rootfs_c = cfg
            .allow_rw_rootfs
            .as_ref()
            .and_then(|p| std::ffi::CString::new(p.to_string_lossy().as_bytes()).ok());

        // SAFETY: The closure runs in the forked child before `execve` and invokes only
        // async-signal-safe syscalls (`prctl`, `setrlimit`, Landlock `syscall`, `open`, `close`).
        unsafe {
            cmd.process_group(0);
            cmd.pre_exec(move || {
                if no_new_privs && libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                let as_lim = libc::rlimit {
                    rlim_cur: max_bytes as libc::rlim_t,
                    rlim_max: max_bytes as libc::rlim_t,
                };
                if libc::setrlimit(libc::RLIMIT_AS, &as_lim) != 0 {
                    return Err(std::io::Error::last_os_error());
                }

                let fd_lim = libc::rlimit {
                    rlim_cur: max_files as libc::rlim_t,
                    rlim_max: max_files as libc::rlim_t,
                };
                if libc::setrlimit(libc::RLIMIT_NOFILE, &fd_lim) != 0 {
                    return Err(std::io::Error::last_os_error());
                }

                if use_landlock {
                    if let Err(errno) = apply_landlock_fence(rootfs_c.as_deref(), false) {
                        return Err(std::io::Error::from_raw_os_error(errno));
                    }
                }
                Ok(())
            });
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (cmd, cfg);
    }
}

/// Applies self-confinement (`PR_SET_NO_NEW_PRIVS` + Landlock LSM) to standalone
/// helper daemons (`ilpanda-vaultd`, `ilpanda-mcp`, `ilpanda-updater`).
/// Returns `Ok(true)` if Landlock was enforced, `Ok(false)` if kernel does not support Landlock,
/// or `Err(errno)` if Landlock was supported but failed to apply.
pub fn apply_daemon_confinement(allowed_rw_dir: Option<&Path>) -> Result<bool, i32> {
    #[cfg(target_os = "linux")]
    {
        let rw_c = allowed_rw_dir
            .and_then(|p| std::ffi::CString::new(p.to_string_lossy().as_bytes()).ok());
        // SAFETY: `prctl(PR_SET_NO_NEW_PRIVS)` and Landlock ruleset syscalls operate on the current process.
        unsafe {
            if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                return Err(std::io::Error::last_os_error().raw_os_error().unwrap_or(1));
            }
            apply_landlock_fence(rw_c.as_deref(), false)
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = allowed_rw_dir;
        Ok(false)
    }
}

/// Immediately terminates a rogue process and its process group.
/// Rejects invalid PIDs (`<= 1` or `> i32::MAX`) so it can never signal PID 0/-1/init.
pub fn kill_process_group(pid: u32) {
    if pid <= 1 || (pid as u64) > (i32::MAX as u64) {
        return;
    }
    #[cfg(unix)]
    // SAFETY: Sends SIGKILL to the validated rogue worker PID and its negative PGID.
    unsafe {
        libc::kill(pid as libc::pid_t, libc::SIGKILL);
        libc::kill(-(pid as libc::pid_t), libc::SIGKILL);
    }
    #[cfg(windows)]
    {
        let _ = Command::new("taskkill")
            .args(["/F", "/T", "/PID", &pid.to_string()])
            .output();
    }
}

/// Returns `true` when running inside a Flatpak sandbox container.
pub fn is_flatpak() -> bool {
    Path::new("/.flatpak-info").exists()
}

fn is_executable_file(path: &Path) -> bool {
    if !path.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(path)
            .map(|m| (m.permissions().mode() & 0o111) != 0)
            .unwrap_or(false)
    }
    #[cfg(not(unix))]
    {
        true
    }
}

/// Probes whether `bwrap` (bubblewrap) is installed and executable for WebKitGTK native sandboxing.
pub fn probe_bwrap_available() -> bool {
    // BUG-005: Never probe untrusted user PATH; allow only verified system absolute paths.
    let candidates = [PathBuf::from("/usr/bin/bwrap"), PathBuf::from("/bin/bwrap")];
    for candidate in candidates {
        if is_executable_file(&candidate)
            && Command::new(&candidate)
                .arg("--version")
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .map(|s| s.success())
                .unwrap_or(false)
        {
            return true;
        }
    }
    false
}

/// Safe RAII wrapper around Linux `inotify` for monitoring canary honeypot directories.
pub struct InotifyWatcher {
    #[cfg(target_os = "linux")]
    fd: libc::c_int,
    #[cfg(target_os = "linux")]
    wd_to_key: HashMap<libc::c_int, (String, PathBuf)>,
    #[cfg(target_os = "linux")]
    watched_keys: HashMap<String, libc::c_int>,
}

impl InotifyWatcher {
    pub fn new() -> Option<Self> {
        #[cfg(target_os = "linux")]
        {
            // SAFETY: Initializes a non-blocking close-on-exec inotify descriptor.
            let fd = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
            if fd < 0 {
                return None;
            }
            Some(Self {
                fd,
                wd_to_key: HashMap::new(),
                watched_keys: HashMap::new(),
            })
        }
        #[cfg(not(target_os = "linux"))]
        {
            None
        }
    }

    pub fn watch_dir(&mut self, key: &str, dir: &Path) {
        #[cfg(target_os = "linux")]
        {
            if self.watched_keys.contains_key(key) {
                return;
            }
            if let Ok(c_path) = std::ffi::CString::new(dir.to_string_lossy().as_bytes()) {
                // SAFETY: `self.fd` is a valid open inotify FD and `c_path` is NUL-terminated.
                let wd = unsafe {
                    libc::inotify_add_watch(
                        self.fd,
                        c_path.as_ptr(),
                        libc::IN_OPEN | libc::IN_ACCESS | libc::IN_MODIFY,
                    )
                };
                if wd >= 0 {
                    self.watched_keys.insert(key.to_string(), wd);
                    self.wd_to_key
                        .insert(wd, (key.to_string(), dir.to_path_buf()));
                }
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (key, dir);
        }
    }

    pub fn unwatch_key(&mut self, key: &str) {
        #[cfg(target_os = "linux")]
        {
            if let Some(wd) = self.watched_keys.remove(key) {
                self.wd_to_key.remove(&wd);
                // SAFETY: `self.fd` is valid and `wd` was registered by `inotify_add_watch`.
                unsafe {
                    libc::inotify_rm_watch(self.fd, wd);
                }
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = key;
        }
    }

    pub fn poll_events(&self) -> Vec<(String, PathBuf, String)> {
        #[cfg(target_os = "linux")]
        let mut events = Vec::new();
        #[cfg(not(target_os = "linux"))]
        let events = Vec::new();
        #[cfg(target_os = "linux")]
        {
            let mut buf = [0u8; 4096];
            loop {
                // SAFETY: Reads available `inotify_event` records from valid `self.fd` into `buf`.
                let len = unsafe {
                    libc::read(self.fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len())
                };
                if len <= 0 {
                    break;
                }
                let mut offset = 0usize;
                let total = len as usize;
                let hdr_size = std::mem::size_of::<libc::inotify_event>();
                while offset + hdr_size <= total {
                    let mut ev = std::mem::MaybeUninit::<libc::inotify_event>::uninit();
                    // SAFETY: `offset + hdr_size <= total`, and `copy_nonoverlapping` avoids unaligned pointer reads.
                    let ev = unsafe {
                        std::ptr::copy_nonoverlapping(
                            buf.as_ptr().add(offset),
                            ev.as_mut_ptr() as *mut u8,
                            hdr_size,
                        );
                        ev.assume_init()
                    };
                    let name_len = ev.len as usize;
                    let step = hdr_size.saturating_add(name_len);
                    if step == 0 || offset + step > total {
                        break;
                    }
                    if let Some((tab_id, vfs_path)) = self.wd_to_key.get(&ev.wd) {
                        let fname = if name_len > 0 {
                            let name_slice = &buf[offset + hdr_size..offset + step];
                            String::from_utf8_lossy(name_slice)
                                .trim_end_matches('\0')
                                .to_string()
                        } else {
                            String::new()
                        };
                        events.push((tab_id.clone(), vfs_path.clone(), fname));
                    }
                    offset += step;
                }
            }
        }
        events
    }
}

impl Drop for InotifyWatcher {
    fn drop(&mut self) {
        #[cfg(target_os = "linux")]
        // SAFETY: `self.fd` was opened via `inotify_init1` and is closed once on drop.
        unsafe {
            libc::close(self.fd);
        }
    }
}

#[cfg(target_os = "linux")]
unsafe fn apply_landlock_fence(
    allow_rw_rootfs: Option<&std::ffi::CStr>,
    allow_tmp: bool,
) -> Result<bool, i32> {
    #[repr(C)]
    struct LandlockRulesetAttr {
        handled_access_fs: u64,
    }
    #[repr(C)]
    struct LandlockPathBeneathAttr {
        allowed_access: u64,
        parent_fd: i32,
    }

    const SYS_LANDLOCK_CREATE_RULESET: libc::c_long = 444;
    const SYS_LANDLOCK_ADD_RULE: libc::c_long = 445;
    const SYS_LANDLOCK_RESTRICT_SELF: libc::c_long = 446;
    const LANDLOCK_CREATE_RULESET_VERSION: libc::c_uint = 1;
    const LANDLOCK_RULE_PATH_BENEATH: libc::c_uint = 1;

    const ACCESS_FS_EXECUTE: u64 = 1 << 0;
    const ACCESS_FS_WRITE_FILE: u64 = 1 << 1;
    const ACCESS_FS_READ_FILE: u64 = 1 << 2;
    const ACCESS_FS_READ_DIR: u64 = 1 << 3;
    const ACCESS_FS_REMOVE_DIR: u64 = 1 << 4;
    const ACCESS_FS_REMOVE_FILE: u64 = 1 << 5;
    const ACCESS_FS_MAKE_CHAR: u64 = 1 << 6;
    const ACCESS_FS_MAKE_DIR: u64 = 1 << 7;
    const ACCESS_FS_MAKE_REG: u64 = 1 << 8;
    const ACCESS_FS_MAKE_SOCK: u64 = 1 << 9;
    const ACCESS_FS_MAKE_FIFO: u64 = 1 << 10;
    const ACCESS_FS_MAKE_BLOCK: u64 = 1 << 11;
    const ACCESS_FS_MAKE_SYM: u64 = 1 << 12;
    const ACCESS_FS_REFER: u64 = 1 << 13; // ABI v2
    const ACCESS_FS_TRUNCATE: u64 = 1 << 14; // ABI v3

    let abi = libc::syscall(
        SYS_LANDLOCK_CREATE_RULESET,
        std::ptr::null::<libc::c_void>(),
        0usize,
        LANDLOCK_CREATE_RULESET_VERSION,
    );
    if abi < 1 {
        return Ok(false);
    }

    let mut handled_fs: u64 = ACCESS_FS_EXECUTE
        | ACCESS_FS_WRITE_FILE
        | ACCESS_FS_READ_FILE
        | ACCESS_FS_READ_DIR
        | ACCESS_FS_REMOVE_DIR
        | ACCESS_FS_REMOVE_FILE
        | ACCESS_FS_MAKE_CHAR
        | ACCESS_FS_MAKE_DIR
        | ACCESS_FS_MAKE_REG
        | ACCESS_FS_MAKE_SOCK
        | ACCESS_FS_MAKE_FIFO
        | ACCESS_FS_MAKE_BLOCK
        | ACCESS_FS_MAKE_SYM;
    if abi >= 2 {
        handled_fs |= ACCESS_FS_REFER;
    }
    if abi >= 3 {
        handled_fs |= ACCESS_FS_TRUNCATE;
    }

    // BUG-002: Strictly separate RO-exec from RW-noexec (never grant EXECUTE, MAKE_SYM, MAKE_CHAR, MAKE_BLOCK on writable dirs).
    let access_fs_read: u64 = ACCESS_FS_EXECUTE | ACCESS_FS_READ_FILE | ACCESS_FS_READ_DIR;
    let access_fs_rw: u64 = handled_fs
        & !(ACCESS_FS_EXECUTE | ACCESS_FS_MAKE_CHAR | ACCESS_FS_MAKE_BLOCK | ACCESS_FS_MAKE_SYM);

    let attr = LandlockRulesetAttr {
        handled_access_fs: handled_fs,
    };
    let ruleset_fd = libc::syscall(
        SYS_LANDLOCK_CREATE_RULESET,
        &attr as *const LandlockRulesetAttr,
        std::mem::size_of::<LandlockRulesetAttr>(),
        0 as libc::c_uint,
    ) as i32;
    if ruleset_fd < 0 {
        return Err(*libc::__errno_location());
    }

    // BUG-004: Return explicit Result from allow_path so mandatory rootfs confinement fails closed.
    let allow_path = |c_path: &std::ffi::CStr, access: u64| -> Result<(), i32> {
        let fd = libc::open(c_path.as_ptr(), libc::O_PATH | libc::O_CLOEXEC);
        if fd < 0 {
            return Err(*libc::__errno_location());
        }
        let rule = LandlockPathBeneathAttr {
            allowed_access: access,
            parent_fd: fd,
        };
        let r = libc::syscall(
            SYS_LANDLOCK_ADD_RULE,
            ruleset_fd,
            LANDLOCK_RULE_PATH_BENEATH,
            &rule as *const LandlockPathBeneathAttr,
            0 as libc::c_uint,
        );
        let err = if r < 0 { *libc::__errno_location() } else { 0 };
        libc::close(fd);
        if r < 0 {
            Err(err)
        } else {
            Ok(())
        }
    };

    if let Some(p) = allow_rw_rootfs {
        if let Err(e) = allow_path(p, access_fs_rw) {
            libc::close(ruleset_fd);
            return Err(e);
        }
    }
    if allow_tmp {
        let _ = allow_path(c"/tmp", access_fs_rw);
    }
    let _ = allow_path(c"/usr", access_fs_read);
    let _ = allow_path(c"/lib", access_fs_read);
    let _ = allow_path(c"/lib64", access_fs_read);
    let _ = allow_path(c"/etc/ssl", access_fs_read);
    let _ = allow_path(c"/etc/ca-certificates", access_fs_read);
    let _ = allow_path(c"/etc/pki", access_fs_read);

    let res = libc::syscall(SYS_LANDLOCK_RESTRICT_SELF, ruleset_fd, 0 as libc::c_uint);
    let err = if res < 0 {
        *libc::__errno_location()
    } else {
        0
    };
    libc::close(ruleset_fd);
    if res < 0 {
        Err(err)
    } else {
        Ok(true)
    }
}
