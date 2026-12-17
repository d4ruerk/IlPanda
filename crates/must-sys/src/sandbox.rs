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

/// Attaches a `pre_exec` hook to `cmd` on Linux applying `PR_SET_NO_NEW_PRIVS`,
/// `RLIMIT_AS`, `RLIMIT_NOFILE`, optional `unshare` namespaces, and Landlock LSM fence.
pub fn configure_child_confinement(cmd: &mut Command, cfg: &ChildConfinementConfig) {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::process::CommandExt;
        let max_bytes = cfg.max_memory_mb.saturating_mul(1024 * 1024);
        let max_files = cfg.max_open_files;
        let no_new_privs = cfg.no_new_privs;
        let try_unshare = cfg.try_user_namespaces;
        let use_landlock = cfg.use_landlock;
        let rootfs_c = cfg
            .allow_rw_rootfs
            .as_ref()
            .and_then(|p| std::ffi::CString::new(p.to_string_lossy().as_bytes()).ok());

        // SAFETY: The closure runs in the forked child before `execve` and invokes only
        // async-signal-safe syscalls (`prctl`, `setrlimit`, `unshare`, Landlock `syscall`, `open`, `close`).
        unsafe {
            cmd.pre_exec(move || {
                if no_new_privs {
                    libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
                }
                let as_lim = libc::rlimit {
                    rlim_cur: max_bytes as libc::rlim_t,
                    rlim_max: max_bytes as libc::rlim_t,
                };
                let _ = libc::setrlimit(libc::RLIMIT_AS, &as_lim);

                let fd_lim = libc::rlimit {
                    rlim_cur: max_files as libc::rlim_t,
                    rlim_max: max_files as libc::rlim_t,
                };
                let _ = libc::setrlimit(libc::RLIMIT_NOFILE, &fd_lim);

                if try_unshare {
                    let _ = libc::unshare(
                        libc::CLONE_NEWUSER | libc::CLONE_NEWUTS | libc::CLONE_NEWIPC,
                    );
                }

                if use_landlock {
                    apply_landlock_fence(rootfs_c.as_deref(), true);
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
pub fn apply_daemon_confinement(allowed_rw_dir: Option<&Path>) {
    #[cfg(target_os = "linux")]
    {
        let rw_c = allowed_rw_dir
            .and_then(|p| std::ffi::CString::new(p.to_string_lossy().as_bytes()).ok());
        // SAFETY: `prctl(PR_SET_NO_NEW_PRIVS)` and Landlock ruleset syscalls operate on the current process.
        unsafe {
            libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
            apply_landlock_fence(rw_c.as_deref(), true);
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = allowed_rw_dir;
    }
}

/// Immediately terminates a rogue process and its process group.
pub fn kill_process_group(pid: u32) {
    if pid == 0 {
        return;
    }
    #[cfg(unix)]
    // SAFETY: Sends SIGKILL to the targeted rogue worker PID and its negative PGID.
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

/// Probes whether `bwrap` (bubblewrap) is installed and executable for WebKitGTK native sandboxing.
pub fn probe_bwrap_available() -> bool {
    if let Ok(path_var) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let candidate = dir.join("bwrap");
            if candidate.is_file() {
                return true;
            }
        }
    }
    Path::new("/usr/bin/bwrap").is_file() || Path::new("/bin/bwrap").is_file()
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

    pub fn poll_events(&self) -> Vec<(String, PathBuf, String)> {
        #[cfg(target_os = "linux")]
        let mut events = Vec::new();
        #[cfg(not(target_os = "linux"))]
        let events = Vec::new();
        #[cfg(target_os = "linux")]
        {
            let mut buf = [0u8; 4096];
            // SAFETY: Reads available `inotify_event` records from valid `self.fd` into `buf`.
            let len =
                unsafe { libc::read(self.fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
            if len > 0 {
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
                    if let Some((tab_id, vfs_path)) = self.wd_to_key.get(&ev.wd) {
                        let name_end = total.min(offset + hdr_size + name_len);
                        let name_slice = &buf[offset + hdr_size..name_end];
                        let fname = String::from_utf8_lossy(name_slice)
                            .trim_end_matches('\0')
                            .to_string();
                        if !fname.is_empty() {
                            events.push((tab_id.clone(), vfs_path.clone(), fname));
                        }
                    }
                    offset += hdr_size + name_len;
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
unsafe fn apply_landlock_fence(allow_rw_rootfs: Option<&std::ffi::CStr>, allow_tmp: bool) {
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
    const LANDLOCK_RULE_PATH_BENEATH: libc::c_uint = 1;
    const ACCESS_FS_READ: u64 = (1 << 2) | (1 << 3);
    const ACCESS_FS_RW: u64 = (1 << 0)
        | (1 << 1)
        | (1 << 2)
        | (1 << 3)
        | (1 << 4)
        | (1 << 5)
        | (1 << 6)
        | (1 << 7)
        | (1 << 8)
        | (1 << 9);

    let attr = LandlockRulesetAttr {
        handled_access_fs: ACCESS_FS_RW,
    };
    let ruleset_fd = libc::syscall(
        SYS_LANDLOCK_CREATE_RULESET,
        &attr as *const LandlockRulesetAttr,
        std::mem::size_of::<LandlockRulesetAttr>(),
        0 as libc::c_uint,
    ) as i32;
    if ruleset_fd < 0 {
        return;
    }

    let allow_path = |c_path: &std::ffi::CStr, access: u64| {
        let fd = libc::open(c_path.as_ptr(), libc::O_PATH | libc::O_CLOEXEC);
        if fd >= 0 {
            let rule = LandlockPathBeneathAttr {
                allowed_access: access,
                parent_fd: fd,
            };
            let _ = libc::syscall(
                SYS_LANDLOCK_ADD_RULE,
                ruleset_fd,
                LANDLOCK_RULE_PATH_BENEATH,
                &rule as *const LandlockPathBeneathAttr,
                0 as libc::c_uint,
            );
            libc::close(fd);
        }
    };

    if let Some(p) = allow_rw_rootfs {
        allow_path(p, ACCESS_FS_RW);
    }
    if allow_tmp {
        allow_path(c"/tmp", ACCESS_FS_RW);
    }
    allow_path(c"/usr", ACCESS_FS_READ);
    allow_path(c"/lib", ACCESS_FS_READ);
    allow_path(c"/lib64", ACCESS_FS_READ);
    allow_path(c"/etc/ssl", ACCESS_FS_READ);

    let _ = libc::syscall(SYS_LANDLOCK_RESTRICT_SELF, ruleset_fd, 0 as libc::c_uint);
    libc::close(ruleset_fd);
}
