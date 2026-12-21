// SPDX-License-Identifier: GPL-3.0-or-later
#![forbid(unsafe_code)]

//! Must Container Sandbox Supervisor (Docker-like per-tab isolation in Rust)
//!
//! Each tab runs inside an isolated ephemeral container specification with:
//! - Ephemeral per-tab VFS rootfs & canary honeypot tripwires monitored via kernel inotify
//! - `PR_SET_NO_NEW_PRIVS` & Landlock LSM confinement for spawned worker processes
//! - Resource limits (RLIMIT_AS RAM cap, RLIMIT_NOFILE descriptor cap)
//! - Immediate SIGKILL + origin blacklisting on canary access

use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use tokio::sync::RwLock;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum ContainerIsolationLevel {
    FlatpakNested,
    LinuxNamespacesStrict,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ContainerResourceLimits {
    pub max_memory_mb: u64,
    pub max_open_files: u64,
    pub cpu_quota_percent: u8,
}

impl Default for ContainerResourceLimits {
    fn default() -> Self {
        Self {
            max_memory_mb: 256,
            max_open_files: 512,
            cpu_quota_percent: 50,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContainerSpec {
    pub container_id: String,
    pub origin: String,
    pub rootfs_path: PathBuf,
    pub limits: ContainerResourceLimits,
    pub namespaces_enabled: Vec<String>,
    pub no_new_privs: bool,
    pub landlock_enabled: bool,
    pub isolation_level: ContainerIsolationLevel,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KernelContainerCapabilities {
    pub inside_flatpak: bool,
    pub unprivileged_userns_supported: bool,
    pub landlock_supported: bool,
    pub landlock_abi_version: i32,
    pub no_new_privs_supported: bool,
    pub rlimit_supported: bool,
    pub inotify_supported: bool,
}

impl KernelContainerCapabilities {
    /// Probes Linux kernel container & Landlock LSM capabilities safely without modifying process state.
    pub fn probe() -> Self {
        #[cfg(target_os = "linux")]
        {
            let inside_flatpak = Path::new("/.flatpak-info").exists();
            let unprivileged_userns_supported =
                fs::read_to_string("/proc/sys/kernel/unprivileged_userns_clone")
                    .map(|s| s.trim() == "1")
                    .unwrap_or(!inside_flatpak);
            let landlock_abi_version = must_sys::sandbox::probe_landlock_abi();
            let landlock_supported = landlock_abi_version > 0;
            Self {
                inside_flatpak,
                unprivileged_userns_supported,
                landlock_supported,
                landlock_abi_version,
                no_new_privs_supported: true,
                rlimit_supported: true,
                inotify_supported: true,
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            Self {
                inside_flatpak: false,
                unprivileged_userns_supported: false,
                landlock_supported: false,
                landlock_abi_version: 0,
                no_new_privs_supported: false,
                rlimit_supported: false,
                inotify_supported: false,
            }
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IntrusionIncident {
    pub timestamp_epoch_secs: u64,
    pub tab_id: String,
    pub rogue_pid: u32,
    pub triggered_canary_file: String,
    pub origin: String,
    pub response_time_micros: u64,
    pub action_taken: String,
    pub security_level: String,
}

pub struct TabSandbox {
    pub tab_id: String,
    pub vfs_path: PathBuf,
    pub tab_pid: Option<u32>,
    pub domain: String,
    pub canary_files: Vec<PathBuf>,
    pub container_spec: ContainerSpec,
}

pub struct SandboxSupervisor {
    base_vfs_root: PathBuf,
    active_sandboxes: Arc<RwLock<Vec<TabSandbox>>>,
    blacklisted_domains: Arc<RwLock<HashSet<String>>>,
    intrusion_log: Arc<RwLock<Vec<IntrusionIncident>>>,
    unwatch_queue: Arc<Mutex<Vec<String>>>,
    is_running: Arc<AtomicBool>,
    default_limits: ContainerResourceLimits,
    capabilities: KernelContainerCapabilities,
}

impl SandboxSupervisor {
    pub fn new(base_vfs_root: PathBuf) -> Self {
        fs::create_dir_all(&base_vfs_root).unwrap_or_default();

        Self {
            base_vfs_root,
            active_sandboxes: Arc::new(RwLock::new(Vec::new())),
            blacklisted_domains: Arc::new(RwLock::new(HashSet::new())),
            intrusion_log: Arc::new(RwLock::new(Vec::new())),
            unwatch_queue: Arc::new(Mutex::new(Vec::new())),
            is_running: Arc::new(AtomicBool::new(true)),
            default_limits: ContainerResourceLimits::default(),
            capabilities: KernelContainerCapabilities::probe(),
        }
    }

    pub fn shutdown(&self) {
        self.is_running.store(false, Ordering::Release);
    }

    pub fn capabilities(&self) -> &KernelContainerCapabilities {
        &self.capabilities
    }

    pub fn build_container_spec(
        &self,
        tab_id: &str,
        domain: &str,
        rootfs_path: PathBuf,
    ) -> ContainerSpec {
        let isolation_level = if self.capabilities.inside_flatpak {
            ContainerIsolationLevel::FlatpakNested
        } else {
            ContainerIsolationLevel::LinuxNamespacesStrict
        };
        let mut namespaces = Vec::new();
        if self.capabilities.inside_flatpak {
            namespaces.push("flatpak-bwrap".to_string());
        }
        if self.capabilities.landlock_supported {
            namespaces.push("landlock".to_string());
        }
        ContainerSpec {
            container_id: format!("must-ctr-{}", tab_id),
            origin: domain.to_string(),
            rootfs_path,
            limits: self.default_limits.clone(),
            namespaces_enabled: namespaces,
            no_new_privs: true,
            landlock_enabled: self.capabilities.landlock_supported,
            isolation_level,
        }
    }

    /// Spawns a child worker process confined with cleared environment, process_group(0),
    /// container rlimits, NO_NEW_PRIVS, and Landlock LSM (when supported).
    pub fn spawn_isolated_tab_worker(
        spec: &ContainerSpec,
        program: &str,
        args: &[&str],
    ) -> anyhow::Result<std::process::Child> {
        let mut cmd = std::process::Command::new(program);
        cmd.args(args);
        cmd.current_dir(&spec.rootfs_path);
        cmd.env_clear();
        if let Ok(path) = std::env::var("PATH") {
            cmd.env("PATH", path);
        }
        if let Ok(lang) = std::env::var("LANG") {
            cmd.env("LANG", lang);
        }
        cmd.env("MUST_CONTAINER_ID", &spec.container_id);
        cmd.env("MUST_ORIGIN", &spec.origin);
        cmd.env("HOME", &spec.rootfs_path);

        let cfg = must_sys::sandbox::ChildConfinementConfig {
            max_memory_mb: spec.limits.max_memory_mb,
            max_open_files: spec.limits.max_open_files,
            no_new_privs: spec.no_new_privs,
            try_user_namespaces: false,
            use_landlock: spec.landlock_enabled,
            allow_rw_rootfs: Some(spec.rootfs_path.clone()),
        };
        must_sys::sandbox::configure_child_confinement(&mut cmd, &cfg);

        let child = cmd.spawn()?;
        Ok(child)
    }

    /// Creates an ephemeral virtual tab container filesystem and arms kernel Canary honeypots.
    pub async fn create_tab_sandbox(
        &self,
        tab_id: &str,
        domain: &str,
        tab_pid: Option<u32>,
    ) -> anyhow::Result<PathBuf> {
        let safe_tab_id = sanitize_tab_id(tab_id)?;
        let norm_domain = domain.trim().to_ascii_lowercase();
        {
            let blacklist = self.blacklisted_domains.read().await;
            if blacklist.contains(&norm_domain) {
                anyhow::bail!(
                    "Zero-Trust Access Block: Domain '{}' is blacklisted due to a prior sandbox escape attempt",
                    domain
                );
            }
        }

        let tab_vfs = self
            .base_vfs_root
            .join(format!("must-container-{}", safe_tab_id));
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            let mut b = fs::DirBuilder::new();
            b.recursive(true).mode(0o700);
            b.create(&tab_vfs)?;
        }
        #[cfg(not(unix))]
        {
            fs::create_dir_all(&tab_vfs)?;
        }

        let canaries = vec![
            tab_vfs.join("Login Data"),
            tab_vfs.join("cookies.sqlite"),
            tab_vfs.join(".panda_master_key"),
        ];

        for canary in &canaries {
            fs::write(canary, b"BAIT_TRAP_DO_NOT_TOUCH_CRITICAL_HONEYPOT")?;
        }

        let container_spec = self.build_container_spec(safe_tab_id, domain, tab_vfs.clone());

        let sandbox = TabSandbox {
            tab_id: safe_tab_id.to_string(),
            vfs_path: tab_vfs.clone(),
            tab_pid,
            domain: domain.to_string(),
            canary_files: canaries,
            container_spec,
        };

        let mut lock = self.active_sandboxes.write().await;
        lock.retain(|s| s.tab_id != safe_tab_id);
        lock.push(sandbox);

        Ok(tab_vfs)
    }

    pub async fn list_active_containers(&self) -> Vec<ContainerSpec> {
        self.active_sandboxes
            .read()
            .await
            .iter()
            .map(|s| s.container_spec.clone())
            .collect()
    }

    /// Immediate Canary Intrusion Handler:
    /// Terminates the tracked worker process group (if `tab_pid` is set and valid) and purges the VFS.
    pub async fn trigger_canary_tripwire(
        &self,
        tab_id: &str,
        triggered_file: &Path,
    ) -> anyhow::Result<IntrusionIncident> {
        let start = std::time::Instant::now();

        let mut lock = self.active_sandboxes.write().await;
        let index = lock.iter().position(|s| s.tab_id == tab_id);

        if let Some(idx) = index {
            let sandbox = lock.remove(idx);
            let rogue_pid = sandbox.tab_pid.unwrap_or(0);
            let domain = sandbox.domain.clone();

            if rogue_pid > 1 {
                must_sys::sandbox::kill_process_group(rogue_pid);
            }

            if let Ok(mut q) = self.unwatch_queue.lock() {
                q.push(sandbox.tab_id.clone());
            }

            {
                let mut bl = self.blacklisted_domains.write().await;
                bl.insert(domain.trim().to_ascii_lowercase());
            }

            let _ = fs::remove_dir_all(&sandbox.vfs_path);

            let elapsed_micros = start.elapsed().as_micros() as u64;

            let action_taken = if rogue_pid > 1 {
                format!(
                    "Container '{}' group -{} terminated with SIGKILL in {} µs; domain blacklisted; VFS purged",
                    sandbox.container_spec.container_id, rogue_pid, elapsed_micros
                )
            } else {
                format!(
                    "Container '{}' domain blacklisted and VFS purged in {} µs (no child PID attached)",
                    sandbox.container_spec.container_id, elapsed_micros
                )
            };

            let incident = IntrusionIncident {
                timestamp_epoch_secs: std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs(),
                tab_id: tab_id.to_string(),
                rogue_pid,
                triggered_canary_file: triggered_file
                    .file_name()
                    .unwrap_or_default()
                    .to_string_lossy()
                    .to_string(),
                origin: domain,
                response_time_micros: elapsed_micros,
                action_taken,
                security_level: "ZERO_TRUST_CONTAINER_INTERCEPTION".to_string(),
            };

            let mut log = self.intrusion_log.write().await;
            if log.len() >= 1024 {
                log.remove(0);
            }
            log.push(incident.clone());

            Ok(incident)
        } else {
            anyhow::bail!("Tab sandbox not found");
        }
    }

    /// Spawns a background kernel inotify monitor thread watching all active tab container VFS directories.
    /// Captures the caller's Tokio runtime handle before spawning the OS thread so tripwires actually fire.
    pub fn start_inotify_monitor(self: Arc<Self>) {
        #[cfg(target_os = "linux")]
        {
            let rt_handle = tokio::runtime::Handle::try_current().ok();
            let weak_self = Arc::downgrade(&self);
            std::thread::spawn(move || {
                let mut watcher = match must_sys::sandbox::InotifyWatcher::new() {
                    Some(w) => w,
                    None => return,
                };

                while let Some(sup) = weak_self.upgrade() {
                    if !sup.is_running.load(Ordering::Acquire) {
                        break;
                    }

                    if let Ok(mut q) = sup.unwatch_queue.lock() {
                        for key in q.drain(..) {
                            watcher.unwatch_key(&key);
                        }
                    }

                    if let Ok(guard) = sup.active_sandboxes.try_read() {
                        for sb in guard.iter() {
                            watcher.watch_dir(&sb.tab_id, &sb.vfs_path);
                        }
                    }

                    for (tab_id, vfs_path, fname) in watcher.poll_events() {
                        if matches!(
                            fname.as_str(),
                            "Login Data" | "cookies.sqlite" | ".panda_master_key"
                        ) {
                            let sup_task = sup.clone();
                            let path = vfs_path.join(&fname);
                            watcher.unwatch_key(&tab_id);
                            if let Some(ref rt) = rt_handle {
                                rt.spawn(async move {
                                    let _ = sup_task.trigger_canary_tripwire(&tab_id, &path).await;
                                });
                            } else {
                                // BUG-028: Fail-closed synchronous purge if no Tokio runtime handle was captured
                                let _ = fs::remove_dir_all(&vfs_path);
                            }
                        }
                    }

                    drop(sup);
                    std::thread::sleep(std::time::Duration::from_millis(25));
                }
            });
        }
    }

    pub async fn is_domain_blacklisted(&self, domain: &str) -> bool {
        let norm = domain.trim().to_ascii_lowercase();
        self.blacklisted_domains.read().await.contains(&norm)
    }

    pub async fn get_intrusion_incidents(&self) -> Vec<IntrusionIncident> {
        self.intrusion_log.read().await.clone()
    }

    pub async fn destroy_tab_sandbox(&self, tab_id: &str) {
        if sanitize_tab_id(tab_id).is_err() {
            return;
        }
        let mut lock = self.active_sandboxes.write().await;
        if let Some(idx) = lock.iter().position(|s| s.tab_id == tab_id) {
            let sandbox = lock.remove(idx);
            if let Ok(mut q) = self.unwatch_queue.lock() {
                q.push(sandbox.tab_id.clone());
            }
            let _ = fs::remove_dir_all(&sandbox.vfs_path);
        }
    }
}

fn sanitize_tab_id(tab_id: &str) -> anyhow::Result<&str> {
    let trimmed = tab_id.trim();
    if trimmed.is_empty()
        || trimmed.contains("..")
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains('\0')
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
    {
        anyhow::bail!("Invalid or unsafe sandbox tab_id: '{}'", tab_id);
    }
    Ok(trimmed)
}
