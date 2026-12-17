use ilpanda_sandbox::{
    ContainerIsolationLevel, ContainerResourceLimits, KernelContainerCapabilities,
    SandboxSupervisor,
};

#[tokio::test]
async fn test_canary_honeypot_tripwire_and_sigkill() {
    let tmp = tempfile::tempdir().unwrap();
    let supervisor = SandboxSupervisor::new(tmp.path().to_path_buf());

    let tab_id = "test-tab-untrusted-01";
    let domain = "phishing-bank-login.xyz";
    let mock_pid = 77777u32;

    let vfs = supervisor
        .create_tab_sandbox(tab_id, domain, Some(mock_pid))
        .await
        .unwrap();

    // Verify all 3 decoy files exist
    assert!(vfs.join("Login Data").exists());
    assert!(vfs.join("cookies.sqlite").exists());
    assert!(vfs.join(".panda_master_key").exists());

    // Verify container spec is populated
    let containers = supervisor.list_active_containers().await;
    assert_eq!(containers.len(), 1);
    assert_eq!(containers[0].container_id, "must-ctr-test-tab-untrusted-01");
    assert!(containers[0].no_new_privs);

    // Trigger tripwire on decoy file
    let incident = supervisor
        .trigger_canary_tripwire(tab_id, &vfs.join(".panda_master_key"))
        .await
        .unwrap();

    // Verify sub-millisecond reaction time (< 1000 µs)
    assert!(
        incident.response_time_micros < 1000,
        "Intrusion reaction must be under 1 ms (1000 µs)"
    );
    assert_eq!(incident.rogue_pid, mock_pid);
    assert_eq!(incident.triggered_canary_file, ".panda_master_key");

    // Domain is now blacklisted
    assert!(supervisor.is_domain_blacklisted(domain).await);

    // Spawning another sandbox for this domain is rejected
    assert!(supervisor
        .create_tab_sandbox("tab-02", domain, Some(88888))
        .await
        .is_err());
}

#[test]
fn test_container_capabilities_and_limits() {
    let caps = KernelContainerCapabilities::probe();
    assert!(caps.rlimit_supported || !cfg!(target_os = "linux"));

    let limits = ContainerResourceLimits::default();
    assert_eq!(limits.max_memory_mb, 256);
    assert_eq!(limits.max_open_files, 512);

    let tmp = tempfile::tempdir().unwrap();
    let sup = SandboxSupervisor::new(tmp.path().to_path_buf());
    let spec = sup.build_container_spec("t1", "example.com", tmp.path().to_path_buf());
    assert!(spec.no_new_privs);
    assert_eq!(spec.landlock_enabled, caps.landlock_supported);
    assert!(matches!(
        spec.isolation_level,
        ContainerIsolationLevel::FlatpakNested | ContainerIsolationLevel::LinuxNamespacesStrict
    ));
}
