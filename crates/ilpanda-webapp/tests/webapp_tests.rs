use ilpanda_webapp::{WebAppIsolationMode, WebAppManager};

#[test]
fn test_synthetic_manifest_and_desktop_entry() {
    let tmp = tempfile::tempdir().unwrap();
    let desktop_tmp = tempfile::tempdir().unwrap();
    let mgr =
        WebAppManager::with_desktop_dir(tmp.path().to_path_buf(), desktop_tmp.path().to_path_buf());

    let manifest = WebAppManager::create_synthetic_manifest(
        "https://github.com",
        Some("GitHub Desktop Web"),
        Some("https://github.githubassets.com/favicons/favicon.png"),
        WebAppIsolationMode::IsolatedMicroContainer {
            container_id: "github_isolated".to_string(),
        },
    )
    .unwrap();

    assert_eq!(manifest.name, "GitHub Desktop Web");
    assert!(manifest.id.contains("github_com"));

    let app_dir = mgr.install_webapp(&manifest).unwrap();
    assert!(app_dir.join("manifest.json").exists());
    assert!(desktop_tmp
        .path()
        .join("io.github.d4ruerk.IlPanda.webapp.github_com.desktop")
        .exists());

    // Port-scoped ID collision prevention (L-29)
    let m1 = WebAppManager::create_synthetic_manifest(
        "http://localhost:3000",
        Some("App 3000"),
        None,
        WebAppIsolationMode::SharedWithProfile,
    )
    .unwrap();
    let m2 = WebAppManager::create_synthetic_manifest(
        "http://localhost:8080",
        Some("App 8080"),
        None,
        WebAppIsolationMode::SharedWithProfile,
    )
    .unwrap();
    assert_ne!(m1.id, m2.id);

    // Default manager must NOT write outside webapps_dir (M-30)
    let isolated_mgr = WebAppManager::new(tmp.path().join("isolated"));
    isolated_mgr.install_webapp(&m1).unwrap();
    assert!(!desktop_tmp
        .path()
        .join(format!("{}.desktop", m1.id))
        .exists());

    let desktop_content = mgr.generate_desktop_entry(&manifest);
    assert!(desktop_content.contains("StartupWMClass=io.github.d4ruerk.IlPanda.webapp.github_com"));
    assert!(desktop_content.contains("--container=github_isolated"));
}
