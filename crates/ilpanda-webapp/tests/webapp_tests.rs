use ilpanda_webapp::{WebAppIsolationMode, WebAppManager};

#[test]
fn test_synthetic_manifest_and_desktop_entry() {
    let tmp = tempfile::tempdir().unwrap();
    let mgr = WebAppManager::new(tmp.path().to_path_buf());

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

    let desktop_content = mgr.generate_desktop_entry(&manifest);
    assert!(desktop_content.contains("StartupWMClass=io.github.d4ruerk.IlPanda.webapp.github_com"));
    assert!(desktop_content.contains("--container=github_isolated"));
}
