use ilpanda_updater::{GitHubRelease, GitHubReleaseAsset, PandaUpdater, UpdateStatus};

#[test]
fn test_updater_release_detection_and_sha256() {
    let updater = PandaUpdater::new("1.0.0");

    let release = GitHubRelease {
        tag_name: "v1.2.0".to_string(),
        name: Some("IlPanda 1.2.0".to_string()),
        html_url: "https://github.com/d4ruerk/IlPanda/releases/tag/v1.2.0".to_string(),
        body: Some("Privacy improvements".to_string()),
        assets: vec![],
    };

    let status = updater.evaluate_release(&release);
    match status {
        UpdateStatus::UpdateAvailable { latest_version, .. } => {
            assert_eq!(latest_version, "v1.2.0");
        }
        _ => panic!("Expected update available"),
    }

    // Up to date check
    let current_release = GitHubRelease {
        tag_name: "v1.0.0".to_string(),
        name: None,
        html_url: "".to_string(),
        body: None,
        assets: vec![],
    };
    let status2 = updater.evaluate_release(&current_release);
    assert!(matches!(status2, UpdateStatus::UpToDate));

    // SHA-256 verification
    let fake_binary = b"ILPANDA_COMPILED_BINARY_CONTENT";
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(fake_binary);
    let expected_hash = format!("{:x}", h.finalize());

    assert!(PandaUpdater::verify_asset_sha256(
        fake_binary,
        &expected_hash
    ));
    assert!(!PandaUpdater::verify_asset_sha256(
        fake_binary,
        "deadbeef1234567890"
    ));
}

#[test]
fn test_platform_asset_selection_and_checksum_parsing() {
    let release = GitHubRelease {
        tag_name: "v1.3.0".to_string(),
        name: Some("IlPanda 1.3.0".to_string()),
        html_url: "https://github.com/d4ruerk/IlPanda/releases/tag/v1.3.0".to_string(),
        body: None,
        assets: vec![
            GitHubReleaseAsset {
                name: "IlPanda-v1.3.0-linux-x86_64.tar.gz.sha256".to_string(),
                browser_download_url:
                    "https://github.com/d4ruerk/IlPanda/releases/download/v1.3.0/IlPanda-v1.3.0-linux-x86_64.tar.gz.sha256"
                        .to_string(),
                size: 128,
            },
            GitHubReleaseAsset {
                name: "IlPanda-v1.3.0-linux-x86_64.tar.gz".to_string(),
                browser_download_url:
                    "https://github.com/d4ruerk/IlPanda/releases/download/v1.3.0/IlPanda-v1.3.0-linux-x86_64.tar.gz"
                        .to_string(),
                size: 12_000_000,
            },
            GitHubReleaseAsset {
                name: "IlPanda-v1.3.0-linux-x86_64.flatpak".to_string(),
                browser_download_url:
                    "https://github.com/d4ruerk/IlPanda/releases/download/v1.3.0/IlPanda-v1.3.0-linux-x86_64.flatpak"
                        .to_string(),
                size: 20_000_000,
            },
        ],
    };

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        let native =
            PandaUpdater::pick_platform_asset_for_env(&release, false).expect("native linux asset");
        assert_eq!(native.name, "IlPanda-v1.3.0-linux-x86_64.tar.gz");

        let flatpak =
            PandaUpdater::pick_platform_asset_for_env(&release, true).expect("flatpak linux asset");
        assert_eq!(flatpak.name, "IlPanda-v1.3.0-linux-x86_64.flatpak");
    }

    let csum = PandaUpdater::pick_checksum_asset(&release, "IlPanda-v1.3.0-linux-x86_64.tar.gz")
        .expect("matching sha256 asset");
    assert_eq!(csum.name, "IlPanda-v1.3.0-linux-x86_64.tar.gz.sha256");

    let digest = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let sums_file = format!(
        "{digest}  ./IlPanda-v1.3.0-linux-x86_64.tar.gz\n\
         ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff  other.bin\n"
    );
    assert_eq!(
        PandaUpdater::extract_sha256_for_asset(&sums_file, "IlPanda-v1.3.0-linux-x86_64.tar.gz"),
        Some(digest.to_string())
    );
}

#[test]
fn test_atomic_binary_apply_preserves_backup() {
    let dir = std::env::temp_dir().join(format!(
        "ilpanda_updater_atomic_test_{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let current_exe = dir.join("ilpanda");
    let staged_new = dir.join("ilpanda_new");
    std::fs::write(&current_exe, b"OLD_BINARY_V1_2_0").unwrap();
    std::fs::write(&staged_new, b"NEW_BINARY_V1_3_0").unwrap();

    let backup = PandaUpdater::apply_binary_to_target(&staged_new, &current_exe)
        .expect("atomic apply should succeed")
        .expect("backup should be created");

    assert_eq!(std::fs::read(&current_exe).unwrap(), b"NEW_BINARY_V1_3_0");
    assert_eq!(std::fs::read(&backup).unwrap(), b"OLD_BINARY_V1_2_0");

    let _ = std::fs::remove_dir_all(&dir);
}
