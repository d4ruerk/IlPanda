use ilpanda_updater::{GitHubRelease, PandaUpdater, UpdateStatus};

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
