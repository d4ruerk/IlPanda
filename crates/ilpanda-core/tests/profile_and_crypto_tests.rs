use ilpanda_core::config::{MasterConfig, ProfileSharingMode, ThemeMode};
use ilpanda_core::crypto::{decrypt_profile_data, encrypt_profile_data, SecureKey, NONCE_LEN};
use ilpanda_core::privacy::{
    export_profile_gdpr, shred_directory, BookmarkItem, ExportableUserData, HistoryItem,
};
use ilpanda_core::profile::ProfileManager;

#[tokio::test]
async fn test_secure_key_derivation_and_encryption() {
    let salt = b"PANDA_SALT_12345";
    let key = SecureKey::derive("super_secret_user_passphrase", salt);
    let nonce = [42u8; NONCE_LEN];

    let plaintext = b"Sensitive cookies, session tokens and vault keys";
    let ciphertext = encrypt_profile_data(&key, plaintext, &nonce);

    assert_ne!(ciphertext, plaintext);

    let decrypted =
        decrypt_profile_data(&key, &ciphertext, &nonce).expect("Decryption must succeed");
    assert_eq!(decrypted, plaintext);

    // Tampered ciphertext must fail authentication
    let mut tampered = ciphertext.clone();
    tampered[0] ^= 0xFF;
    assert!(decrypt_profile_data(&key, &tampered, &nonce).is_err());
}

#[tokio::test]
async fn test_horizontal_profile_isolation_and_zeroize() {
    let tmp = tempfile::tempdir().unwrap();
    let mgr = ProfileManager::new(tmp.path().to_path_buf());

    // Alice
    mgr.unlock_profile("alice", "alice_pass").await.unwrap();
    mgr.save_encrypted_file("alice", "bank_account.dat", b"ALICE_SECRET")
        .await
        .unwrap();

    // Verify Alice can read her file
    let data = mgr
        .read_decrypted_file("alice", "bank_account.dat")
        .await
        .unwrap();
    assert_eq!(data, b"ALICE_SECRET");

    // Bob unlocks - Alice's key is zeroized and active profile becomes Bob
    mgr.unlock_profile("bob", "bob_pass").await.unwrap();

    // Bob trying to read Alice's data must fail
    let bob_read_alice = mgr.read_decrypted_file("alice", "bank_account.dat").await;
    assert!(
        bob_read_alice.is_err(),
        "Bob must not be able to read Alice's encrypted data"
    );
}

#[test]
fn test_profile_copy_on_write_mode() {
    let tmp = tempfile::tempdir().unwrap();
    let mgr = ProfileManager::new(tmp.path().to_path_buf());
    let master = MasterConfig::default();

    // In shared mode: both read shared config
    let a_shared = mgr.get_profile_config("prof_a", ProfileSharingMode::Shared, &master);
    assert_eq!(a_shared, master);

    // In CoW mode: prof_b modifies settings
    let mut b_override = master.clone();
    b_override.appearance.theme_mode = ThemeMode::StaticPureBlackOled;
    mgr.save_profile_config_override("prof_b", &b_override)
        .unwrap();

    let b_cfg = mgr.get_profile_config("prof_b", ProfileSharingMode::IsolatedCopyOnWrite, &master);
    assert_eq!(b_cfg.appearance.theme_mode, ThemeMode::StaticPureBlackOled);

    let a_cfg = mgr.get_profile_config("prof_a", ProfileSharingMode::IsolatedCopyOnWrite, &master);
    assert_eq!(
        a_cfg.appearance.theme_mode, master.appearance.theme_mode,
        "Profile A remains untouched"
    );
}

#[test]
fn test_gdpr_export_and_secure_shredding() {
    let tmp = tempfile::tempdir().unwrap();
    let export_dir = tmp.path().join("export");

    let data = ExportableUserData {
        profile_id: "test".to_string(),
        exported_at_utc: "2026-11-14T00:00:00Z".to_string(),
        bookmarks: vec![BookmarkItem {
            title: "IlPanda".to_string(),
            url: "panda://about".to_string(),
            date_added: "2026-11-14".to_string(),
        }],
        history: vec![HistoryItem {
            title: "Settings".to_string(),
            url: "panda://settings".to_string(),
            last_visit: "2026-11-14".to_string(),
            visit_count: 3,
        }],
        preferences: serde_json::json!({ "theme": "adaptive" }),
    };

    export_profile_gdpr(&data, &export_dir).unwrap();
    assert!(export_dir.join("gdpr_export.json").exists());
    assert!(export_dir.join("bookmarks.html").exists());
    assert!(export_dir.join("history_and_bookmarks.csv").exists());

    // Shredding
    shred_directory(&export_dir).unwrap();
    assert!(
        !export_dir.exists(),
        "Directory must be completely erased after shredding"
    );
}

#[test]
fn test_v113_to_v114_config_upgrade_zero_data_loss_and_backup() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg_path = tmp.path().join("master_config.toml");

    // Simulate a legacy v1.1.3 master_config.toml missing v1.1.4 fields
    let legacy_toml = r#"
[general]
homepage_url = "https://github.com/d4ruerk/IlPanda"
language = "it"
news_enabled = true

[appearance]
theme_mode = "MustCoral"
force_smart_dark_mode = true
remote_newtab_wallpaper = false

[audio]
ui_sounds_enabled = false
"#;
    std::fs::write(&cfg_path, legacy_toml).unwrap();

    let loaded = MasterConfig::load_or_default(&cfg_path);
    assert_eq!(
        loaded.config_schema_version,
        MasterConfig::CURRENT_SCHEMA_VERSION
    );
    assert_eq!(
        loaded.general.homepage_url,
        "https://github.com/d4ruerk/IlPanda"
    );
    assert!(loaded.general.news_enabled);
    assert_eq!(loaded.appearance.theme_mode, ThemeMode::MustCoral);
    assert!(loaded.appearance.force_smart_dark_mode);
    assert!(!loaded.appearance.remote_newtab_wallpaper);
    assert!(!loaded.audio.ui_sounds_enabled);
    // New v1.1.4 defaults applied cleanly
    assert!(loaded.appearance.liquid_glass_enabled);
    assert!(loaded.general.auto_check_updates);
    // Pre-upgrade backup created automatically
    assert!(tmp.path().join("master_config.toml.v0.bak").exists());

    // Roundtrip atomic save
    loaded.save_to_file(&cfg_path).unwrap();
    let reloaded = MasterConfig::load_or_default(&cfg_path);
    assert_eq!(reloaded, loaded);
}
