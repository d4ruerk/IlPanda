mod gui;
use gui::GuiRunner;
use ilpanda_core::config::{ConfigManager, MasterConfig, ProfileSharingMode, TabLayout, ThemeMode};
use ilpanda_core::permissions::{PermissionInterceptor, PermissionState, PermissionType};
use ilpanda_core::privacy::{export_profile_gdpr, shred_directory, ExportableUserData};
use ilpanda_core::profile::{ProfileManager, MUST_SHIELD_ID};
use ilpanda_core::{APP_ID, AUTHOR, ENGINE_NAME, KOFI_URL, LICENSE_NAME, REPO_URL};
use ilpanda_engine::{
    MustEngine, MustMemoryManager, MustRuleAsset, MustRuleRelease, MustRuleUpdateResult,
    MustShieldEngine, MustShieldRuleUpdater, MustTab, OriginSiteIsolator, TabState,
};
use ilpanda_sandbox::SandboxSupervisor;
use ilpanda_ui::{AdaptiveChromaticEngine, InternalPagesRenderer, RgbColor};
use ilpanda_updater::{GitHubRelease, PandaUpdater, UpdateStatus};
use ilpanda_vaultd::{VaultCredential, VaultRequest, VaultResponse, VaultServer};
use ilpanda_webapp::{WebAppIsolationMode, WebAppManager};
use must_extensions::MustExtensionManager;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::RwLock;

#[tokio::main(flavor = "current_thread")]
async fn main() -> anyhow::Result<()> {
    #[cfg(target_os = "linux")]
    {
        if std::env::var_os("MALLOC_ARENA_MAX").is_none() {
            std::env::set_var("MALLOC_ARENA_MAX", "2");
        }
        if std::env::var_os("MALLOC_MMAP_THRESHOLD_").is_none() {
            std::env::set_var("MALLOC_MMAP_THRESHOLD_", "131072");
        }
    }
    let args: Vec<String> = std::env::args().collect();

    if args.iter().any(|a| a == "--version" || a == "-V") {
        println!("IlPanda {}", ilpanda_core::version());
        return Ok(());
    }

    if args.iter().any(|a| a == "--help" || a == "-h") {
        println!(
            "IlPanda Browser v{} ({}, {})\n\
             Uso: ilpanda [OPZIONI] [URL]\n\n\
             Opzioni:\n\
               -V, --version          Stampa la versione ed esce\n\
               -h, --help             Mostra questo messaggio ed esce\n\
                   --private          Avvia una sessione effimera (Solo RAM)\n\
                   --app=<URL>        Avvia un URL http(s) come WebApp standalone\n\
                   --app-name=<NOME>  Titolo finestra per la modalità WebApp\n\
                   --container=<ID>   Isola i dati della WebApp in un micro-container\n\
                   --mcp              Avvia il server MCP stdio\n\
                   --test-suite       Esegue la suite di verifica master",
            ilpanda_core::version(),
            ENGINE_NAME,
            LICENSE_NAME
        );
        return Ok(());
    }

    if args
        .iter()
        .any(|a| a == "--test-suite" || a == "--run-master-tests")
    {
        println!("🐼 ===================================================================");
        println!("🐼 Executing IlPanda Must Master Verification & Security Test Suite");
        println!("🐼 ===================================================================");
        return run_full_master_test_suite().await;
    }

    if args.iter().any(|a| a == "--mcp" || a == "mcp") {
        return ilpanda_mcp::run_mcp_stdio_server().await;
    }

    println!(
        "🐼 Starting IlPanda Browser v{} (Architettura {}, {})",
        ilpanda_core::version(),
        ENGINE_NAME,
        LICENSE_NAME
    );
    println!("App ID: {} | Author: {}", APP_ID, AUTHOR);
    println!("Repository: {} | Donations: {}", REPO_URL, KOFI_URL);

    #[cfg(target_os = "windows")]
    let base_dir = std::env::var("LOCALAPPDATA")
        .map(|p| PathBuf::from(p).join("IlPanda"))
        .unwrap_or_else(|_| {
            let userprofile = std::env::var("USERPROFILE").unwrap_or_else(|_| "C:\\".to_string());
            PathBuf::from(userprofile).join(".ilpanda")
        });

    #[cfg(target_os = "macos")]
    let base_dir = {
        let home = std::env::var("HOME").map_err(|_| anyhow::anyhow!("HOME env var required"))?;
        PathBuf::from(home).join("Library/Application Support/IlPanda")
    };

    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    let base_dir = {
        let root = std::env::var("XDG_DATA_HOME")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
            .or_else(|| {
                std::env::var("HOME")
                    .ok()
                    .filter(|s| !s.trim().is_empty())
                    .map(|home| PathBuf::from(home).join(".local/share"))
            })
            .ok_or_else(|| anyhow::anyhow!("HOME or XDG_DATA_HOME must be set"))?;
        let candidate = root.join("ilpanda");

        std::fs::create_dir_all(&candidate)?;
        candidate
    };

    #[cfg(target_os = "windows")]
    let config_path = std::env::var("APPDATA")
        .map(|p| PathBuf::from(p).join("IlPanda/master_config.toml"))
        .unwrap_or_else(|_| base_dir.join("master_config.toml"));

    #[cfg(target_os = "macos")]
    let config_path = {
        let home = std::env::var("HOME").map_err(|_| anyhow::anyhow!("HOME env var required"))?;
        PathBuf::from(home).join("Library/Preferences/IlPanda/master_config.toml")
    };

    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    let config_path = {
        let root = std::env::var("XDG_CONFIG_HOME")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
            .or_else(|| {
                std::env::var("HOME")
                    .ok()
                    .filter(|s| !s.trim().is_empty())
                    .map(|home| PathBuf::from(home).join(".config"))
            })
            .ok_or_else(|| anyhow::anyhow!("HOME or XDG_CONFIG_HOME must be set"))?;
        let config_dir = root.join("ilpanda");

        if std::fs::create_dir_all(&config_dir).is_ok() {
            config_dir.join("master_config.toml")
        } else {
            base_dir.join("master_config.toml")
        }
    };

    let config_mgr = ConfigManager::new(config_path.clone());
    let cfg = config_mgr.get().await;

    // M-29: Set JSC JIT hardening env vars before spawning any helper threads
    if cfg.privacy.security_profile == ilpanda_core::config::WebSecurityProfile::Lockdown {
        std::env::set_var("JSC_useJIT", "0");
        std::env::set_var("JSC_useDFGJIT", "0");
        std::env::set_var("JSC_useFTLJIT", "0");
    }

    let is_private_mode = args.iter().any(|a| a == "--private");
    let _profile_mgr = ProfileManager::new(base_dir.clone());

    let _permissions = PermissionInterceptor::new();
    let sandbox_supervisor = Arc::new(SandboxSupervisor::new(base_dir.join("containers")));
    sandbox_supervisor.clone().start_inotify_monitor();

    let _must_engine = MustEngine::new();
    let _must_shield = MustShieldEngine::new(&cfg.privacy.must_shield_version);
    let _shield_updater = MustShieldRuleUpdater::new(&cfg.privacy.must_shield_version);
    let _updater = PandaUpdater::new(ilpanda_core::version());
    let _webapp_mgr = WebAppManager::new(base_dir.join("webapps"));

    let extensions_dir = base_dir.join("extensions");
    let ext_mgr = MustExtensionManager::new(extensions_dir.clone());
    let exts = ext_mgr.list_extensions();

    let mut app_url: Option<String> = None;
    let mut app_name: Option<String> = None;
    let mut container_id: Option<String> = None;
    let mut pos_url: Option<String> = None;
    let mut i = 1;
    while i < args.len() {
        let a = &args[i];
        if let Some(v) = a.strip_prefix("--app=") {
            app_url = Some(v.to_string());
        } else if a == "--app" && i + 1 < args.len() {
            i += 1;
            app_url = Some(args[i].clone());
        } else if let Some(v) = a.strip_prefix("--app-name=") {
            app_name = Some(v.to_string());
        } else if a == "--app-name" && i + 1 < args.len() {
            i += 1;
            app_name = Some(args[i].clone());
        } else if let Some(v) = a.strip_prefix("--container=") {
            let safe: String = v
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
                .collect();
            if !safe.is_empty() {
                container_id = Some(safe);
            }
        } else if !a.starts_with('-') && pos_url.is_none() {
            pos_url = Some(a.clone());
        }
        i += 1;
    }

    // M-25 + BUG-103: Validate --app= URL strictly via url::Url::parse (case-insensitive http/https only)
    let webapp_mode = match app_url {
        Some(u) => {
            let trimmed = u.trim();
            let parsed = url::Url::parse(trimmed)
                .map_err(|_| anyhow::anyhow!("Invalid --app URL: malformed URL"))?;
            if !matches!(parsed.scheme(), "http" | "https") {
                anyhow::bail!("Invalid --app URL: only http:// and https:// schemes are allowed");
            }
            Some((
                MustEngine::normalize_and_route_url(parsed.as_str()),
                app_name,
            ))
        }
        None => None,
    };
    let effective_data_dir = match container_id {
        Some(ref cid) => {
            let cdir = base_dir.join("webapps").join(cid).join("profile_data");
            let _ = std::fs::create_dir_all(&cdir);
            cdir
        }
        None => base_dir.clone(),
    };
    let effective_extensions_dir = if effective_data_dir != base_dir {
        let ext_dir = effective_data_dir.join("extensions");
        let _ = std::fs::create_dir_all(&ext_dir);
        ext_dir
    } else {
        extensions_dir
    };
    let has_explicit_url = pos_url.is_some();
    let initial_url = webapp_mode
        .as_ref()
        .map(|(u, _)| u.as_str())
        .or(pos_url.as_deref())
        .unwrap_or(cfg.general.homepage_url.as_str());
    let routed_url = MustEngine::normalize_and_route_url(initial_url);

    let html_to_render = if routed_url.starts_with("panda://") {
        InternalPagesRenderer::render_page_with_context(&routed_url, &cfg, &exts, 1)
    } else {
        let theme = AdaptiveChromaticEngine::resolve_theme(
            &cfg.appearance.theme_mode,
            RgbColor::new(28, 29, 34),
        );
        InternalPagesRenderer::render_must_browser_shell(
            &cfg.appearance.tab_layout,
            "IlPanda",
            &routed_url,
            &theme,
        )
    };

    let win_title = webapp_mode
        .as_ref()
        .and_then(|(_, n)| n.as_deref())
        .unwrap_or("IlPanda")
        .to_string();
    let ran_gui = GuiRunner::try_run_gtk_window(
        &win_title,
        &html_to_render,
        &routed_url,
        has_explicit_url,
        webapp_mode,
        cfg,
        config_path,
        effective_extensions_dir,
        is_private_mode,
    );
    if !ran_gui {
        println!(
            "🐼 Running in headless background event loop mode (Press Ctrl+C to terminate)..."
        );
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                println!("🐼 IlPanda Browser shutdown signal received. Exiting gracefully.");
            }
        }
    }

    Ok(())
}

/// Comprehensive Master Automated Test Suite
pub async fn run_full_master_test_suite() -> anyhow::Result<()> {
    println!("\n🔍 [TEST 1 / 6] - Audit di Sicurezza, Container Sandbox & Canary Tripwire...");
    test_security_audit_and_sandbox_escape().await?;

    println!("\n🔍 [TEST 2 / 6] - Verifica Funzionale (Profili, Permessi, WebApp e Updater)...");
    test_functional_profiles_permissions_webapps_updater().await?;

    println!("\n🔍 [TEST 3 / 6] - Controllo Estetico Must, Branding d4ruerk, GPL-3.0 & Ko-fi...");
    test_ui_aesthetic_must_and_kofi().await?;

    println!("\n🔍 [TEST 4 / 6] - Circuito Nativo Must Shield (100% Rust) & Rulepack Updater...");
    test_must_shield_native_and_updater().await?;

    println!("\n🔍 [TEST 5 / 6] - Architettura Must, Estensioni Native Chrome (.crx) & Firefox (.xpi)...");
    test_must_and_extensions().await?;

    println!("\n🔍 [TEST 6 / 6] - Zero-Leak, GDPR Shredding & Must Memory Saver...");
    test_gdpr_shredding_and_resource_optimization().await?;

    println!("\n🎉 =========================================================");
    println!("🎉 ALL 6 MASTER VERIFICATION TESTS PASSED SUCCESSFULLY! 🐼");
    println!("🎉 =========================================================");
    Ok(())
}

struct SelfTestTempDir {
    path: PathBuf,
}

impl SelfTestTempDir {
    fn new() -> anyhow::Result<Self> {
        let mut rnd = [0u8; 8];
        let _ = ilpanda_core::crypto::try_generate_random_bytes(&mut rnd);
        let hex: String = rnd.iter().map(|b| format!("{:02x}", b)).collect();
        let path =
            std::env::temp_dir().join(format!("ilpanda-selftest-{}-{}", std::process::id(), hex));
        std::fs::create_dir_all(&path)?;
        Ok(Self { path })
    }

    fn path(&self) -> &std::path::Path {
        &self.path
    }
}

impl Drop for SelfTestTempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

async fn test_security_audit_and_sandbox_escape() -> anyhow::Result<()> {
    let tmp_dir = SelfTestTempDir::new()?;
    let supervisor = SandboxSupervisor::new(tmp_dir.path().to_path_buf());

    let tab_id = "test-tab-rogue-01";
    let domain = "malicious-exploit-site.test";
    // H-05: Never pass fake hardcoded PIDs like 99999 to SIGKILL! Use None or a real child we spawned.
    let tab_vfs = supervisor.create_tab_sandbox(tab_id, domain, None).await?;
    assert!(tab_vfs.join("Login Data").exists());
    assert!(tab_vfs.join("cookies.sqlite").exists());
    assert!(tab_vfs.join(".panda_master_key").exists());

    let incident = supervisor
        .trigger_canary_tripwire(tab_id, &tab_vfs.join("Login Data"))
        .await?;
    assert!(incident.response_time_micros < 5000);
    assert_eq!(incident.rogue_pid, 0);
    assert!(supervisor.is_domain_blacklisted(domain).await);

    let second_attempt = supervisor.create_tab_sandbox("tab-02", domain, None).await;
    assert!(second_attempt.is_err());

    let base_prof_dir = tmp_dir.path().join("profiles_test");
    let prof_mgr = ProfileManager::new(base_prof_dir);
    prof_mgr
        .unlock_profile("alice", "alice_secret_pass")
        .await?;
    prof_mgr
        .save_encrypted_file("alice", "wallet_backup.txt", b"ALICE_CONFIDENTIAL_DATA")
        .await?;
    prof_mgr.unlock_profile("bob", "bob_secret_pass").await?;
    assert!(prof_mgr
        .read_decrypted_file("alice", "wallet_backup.txt")
        .await
        .is_err());

    let vault_storage = tmp_dir.path().join("vault_test.db");
    let session_key = Arc::new(RwLock::new(None));
    let creds = Arc::new(RwLock::new(HashMap::new()));
    let tokens = Arc::new(RwLock::new(HashMap::new()));
    let failed = Arc::new(RwLock::new(0));
    let last_fail = Arc::new(RwLock::new(Instant::now()));

    assert!(VaultServer::constant_time_compare(
        "exact_match_token",
        "exact_match_token"
    ));
    assert!(!VaultServer::constant_time_compare(
        "exact_match_token",
        "wrong_match_token"
    ));

    let bad_req = VaultRequest::StoreCredential {
        user_action_token: "invalid".to_string(),
        credential: VaultCredential {
            id: "1".to_string(),
            domain: "bank.com".to_string(),
            username: "u".to_string(),
            password: "p".to_string(),
            created_at_utc: 0,
        },
    };
    let bad_bytes = serde_json::to_vec(&bad_req)?;
    let bad_resp = VaultServer::handle_client_request(
        &bad_bytes,
        "selftest_auth_secret",
        session_key,
        creds,
        tokens,
        &vault_storage,
        failed,
        last_fail,
    )
    .await;
    assert!(matches!(bad_resp, VaultResponse::AccessDenied(_)));

    println!("  ✅ Test 1 PASSED!");
    Ok(())
}

async fn test_functional_profiles_permissions_webapps_updater() -> anyhow::Result<()> {
    let tmp_dir = SelfTestTempDir::new()?;
    let master_cfg = MasterConfig::default();
    let prof_mgr = ProfileManager::new(tmp_dir.path().join("prof_data"));

    let shared_cfg = prof_mgr.get_profile_config("prof_a", ProfileSharingMode::Shared, &master_cfg);
    assert_eq!(shared_cfg, master_cfg);

    let mut modified_b = master_cfg.clone();
    modified_b.appearance.theme_mode = ThemeMode::StaticBambooGreen;
    prof_mgr.save_profile_config_override("prof_b", &modified_b)?;

    let cow_cfg_b = prof_mgr.get_profile_config(
        "prof_b",
        ProfileSharingMode::IsolatedCopyOnWrite,
        &master_cfg,
    );
    assert_eq!(
        cow_cfg_b.appearance.theme_mode,
        ThemeMode::StaticBambooGreen
    );

    let cow_cfg_a = prof_mgr.get_profile_config(
        "prof_a",
        ProfileSharingMode::IsolatedCopyOnWrite,
        &master_cfg,
    );
    assert_eq!(
        cow_cfg_a.appearance.theme_mode,
        master_cfg.appearance.theme_mode
    );

    let interceptor = PermissionInterceptor::new();
    interceptor
        .set_permission(
            "ext_translator",
            PermissionType::Clipboard,
            PermissionState::TemporaryActiveTabOnly("tab_123".to_string()),
            Some("tab_123".to_string()),
        )
        .await;
    assert!(
        interceptor
            .check_permission("ext_translator", PermissionType::Clipboard, Some("tab_123"))
            .await
    );
    assert!(
        !interceptor
            .check_permission("ext_translator", PermissionType::Clipboard, Some("tab_999"))
            .await
    );
    assert_eq!(
        PermissionInterceptor::generate_mock_response(PermissionType::Clipboard).mock_value,
        ""
    );
    interceptor.on_tab_closed("tab_123").await;
    assert!(
        !interceptor
            .check_permission("ext_translator", PermissionType::Clipboard, Some("tab_123"))
            .await
    );

    let synthetic_manifest = WebAppManager::create_synthetic_manifest(
        "https://web.whatsapp.com",
        Some("WhatsApp Web"),
        Some("https://web.whatsapp.com/favicon.png"),
        WebAppIsolationMode::IsolatedMicroContainer {
            container_id: "whatsapp_sandbox".to_string(),
        },
    )?;
    assert_eq!(synthetic_manifest.name, "WhatsApp Web");

    let updater = PandaUpdater::new("1.0.0");
    let release = GitHubRelease {
        tag_name: "v99.0.0".to_string(),
        name: Some("IlPanda v99.0.0 Future Release".to_string()),
        html_url: "https://github.com/d4ruerk/IlPanda/releases/tag/v99.0.0".to_string(),
        body: Some("Security & Must updates".to_string()),
        assets: vec![],
    };
    assert!(matches!(
        updater.evaluate_release(&release),
        UpdateStatus::UpdateAvailable { .. }
    ));

    println!("  ✅ Test 2 PASSED!");
    Ok(())
}

async fn test_ui_aesthetic_must_and_kofi() -> anyhow::Result<()> {
    let default_config = MasterConfig::default();
    assert_eq!(default_config.appearance.tab_layout, TabLayout::Vertical);
    assert_eq!(default_config.appearance.theme_mode, ThemeMode::Adaptive);

    let theme =
        AdaptiveChromaticEngine::resolve_theme(&ThemeMode::Adaptive, RgbColor::new(222, 88, 51));
    let gtk_css = theme.generate_gtk_css();
    assert!(gtk_css.contains(".must-sidebar"));
    assert!(gtk_css.contains(".must-viewport-frame"));

    let about_html = InternalPagesRenderer::render_page("panda://about");
    assert!(about_html.contains("https://ko-fi.com/d4ruerk"));
    assert!(about_html.contains("io.github.d4ruerk.IlPanda"));
    assert!(about_html.contains("d4ruerk"));
    assert!(about_html.contains("GPL-3.0-or-later"));
    assert!(about_html.contains("WebKit2GTK (transitorio"));

    let newtab_html = InternalPagesRenderer::render_page("panda://newtab");
    assert!(!newtab_html.contains("STATISTICHE"));
    assert!(newtab_html.contains("Notizie dal mondo"));
    assert!(newtab_html.contains("Zero Egress"));
    assert!(!newtab_html.contains("images.unsplash.com"));
    assert!(!newtab_html.contains("https://duckduckgo.com"));

    let settings_html = InternalPagesRenderer::render_page("panda://settings");
    assert!(settings_html.contains("https://ko-fi.com/d4ruerk"));
    assert!(settings_html.contains("Generale"));
    assert!(settings_html.contains("Motore di ricerca"));
    assert!(settings_html.contains("Cerca nelle impostazioni"));
    assert!(settings_html.contains("Privacy"));
    assert!(settings_html.contains("Cassaforte"));
    assert!(settings_html.contains("AdBlock"));

    let profiles_html = InternalPagesRenderer::render_page("panda://profiles");
    assert!(profiles_html.contains("Nessun profilo utente salvato"));
    assert!(profiles_html.contains("Sessione") || profiles_html.contains("Temporaneo"));

    let welcome_html = InternalPagesRenderer::render_page("panda://welcome");
    assert!(welcome_html.contains("data:image/png;base64,"));
    assert!(!welcome_html.contains("Principale"));

    let perms_empty = InternalPagesRenderer::render_page("panda://permissions");
    assert!(perms_empty.contains("Nessun sito visitato"));

    let mut test_ws = ilpanda_core::workspace::WorkspaceStore::default_store();
    test_ws.create_profile("Test", false);
    test_ws.record_site_visit("https://example.org");
    let perms_html = InternalPagesRenderer::render_full_context_with_workspace(
        "panda://permissions",
        &default_config,
        &[],
        1,
        &HashMap::new(),
        false,
        &[],
        &test_ws,
    );
    assert!(perms_html.contains("Consenti sempre"));
    assert!(perms_html.contains("Simula"));

    let vault_html = InternalPagesRenderer::render_page("panda://vault");
    assert!(vault_html.contains("ChaCha20-Poly1305"));

    println!("  ✅ Test 3 PASSED!");
    Ok(())
}

async fn test_must_shield_native_and_updater() -> anyhow::Result<()> {
    let tmp_dir = SelfTestTempDir::new()?;
    let prof_mgr = ProfileManager::new(tmp_dir.path().to_path_buf());

    let exts = prof_mgr.get_installed_extensions().await;
    let shield = exts
        .iter()
        .find(|e| e.id == MUST_SHIELD_ID)
        .expect("Must Shield must be registered by default");
    assert_eq!(shield.license, "GNU GPL-3.0-or-later");
    assert!(shield.is_system_immutable);
    assert!(prof_mgr.uninstall_extension(MUST_SHIELD_ID).await.is_err());

    let shield_engine = MustShieldEngine::new("1.0.0");
    assert!(shield_engine.should_block("https://adservice.google.com/ads.js"));
    assert!(!shield_engine.should_block("https://duckduckgo.com"));

    let mut shield_updater = MustShieldRuleUpdater::new("1.0.0");
    let release = MustRuleRelease {
        tag_name: "1.1.0".to_string(),
        html_url: "https://github.com/d4ruerk/IlPanda/releases/tag/1.1.0".to_string(),
        assets: vec![MustRuleAsset {
            name: "must_shield_1.1.0.mustrules".to_string(),
            browser_download_url:
                "https://github.com/d4ruerk/IlPanda/releases/download/1.1.0/must_shield_1.1.0.mustrules"
                    .to_string(),
            size: 128_000,
        }],
    };
    assert!(matches!(
        shield_updater.check_for_updates(&release),
        MustRuleUpdateResult::NewVersionAvailable { .. }
    ));

    let fake_rules = b"MUST_SHIELD_RULEPACK_PAYLOAD";
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(fake_rules);
    let expected_hash = format!("{:x}", h.finalize());
    assert!(matches!(
        shield_updater.apply_update(fake_rules, &expected_hash, "1.1.0"),
        MustRuleUpdateResult::UpdatedSuccessfully { .. }
    ));

    println!("  ✅ Test 4 PASSED!");
    Ok(())
}

async fn test_must_and_extensions() -> anyhow::Result<()> {
    let mut engine = MustEngine::new();
    let c1 = engine.register_tab_origin("Personal", "https://github.com/d4ruerk");
    let c2 = OriginSiteIsolator::container_id_for("Work", "https://github.com/d4ruerk");
    assert_ne!(c1, c2);

    let tmp_dir = SelfTestTempDir::new()?;
    let ext_dir = tmp_dir.path().join("unpacked_ext");
    std::fs::create_dir_all(&ext_dir)?;
    std::fs::write(
        ext_dir.join("manifest.json"),
        r#"{"manifest_version":3,"name":"Test Must Ext","version":"1.0","content_scripts":[{"matches":["<all_urls>"],"js":["c.js"]}]}"#,
    )?;
    std::fs::write(ext_dir.join("c.js"), "window.__mustExtLoaded = true;")?;

    let mut mgr = MustExtensionManager::new(tmp_dir.path().join("ext_store"));
    let installed = mgr.install_from_path(&ext_dir)?;
    let bundle = mgr.get_injections_for_url("https://duckduckgo.com/");
    assert!(bundle.matched_extensions.contains(&installed.id));
    assert!(bundle
        .js_document_start
        .iter()
        .any(|s| s.contains("window.chrome") && s.contains("window.browser")));

    println!("  ✅ Test 5 PASSED!");
    Ok(())
}

async fn test_gdpr_shredding_and_resource_optimization() -> anyhow::Result<()> {
    let tmp_dir = SelfTestTempDir::new()?;

    let export_dir = tmp_dir.path().join("gdpr_export");
    let user_data = ExportableUserData {
        profile_id: "default".to_string(),
        exported_at_utc: "2026-12-12T21:00:00Z".to_string(),
        bookmarks: vec![ilpanda_core::privacy::BookmarkItem {
            title: "GitHub - IlPanda".to_string(),
            url: REPO_URL.to_string(),
            date_added: "2026-12-12".to_string(),
        }],
        history: vec![ilpanda_core::privacy::HistoryItem {
            title: "DuckDuckGo Privacy".to_string(),
            url: "https://duckduckgo.com".to_string(),
            last_visit: "2026-12-12".to_string(),
            visit_count: 5,
        }],
        preferences: serde_json::json!({ "theme": "adaptive" }),
    };
    export_profile_gdpr(&user_data, &export_dir)?;
    assert!(export_dir.join("gdpr_export.json").exists());

    let target_shred_dir = tmp_dir.path().join("to_shred");
    std::fs::create_dir_all(&target_shred_dir)?;
    std::fs::write(target_shred_dir.join("history.sqlite"), b"SENSITIVE")?;
    shred_directory(&target_shred_dir)?;
    assert!(!target_shred_dir.exists());

    let efficiency_mgr = MustMemoryManager::new(Duration::from_millis(50));
    let mut tabs = vec![
        MustTab::new(
            "tab_active",
            "Active Tab",
            "https://news.ycombinator.com",
            "Personal",
        ),
        MustTab {
            id: "tab_idle".to_string(),
            title: "Old Idle Tab".to_string(),
            current_url: "https://example.com".to_string(),
            favicon_url: None,
            space_id: "Personal".to_string(),
            is_pinned: false,
            is_playing_audio: false,
            has_unsaved_form: false,
            container_id: OriginSiteIsolator::container_id_for("Personal", "https://example.com"),
            tab_group: None,
            state: TabState::Inactive {
                last_interaction: Instant::now() - Duration::from_millis(200),
            },
            estimated_memory_kb: 140 * 1024,
        },
    ];

    let suspended = efficiency_mgr.process_tab_suspensions(&mut tabs);
    assert_eq!(suspended, 1);
    assert!(matches!(tabs[1].state, TabState::Suspended { .. }));
    assert!(tabs[1].estimated_memory_kb <= 5 * 1024);

    MustMemoryManager::unsuspend_tab(&mut tabs[1]);
    assert!(matches!(tabs[1].state, TabState::Active));

    println!("  ✅ Test 6 PASSED!");
    Ok(())
}
