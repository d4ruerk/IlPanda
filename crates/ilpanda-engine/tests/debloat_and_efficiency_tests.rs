use ilpanda_engine::{
    ContainerPriority, MustAntiFingerprintEngine, MustEngine, MustMemoryManager, MustPolicy,
    MustProcessScheduler, MustShieldEngine, MustTab, NetworkDecision, OriginSiteIsolator, TabState,
};
use std::time::{Duration, Instant};

#[test]
fn test_must_architecture_routing_and_isolation() {
    let mut engine = MustEngine::new();

    // Verify Must policies are active
    assert!(engine.is_policy_active(&MustPolicy::ZeroTelemetry));
    assert!(engine.is_policy_active(&MustPolicy::HttpsOnlyUpgrade));
    assert!(engine.is_policy_active(&MustPolicy::AntiFingerprinting));
    assert!(engine.is_policy_active(&MustPolicy::StripTrackingParams));
    assert!(engine.is_policy_active(&MustPolicy::OriginSiteIsolation));
    assert!(engine.is_policy_active(&MustPolicy::ZeroPageCache));
    assert!(engine.is_policy_active(&MustPolicy::BlockThirdPartyTrackers));

    // Internal scheme routing (brand-free)
    assert_eq!(
        MustEngine::normalize_and_route_url("browser://settings"),
        "panda://settings"
    );
    assert_eq!(
        MustEngine::normalize_and_route_url("internal://wallet"),
        "panda://wallet"
    );
    assert_eq!(
        MustEngine::normalize_and_route_url("must://extensions"),
        "panda://extensions"
    );
    assert_eq!(
        MustEngine::normalize_and_route_url("about:blank"),
        "panda://newtab"
    );

    // HTTPS-Only upgrade
    assert_eq!(
        MustEngine::upgrade_https_if_needed("http://example.com/page", true),
        "https://example.com/page"
    );
    assert_eq!(
        MustEngine::upgrade_https_if_needed("http://localhost:8080/", true),
        "http://localhost:8080/"
    );

    // Tracking query stripping (including AliExpress / e-commerce trackers)
    let dirty_url = "https://example.com/product?id=42&utm_source=twitter&fbclid=12345&gclid=67890&spm=a2g0o.home";
    let clean_url = MustEngine::strip_tracking_parameters(dirty_url);
    assert_eq!(clean_url, "https://example.com/product?id=42");

    // Fortress anti-fingerprinting shield
    let shield_js = MustAntiFingerprintEngine::build_fortress_script(true, true, true, true);
    assert!(shield_js.contains("AudioBuffer.prototype.getChannelData"));
    assert!(shield_js.contains("userAgentData"));
    assert!(shield_js.contains("speechSynthesis"));
    assert!(shield_js.contains("getBattery"));
    assert!(shield_js.contains("iceTransportPolicy"));
    assert!(MustAntiFingerprintEngine::NORMALIZED_USER_AGENT.contains("Linux x86_64"));

    // Origin site isolation across spaces
    let c1 = engine.register_tab_origin("Personal", "https://github.com/d4ruerk");
    let c2 = engine.register_tab_origin("Work", "https://github.com/d4ruerk");
    let c3 = OriginSiteIsolator::container_id_for("Personal", "https://youtube.com");
    assert_ne!(
        c1, c2,
        "Same origin in different spaces must have isolated containers"
    );
    assert_ne!(c1, c3, "Different origins must have isolated containers");

    // First-party Must Shield blocker
    let shield = MustShieldEngine::new("1.0.0");
    assert!(shield.should_block("https://adservice.google.com/ads.js"));
    assert!(shield.should_block("https://pagead2.googlesyndication.com/pagead.js"));
    assert!(!shield.should_block("https://duckduckgo.com"));
}

#[test]
fn test_must_memory_protects_audio_and_unsaved_form_tabs() {
    let mgr = MustMemoryManager::new(Duration::from_millis(10));
    let old = Instant::now() - Duration::from_secs(60);

    let mut audio_tab = MustTab::new("audio", "Music", "https://music.example", "Personal");
    audio_tab.is_playing_audio = true;
    audio_tab.state = TabState::Inactive {
        last_interaction: old,
    };

    let mut form_tab = MustTab::new("form", "Draft", "https://docs.example", "Personal");
    form_tab.has_unsaved_form = true;
    form_tab.state = TabState::Inactive {
        last_interaction: old,
    };

    let mut idle_tab = MustTab::new("idle", "Idle", "https://idle.example", "Personal");
    idle_tab.state = TabState::Inactive {
        last_interaction: old,
    };

    let mut tabs = vec![audio_tab, form_tab, idle_tab];
    let suspended = mgr.process_tab_suspensions(&mut tabs);
    assert_eq!(suspended, 1);
    assert!(!matches!(tabs[0].state, TabState::Suspended { .. }));
    assert!(!matches!(tabs[1].state, TabState::Suspended { .. }));
    assert!(matches!(tabs[2].state, TabState::Suspended { .. }));
}

#[test]
fn test_must_memory_manager_and_suspension() {
    let efficiency = MustMemoryManager::new(Duration::from_millis(50));
    let mut tabs = vec![
        MustTab::new("active_tab", "IlPanda Tab", "panda://newtab", "Personal"),
        MustTab {
            id: "idle_tab".to_string(),
            title: "Old Heavy Tab".to_string(),
            current_url: "https://wikipedia.org".to_string(),
            favicon_url: None,
            space_id: "Personal".to_string(),
            is_pinned: false,
            is_playing_audio: false,
            has_unsaved_form: false,
            container_id: OriginSiteIsolator::container_id_for("Personal", "https://wikipedia.org"),
            tab_group: None,
            state: TabState::Inactive {
                last_interaction: Instant::now() - Duration::from_millis(100),
            },
            estimated_memory_kb: 150 * 1024,
        },
    ];

    let count = efficiency.process_tab_suspensions(&mut tabs);
    assert_eq!(count, 1);
    assert!(matches!(tabs[1].state, TabState::Suspended { .. }));
    assert!(tabs[1].estimated_memory_kb <= 5 * 1024);

    MustMemoryManager::unsuspend_tab(&mut tabs[1]);
    assert!(matches!(tabs[1].state, TabState::Active));
}

#[test]
fn test_max_15_active_tabs_lru_suspension() {
    let mgr = MustMemoryManager::with_limits(Duration::from_secs(3600), 4096, 15);
    let now = Instant::now();
    let mut tabs: Vec<MustTab> = (0..20)
        .map(|i| MustTab {
            id: format!("tab-{}", i),
            title: format!("Tab {}", i),
            current_url: format!("https://example{}.org", i),
            favicon_url: None,
            space_id: "Personal".to_string(),
            is_pinned: false,
            is_playing_audio: false,
            has_unsaved_form: false,
            container_id: format!("c-{}", i),
            tab_group: None,
            state: if i == 19 {
                TabState::Active
            } else {
                TabState::Inactive {
                    last_interaction: now - Duration::from_secs((20 - i) as u64),
                }
            },
            estimated_memory_kb: 24 * 1024,
        })
        .collect();

    let suspended = mgr.process_tab_suspensions(&mut tabs);
    assert_eq!(suspended, 5);
    for (i, t) in tabs.iter().enumerate() {
        if i < 5 {
            assert!(
                matches!(t.state, TabState::Suspended { .. }),
                "oldest tab {} should be suspended",
                i
            );
        } else {
            assert!(
                !matches!(t.state, TabState::Suspended { .. }),
                "recent tab {} should stay live",
                i
            );
        }
    }
}

#[test]
fn test_automatic_page_accelerator_script() {
    let script_no_egress = MustEngine::generate_page_accelerator_script();
    assert!(script_no_egress.contains("loading"));
    assert!(script_no_egress.contains("lazy"));
    assert!(script_no_egress.contains("decoding"));
    assert!(script_no_egress.contains("async"));
    assert!(
        !script_no_egress.contains("dns-prefetch"),
        "Zero-Egress default must not inject dns-prefetch"
    );

    let script_prefetch = MustEngine::generate_page_accelerator_script_with_prefetch(true);
    assert!(script_prefetch.contains("dns-prefetch"));
}

#[test]
fn test_smart_dark_mode_and_pip_scripts() {
    let dark_js = MustEngine::generate_smart_dark_mode_script();
    assert!(dark_js.contains("__must_dark_root"));
    assert!(dark_js.contains("hue-rotate(180deg)"));
    assert!(dark_js.contains("color-scheme"));

    let pip_js = MustEngine::generate_media_pip_script();
    assert!(pip_js.contains("requestPictureInPicture"));
    assert!(pip_js.contains("__mustTogglePiP"));
    assert!(pip_js.contains("__mustMediaControl"));
}

#[test]
fn test_must_scheduler_pipeline_and_speculative_preloader() {
    let mut engine = MustEngine::new();

    // 1. Scheduler: strict isolation across profiles, spaces, and origins + RAM budget compaction
    let c_gh = engine
        .scheduler
        .schedule_navigation("prof-1", "ws-dev", "https://github.com/d4ruerk", 180)
        .clone();
    let c_wk = engine
        .scheduler
        .schedule_navigation("prof-1", "ws-work", "https://github.com/d4ruerk", 160)
        .clone();
    let c_yt = engine
        .scheduler
        .schedule_navigation("prof-1", "ws-dev", "https://www.youtube.com/watch?v=1", 190)
        .clone();
    assert!(!MustProcessScheduler::can_share_process(&c_gh, &c_wk));
    assert!(!MustProcessScheduler::can_share_process(&c_gh, &c_yt));
    assert!(MustProcessScheduler::can_share_process(&c_gh, &c_gh));

    let downgraded = engine.scheduler.enforce_memory_budget(220);
    assert!(!downgraded.is_empty());
    assert!(engine.scheduler.active_container_count() >= 1);
    assert_ne!(c_yt.priority, ContainerPriority::Discarded);

    // 2. Network pipeline: blocks javascript:, tracker domains, and extension DNR; upgrades & strips
    let block_js =
        engine
            .pipeline
            .evaluate_navigation("javascript:alert(1)", true, true, true, |_| false);
    assert!(matches!(block_js, NetworkDecision::Block { .. }));

    let block_shield = engine.pipeline.evaluate_navigation(
        "https://adservice.google.com/ads.js",
        true,
        true,
        true,
        |_| false,
    );
    assert!(matches!(block_shield, NetworkDecision::Block { .. }));

    let block_dnr = engine.pipeline.evaluate_navigation(
        "https://tracker.extension.test/pixel.gif",
        true,
        true,
        true,
        |u| u.contains("tracker.extension.test"),
    );
    assert!(matches!(block_dnr, NetworkDecision::Block { .. }));

    let redirect_https = engine.pipeline.evaluate_navigation(
        "http://example.com/item?id=5&utm_source=x&fbclid=abc",
        true,
        true,
        true,
        |_| false,
    );
    assert_eq!(
        redirect_https,
        NetworkDecision::Redirect {
            from: "http://example.com/item?id=5&utm_source=x&fbclid=abc".to_string(),
            to: "https://example.com/item?id=5".to_string(),
            reason: "HTTPS-Only + Must hygiene".to_string(),
        }
    );
    assert_eq!(engine.pipeline.stats().blocked_dangerous_schemes, 1);
    assert_eq!(engine.pipeline.stats().blocked_by_shield, 1);
    assert_eq!(engine.pipeline.stats().blocked_by_extensions, 1);
    assert_eq!(engine.pipeline.stats().https_upgrades, 1);

    // 3. Zero-disk speculative preloader
    engine
        .preloader
        .record_transition("duckduckgo.com", "github.com");
    engine
        .preloader
        .record_transition("duckduckgo.com", "crates.io");
    let preds = engine.preloader.predict_next_hosts("duckduckgo.com");
    assert_eq!(preds[0], "crates.io");
    assert_eq!(preds[1], "github.com");
}
