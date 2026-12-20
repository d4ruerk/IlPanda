use ilpanda_core::config::{TabLayout, ThemeMode};
use ilpanda_ui::{AdaptiveChromaticEngine, InternalPagesRenderer, RgbColor};

#[test]
fn test_wcag_contrast_compliance_extreme_colors() {
    let white = RgbColor::new(255, 255, 255);
    let resolved_white = AdaptiveChromaticEngine::resolve_theme(&ThemeMode::Adaptive, white);
    assert!(resolved_white.contrast_ratio >= 4.5);
    assert_eq!(resolved_white.text_and_icon_color, "#121214");

    let black = RgbColor::new(0, 0, 0);
    let resolved_black = AdaptiveChromaticEngine::resolve_theme(&ThemeMode::Adaptive, black);
    assert!(resolved_black.contrast_ratio >= 4.5);
    assert_eq!(resolved_black.text_and_icon_color, "#FFFFFF");

    let coral = RgbColor::new(0xF5, 0x8A, 0x8E);
    let resolved_coral = AdaptiveChromaticEngine::resolve_theme(&ThemeMode::MustCoral, coral);
    assert!(resolved_coral.contrast_ratio >= 4.5);
}

#[test]
fn test_static_theme_presets() {
    let site_color = RgbColor::new(123, 45, 67);

    let panda_dark =
        AdaptiveChromaticEngine::resolve_theme(&ThemeMode::StaticPandaDark, site_color);
    assert_eq!(panda_dark.toolbar_bg, "#1E1E24");

    let bamboo_green =
        AdaptiveChromaticEngine::resolve_theme(&ThemeMode::StaticBambooGreen, site_color);
    assert_eq!(bamboo_green.toolbar_bg, "#2D5A27");

    let oled_black =
        AdaptiveChromaticEngine::resolve_theme(&ThemeMode::StaticPureBlackOled, site_color);
    assert_eq!(oled_black.toolbar_bg, "#000000");

    let slate = AdaptiveChromaticEngine::resolve_theme(&ThemeMode::MustSlate, site_color);
    assert_eq!(slate.toolbar_bg, "#1B1D24");
}

#[test]
fn test_internal_pages_and_kofi_link() {
    let about = InternalPagesRenderer::render_page("panda://about");
    assert!(about.contains("https://ko-fi.com/d4ruerk"));
    assert!(about.contains("io.github.d4ruerk.IlPanda"));
    assert!(about.contains("Must"));
    assert!(about.contains("WebKit2GTK (transitorio"));
    assert!(about.contains("non ancora sottoposta ad audit esterno"));

    let newtab = InternalPagesRenderer::render_page("panda://newtab");
    assert!(!newtab.contains("STATISTICHE"));
    assert!(newtab.contains("Notizie dal mondo"));
    assert!(newtab.contains("Zero Egress"));
    assert!(!newtab.contains("images.unsplash.com"));
    assert!(newtab.contains("panda://settings"));
    assert!(!newtab.contains("https://duckduckgo.com"));

    let mut optin_cfg = ilpanda_core::config::MasterConfig::default();
    optin_cfg.appearance.remote_newtab_wallpaper = true;
    let newtab_optin =
        InternalPagesRenderer::render_page_with_context("panda://newtab", &optin_cfg, &[], 1);
    assert!(newtab_optin.contains("Foto di "));
    assert!(newtab_optin.contains("images.unsplash.com"));

    let settings = InternalPagesRenderer::render_page("panda://settings");
    assert!(settings.contains("https://ko-fi.com/d4ruerk"));
    assert!(settings.contains("showSection"));
    assert!(settings.contains("filterSettings"));
    assert!(settings.contains("Cerca nelle impostazioni"));
    assert!(settings.contains("Smart Dark Mode"));
    assert!(settings.contains("AdBlock"));
    assert!(settings.contains("AUTOMATICO"));
    assert!(settings.contains("Compatta"));
    assert!(settings.contains("Riduci animazioni"));
    assert!(settings.contains("Schede attive massime"));
    assert!(settings.contains("Pacchetti lingua locali"));
    assert!(settings.contains("Inglese"));
    assert!(settings.contains("langpack-install"));
    assert!(!settings.contains("panda://action/compact-ram"));

    let mut news_cfg = ilpanda_core::config::MasterConfig::default();
    news_cfg.general.news_enabled = true;
    news_cfg.general.news_category = "tecnologia".to_string();
    let sample_news = vec![ilpanda_core::news::NewsItem {
        title: "Notizia di prova Rust".to_string(),
        link: "https://example.org/news1".to_string(),
        source: "ANSA Tech".to_string(),
        published: "Thu, 17 Dec 2026".to_string(),
        image_url: Some("https://example.org/thumb.jpg".to_string()),
        summary: "Dettagli architettura sicura.".to_string(),
        category: "tecnologia".to_string(),
    }];
    let newtab_news = InternalPagesRenderer::render_full_context_v2(
        "panda://newtab",
        &news_cfg,
        &[],
        1,
        &std::collections::HashMap::new(),
        false,
        &[],
        &ilpanda_core::workspace::WorkspaceStore::default_store(),
        &[],
        &ilpanda_ui::RuntimeStatusSnapshot::default(),
        &[],
        &sample_news,
        &[],
    );
    assert!(newtab_news.contains("Notizia di prova Rust"));
    assert!(newtab_news.contains("ANSA Tech"));

    let downloads = InternalPagesRenderer::render_page("panda://downloads");
    assert!(downloads.contains("Download"));
    assert!(downloads.contains("magnet:"));
    assert!(downloads.contains("connessioni"));

    let profiles = InternalPagesRenderer::render_page("panda://profiles");
    assert!(profiles.contains("panda://action/profile-create"));
    assert!(profiles.contains("Nessun profilo utente salvato"));

    let adblock = InternalPagesRenderer::render_page("panda://adblock");
    assert!(adblock.contains("AdBlock"));
    assert!(adblock.contains("d4ruerk"));
    assert!(adblock.contains("PSL-1..4"));
    let shield_alias = InternalPagesRenderer::render_page("panda://shield");
    assert!(shield_alias.contains("AdBlock"));

    let extensions = InternalPagesRenderer::render_page("panda://extensions");
    assert!(extensions.contains(".crx"));
    assert!(extensions.contains(".xpi"));
    assert!(extensions.contains("chromewebstore.google.com"));
    assert!(extensions.contains("addons.mozilla.org"));
    assert!(extensions.contains("Cerca tra le estensioni"));

    let welcome = InternalPagesRenderer::render_page("panda://welcome");
    assert!(welcome.contains("Chi usa IlPanda?"));
    assert!(welcome.contains("data:image/png;base64,"));
    assert!(welcome.contains("ospite"));
    assert!(welcome.contains("Mostra all'avvio"));
    assert!(!welcome.contains("Principale"));

    let mut two_prof_ws = ilpanda_core::workspace::WorkspaceStore::default_store();
    two_prof_ws.create_profile("Principale", false);
    two_prof_ws.create_profile("Ospite", true);
    assert_eq!(two_prof_ws.persistent_profile_count(), 1);
    let welcome_pop = InternalPagesRenderer::render_full_context_with_workspace(
        "panda://welcome",
        &ilpanda_core::config::MasterConfig::default(),
        &[],
        1,
        &std::collections::HashMap::new(),
        false,
        &[],
        &two_prof_ws,
    );
    assert!(welcome_pop.contains("<div class=\"w-card\""));
    assert!(welcome_pop.contains("<button type=\"button\" class=\"w-card-dots\""));

    let mut it_cfg = ilpanda_core::config::MasterConfig::default();
    it_cfg.general.language = "it".to_string();
    let onboarding =
        InternalPagesRenderer::render_page_with_context("panda://onboarding", &it_cfg, &[], 0);
    assert!(onboarding.contains("Benvenuto in IlPanda"));
    assert!(onboarding.contains("onboarding-complete"));
    assert!(!onboarding.contains("Must Lockdown"));
    assert!(!onboarding.contains("Compatta"));
    assert!(!onboarding.contains("Ospite (Solo RAM)"));
    assert!(onboarding.contains("Più tardi"));
    assert!(onboarding.contains("Orizzontale"));

    let webapps_page = InternalPagesRenderer::render_page("panda://webapps");
    assert!(webapps_page.contains("WebApp"));
    assert!(webapps_page.contains("webapp-install"));

    let perms_empty = InternalPagesRenderer::render_page("panda://permissions");
    assert!(perms_empty.contains("Nessun sito visitato"));

    let mut populated_ws = ilpanda_core::workspace::WorkspaceStore::default_store();
    populated_ws.create_profile("Test", false);
    assert!(populated_ws.active_profile().unwrap().folders.is_empty());
    assert!(populated_ws.active_profile().unwrap().workspaces.is_empty());
    populated_ws.record_site_visit("https://example.org");
    let perms = InternalPagesRenderer::render_full_context_with_workspace(
        "panda://permissions",
        &ilpanda_core::config::MasterConfig::default(),
        &[],
        1,
        &std::collections::HashMap::new(),
        false,
        &[],
        &populated_ws,
    );
    assert!(perms.contains("https://example.org"));
    assert!(perms.contains("Consenti sempre"));
    assert!(perms.contains("Simula"));
    assert!(perms.contains("seg-bar"));
    assert!(perms.contains("cell-lbl"));

    let vault = InternalPagesRenderer::render_page("panda://vault");
    assert!(vault.contains("ChaCha20-Poly1305"));
    assert!(vault.contains("sendVaultMsg"));
    assert!(!vault.contains("vault-setup?mode="));
    assert!(!vault.contains("vault-unlock?password="));
}

#[test]
fn test_adaptive_url_color_extraction() {
    let ddg_color =
        AdaptiveChromaticEngine::extract_site_color_from_url("https://duckduckgo.com/?q=test");
    assert_eq!(ddg_color, RgbColor::new(0xDE, 0x58, 0x33));

    let resolved = AdaptiveChromaticEngine::resolve_theme(&ThemeMode::MustSlate, ddg_color);
    let gtk_css = resolved.generate_gtk_css();
    assert!(gtk_css.contains(".must-sidebar"));
    assert!(gtk_css.contains(".must-viewport-frame"));
    assert!(gtk_css.contains(".must-url-pill"));
    assert!(gtk_css.contains(".must-url-container"));
    assert!(gtk_css.contains(".must-url-lock-btn"));
    assert!(gtk_css.contains(".must-url-action-btn"));
}

#[test]
fn test_must_shell_rendering() {
    let color = AdaptiveChromaticEngine::extract_site_color_from_url("panda://newtab");
    let theme = AdaptiveChromaticEngine::resolve_theme(&ThemeMode::Adaptive, color);
    let shell = InternalPagesRenderer::render_must_browser_shell(
        &TabLayout::Vertical,
        "Risorse Must",
        "https://github.com/d4ruerk/IlPanda",
        &theme,
    );
    assert!(shell.contains("must-sidebar"));
    assert!(shell.contains("must-viewport-frame"));
    assert!(shell.contains("must-url-pill"));
    assert!(shell.contains("d4ruerk/IlPanda"));
}
