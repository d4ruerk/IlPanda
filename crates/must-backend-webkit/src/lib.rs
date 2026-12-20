#![forbid(unsafe_code)]

//! `must-backend-webkit` — Transitory WebKit2GTK Backend Adapter
//!
//! Encapsulates all WebKit2GTK-specific knobs (`LegacyCompatHooks`), context lifecycle,
//! sandbox verification (`WebKitSandboxReport`), and `ContentBackend` implementation
//! behind safe `#![forbid(unsafe_code)]` Rust APIs powered by `must-sys::webkit`.
//!
//! Copyright (C) 2026 d4ruerk <https://github.com/d4ruerk/IlPanda>
//! Licensed under the GNU General Public License v3.0.

use must_render_api::{
    BackendEvent, BackendId, ContentBackend, InputEvent, MustError, NavRequest, ReleasedBytes,
    TabId, TabSecurityPolicy, TabStats,
};
use must_sys::webkit::{
    NavigationDecisionInfo, PermissionRequestHandle, PolicyDecisionHandle, WebContextHandle,
    WebKitPermissionKind, WebKitRuntime, WebKitSandboxProbe, WebViewHandle, WebViewSettingsConfig,
};
use std::collections::HashMap;
use std::path::Path;

/// WebKit-only compatibility hooks kept out of `must-render-api::ContentBackend` (**ADR-2**).
#[derive(Debug, Clone)]
pub struct LegacyCompatHooks {
    pub cache_model: i32,
    pub dns_prefetching: bool,
    pub hyperlink_auditing: bool,
    pub force_software_compositing: bool,
}

impl Default for LegacyCompatHooks {
    fn default() -> Self {
        Self {
            cache_model: 0, // DOCUMENT_VIEWER: lowest baseline RAM footprint
            dns_prefetching: true,
            hyperlink_auditing: false,
            force_software_compositing: std::env::var("WEBKIT_DISABLE_COMPOSITING_MODE").as_deref()
                == Ok("1"),
        }
    }
}

/// Runtime sandbox verification summary surfaced in `panda://shield` and `panda://about`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebKitSandboxReport {
    pub status_label: String,
    pub is_confined: bool,
    pub warning_message: Option<String>,
    pub inside_flatpak: bool,
    pub bwrap_available: bool,
}

impl WebKitSandboxReport {
    pub fn unavailable(reason: &str) -> Self {
        let inside_flatpak = must_sys::sandbox::is_flatpak();
        let bwrap_available = must_sys::sandbox::probe_bwrap_available();
        Self {
            status_label: if inside_flatpak {
                "Flatpak Outer Container attivo (WebKitGTK nested bwrap disabilitato)".to_string()
            } else {
                reason.to_string()
            },
            is_confined: inside_flatpak,
            warning_message: if inside_flatpak {
                None
            } else {
                Some(reason.to_string())
            },
            inside_flatpak,
            bwrap_available,
        }
    }

    pub fn from_probe(probe: &WebKitSandboxProbe) -> Self {
        if probe.inside_flatpak {
            Self {
                status_label: "Flatpak Outer Container attivo (nested bwrap WebKitGTK disabilitato per flatpak-spawn)".to_string(),
                is_confined: true,
                warning_message: None,
                inside_flatpak: true,
                bwrap_available: probe.bwrap_available,
            }
        } else if probe.sandbox_confirmed {
            Self {
                status_label: "Sandbox nativa WebKitGTK + bubblewrap (bwrap) verificata e attiva"
                    .to_string(),
                is_confined: true,
                warning_message: None,
                inside_flatpak: false,
                bwrap_available: true,
            }
        } else {
            let warn = if !probe.bwrap_available {
                "ATTENZIONE: bubblewrap (bwrap) non trovato — sandbox nativa WebKitGTK non attiva!"
            } else {
                "ATTENZIONE: webkit_web_context_get_sandbox_enabled ha restituito false fuori da Flatpak!"
            };
            Self {
                status_label: warn.to_string(),
                is_confined: false,
                warning_message: Some(warn.to_string()),
                inside_flatpak: false,
                bwrap_available: probe.bwrap_available,
            }
        }
    }
}

/// Safe adapter wrapping `must_sys::webkit::WebKitRuntime` and `LegacyCompatHooks`.
#[derive(Clone)]
pub struct WebKitAdapter {
    runtime: WebKitRuntime,
    hooks: LegacyCompatHooks,
    last_sandbox_report: WebKitSandboxReport,
}

impl WebKitAdapter {
    #[cfg(feature = "legacy-webkit")]
    pub fn load() -> Option<Self> {
        let runtime = WebKitRuntime::load()?;
        Some(Self {
            runtime,
            hooks: LegacyCompatHooks::default(),
            last_sandbox_report: WebKitSandboxReport::unavailable(
                "WebKit2GTK inizializzato (verifica sandbox in attesa di contesto)",
            ),
        })
    }

    #[cfg(not(feature = "legacy-webkit"))]
    pub fn load() -> Option<Self> {
        None
    }

    pub fn hooks(&self) -> &LegacyCompatHooks {
        &self.hooks
    }

    pub fn last_sandbox_report(&self) -> &WebKitSandboxReport {
        &self.last_sandbox_report
    }

    pub fn apply_memory_pressure_settings(&self, limit_mb: u32) {
        self.apply_memory_pressure_budget(limit_mb, 0.70, 0.88, 10.0);
    }

    pub fn apply_memory_pressure_budget(
        &self,
        limit_mb: u32,
        conservative_threshold: f64,
        strict_threshold: f64,
        poll_interval_secs: f64,
    ) {
        self.runtime.apply_memory_pressure_settings(
            limit_mb,
            conservative_threshold,
            strict_threshold,
            poll_interval_secs,
        );
    }

    pub fn apply_context_memory_pressure_budget(
        &self,
        ctx: WebContextHandle,
        limit_mb: u32,
        conservative_threshold: f64,
        strict_threshold: f64,
        poll_interval_secs: f64,
    ) {
        self.runtime.apply_context_memory_pressure_settings(
            Some(ctx),
            limit_mb,
            conservative_threshold,
            strict_threshold,
            poll_interval_secs,
        );
    }

    pub fn apply_security_profile(&self, lockdown: bool) {
        self.runtime.apply_security_profile(lockdown);
    }

    pub fn default_context(&self) -> Option<WebContextHandle> {
        self.runtime.default_context()
    }

    pub fn create_ephemeral_context(&self) -> Option<WebContextHandle> {
        self.runtime.create_ephemeral_context()
    }

    pub fn create_isolated_context(
        &self,
        data_dir: &Path,
        cache_dir: &Path,
    ) -> Option<WebContextHandle> {
        self.runtime.create_isolated_context(data_dir, cache_dir)
    }

    pub fn configure_context_and_verify_sandbox(
        &mut self,
        ctx: WebContextHandle,
        cache_model: i32,
        search_host: Option<&str>,
    ) -> WebKitSandboxReport {
        let probe =
            self.runtime
                .configure_context_and_verify_sandbox(ctx, cache_model, search_host);
        let report = WebKitSandboxReport::from_probe(&probe);
        if let Some(warn) = &report.warning_message {
            eprintln!("[must-backend-webkit] {}", warn);
        }
        self.last_sandbox_report = report.clone();
        report
    }

    pub fn set_context_cache_model(&self, ctx: WebContextHandle, cache_model: i32) {
        self.runtime.set_context_cache_model(ctx, cache_model);
    }

    pub fn prefetch_dns(&self, ctx: WebContextHandle, host: &str) {
        self.runtime.prefetch_dns(ctx, host);
    }

    pub fn clear_context_cache(&self, ctx: WebContextHandle) {
        self.runtime.clear_context_cache(ctx);
    }

    pub fn create_web_view_default(&self) -> Option<WebViewHandle> {
        self.runtime.create_web_view_default()
    }

    pub fn create_web_view_with_context(&self, ctx: WebContextHandle) -> Option<WebViewHandle> {
        self.runtime.create_web_view_with_context(ctx)
    }

    pub fn apply_view_settings(
        &self,
        view: WebViewHandle,
        normalized_user_agent: Option<String>,
        zoom_percent: u16,
    ) {
        self.apply_view_settings_hardened(view, normalized_user_agent, zoom_percent, false, true);
    }

    pub fn apply_view_settings_hardened(
        &self,
        view: WebViewHandle,
        normalized_user_agent: Option<String>,
        zoom_percent: u16,
        lockdown_mode: bool,
        block_webrtc: bool,
    ) {
        self.apply_view_settings_full(
            view,
            normalized_user_agent,
            zoom_percent,
            lockdown_mode,
            block_webrtc,
            true,
        );
    }

    pub fn apply_view_settings_full(
        &self,
        view: WebViewHandle,
        normalized_user_agent: Option<String>,
        zoom_percent: u16,
        lockdown_mode: bool,
        block_webrtc: bool,
        zero_telemetry: bool,
    ) {
        self.apply_view_settings_with_hw(
            view,
            normalized_user_agent,
            zoom_percent,
            lockdown_mode,
            block_webrtc,
            zero_telemetry,
            true,
        );
    }

    #[allow(clippy::too_many_arguments)]
    pub fn apply_view_settings_with_hw(
        &self,
        view: WebViewHandle,
        normalized_user_agent: Option<String>,
        zoom_percent: u16,
        lockdown_mode: bool,
        block_webrtc: bool,
        zero_telemetry: bool,
        hardware_acceleration: bool,
    ) {
        self.runtime.apply_view_settings(
            view,
            &WebViewSettingsConfig {
                normalized_user_agent,
                zoom_percent,
                force_software_compositing: self.hooks.force_software_compositing,
                lockdown_mode,
                block_webrtc,
                zero_telemetry,
                hardware_acceleration,
            },
        );
    }

    pub fn set_zoom_percent(&self, view: WebViewHandle, zoom_percent: u16) {
        self.runtime.set_zoom_percent(view, zoom_percent);
    }

    pub fn disable_page_cache(&self, view: WebViewHandle) {
        self.runtime.disable_page_cache(view);
    }

    pub fn reset_content_injections(&self, view: WebViewHandle) -> bool {
        self.runtime.reset_content_injections(view)
    }

    pub fn add_user_style_sheet(&self, view: WebViewHandle, css: &str) {
        self.runtime.add_user_style_sheet(view, css);
    }

    pub fn add_user_script(
        &self,
        view: WebViewHandle,
        js: &str,
        all_frames: bool,
        at_document_end: bool,
    ) {
        self.runtime
            .add_user_script(view, js, all_frames, at_document_end);
    }

    pub fn add_user_script_isolated(
        &self,
        view: WebViewHandle,
        js: &str,
        world_name: &str,
        all_frames: bool,
        at_document_end: bool,
        allow_list: &[&str],
    ) {
        self.runtime.add_user_script_isolated(
            view,
            js,
            world_name,
            all_frames,
            at_document_end,
            allow_list,
        );
    }

    pub fn register_script_message_handler(
        &self,
        view: WebViewHandle,
        handler_name: &str,
        world_name: Option<&str>,
    ) -> bool {
        self.runtime
            .register_script_message_handler(view, handler_name, world_name)
    }

    pub fn user_content_manager_raw(&self, view: WebViewHandle) -> *mut std::ffi::c_void {
        self.runtime.user_content_manager_raw(view)
    }

    pub fn extract_js_result_string_ptr(&self, js_result: *mut std::ffi::c_void) -> Option<String> {
        // Note: `extract_js_result_string` is only called from the GTK signal handler in `gui.rs`.
        let _ = js_result;
        None
    }

    pub fn compile_and_apply_content_filter(
        &self,
        view: WebViewHandle,
        store_dir: &Path,
        identifier: &str,
        json_rules: &str,
    ) -> bool {
        self.runtime
            .compile_and_apply_content_filter(view, store_dir, identifier, json_rules)
    }

    pub fn remove_all_content_filters(&self, view: WebViewHandle) {
        self.runtime.remove_all_content_filters(view);
    }

    pub fn download_uri(&self, view: WebViewHandle, uri: &str) -> bool {
        self.runtime.download_uri(view, uri)
    }

    pub fn run_javascript_in_world(&self, view: WebViewHandle, js: &str, world_name: &str) {
        self.runtime.run_javascript_in_world(view, js, world_name);
    }

    pub fn navigation_decision_info(
        &self,
        decision: PolicyDecisionHandle,
    ) -> NavigationDecisionInfo {
        self.runtime.navigation_decision_info(decision)
    }

    pub fn classify_permission_request(
        &self,
        req: PermissionRequestHandle,
    ) -> WebKitPermissionKind {
        self.runtime.classify_permission_request(req)
    }

    pub fn runtime(&self) -> &WebKitRuntime {
        &self.runtime
    }

    pub fn load_uri(&self, view: WebViewHandle, uri: &str) {
        self.runtime.load_uri(view, uri);
    }

    pub fn load_html(&self, view: WebViewHandle, html: &str, base_uri: Option<&str>) {
        self.runtime.load_html(view, html, base_uri);
    }

    pub fn go_back(&self, view: WebViewHandle) {
        self.runtime.go_back(view);
    }

    pub fn go_forward(&self, view: WebViewHandle) {
        self.runtime.go_forward(view);
    }

    pub fn can_go_back(&self, view: WebViewHandle) -> bool {
        self.runtime.can_go_back(view)
    }

    pub fn can_go_forward(&self, view: WebViewHandle) -> bool {
        self.runtime.can_go_forward(view)
    }

    pub fn reload(&self, view: WebViewHandle) {
        self.runtime.reload(view);
    }

    pub fn run_javascript(&self, view: WebViewHandle, js: &str) {
        self.runtime.run_javascript(view, js);
    }

    pub fn current_uri(&self, view: WebViewHandle) -> Option<String> {
        self.runtime.current_uri(view)
    }

    pub fn current_title(&self, view: WebViewHandle) -> Option<String> {
        self.runtime.current_title(view)
    }

    pub fn decision_uri(&self, decision: PolicyDecisionHandle) -> Option<String> {
        self.runtime.decision_uri(decision)
    }

    pub fn decision_ignore(&self, decision: PolicyDecisionHandle) {
        self.runtime.decision_ignore(decision);
    }

    pub fn decision_use(&self, decision: PolicyDecisionHandle) {
        self.runtime.decision_use(decision);
    }

    pub fn set_cookie_accept_policy(&self, ctx: WebContextHandle, block_third_party: bool) {
        self.runtime
            .set_cookie_accept_policy(ctx, block_third_party);
    }

    pub fn clear_context_site_data(&self, ctx: WebContextHandle) {
        self.runtime.clear_context_site_data(ctx);
    }

    pub fn permission_allow(&self, req: PermissionRequestHandle) {
        self.runtime.permission_allow(req);
    }

    pub fn permission_deny(&self, req: PermissionRequestHandle) {
        self.runtime.permission_deny(req);
    }

    pub fn response_decision_uri_and_mime(
        &self,
        decision: PolicyDecisionHandle,
    ) -> Option<(String, String)> {
        self.runtime.response_decision_uri_and_mime(decision)
    }
}

/// `ContentBackend` implementation for the transitory WebKit2GTK engine.
pub struct WebKitBackend {
    adapter: Option<WebKitAdapter>,
    tabs: HashMap<TabId, (String, TabStats)>,
    events: Vec<BackendEvent>,
}

impl WebKitBackend {
    pub fn new(adapter: Option<WebKitAdapter>) -> Self {
        Self {
            adapter,
            tabs: HashMap::new(),
            events: Vec::new(),
        }
    }

    pub fn adapter(&self) -> Option<&WebKitAdapter> {
        self.adapter.as_ref()
    }
}

impl ContentBackend for WebKitBackend {
    fn id(&self) -> BackendId {
        BackendId::LegacyWebKit
    }

    fn navigate(&mut self, tab: TabId, req: NavRequest) -> Result<(), MustError> {
        if self.adapter.is_none() {
            return Err(MustError::BackendUnavailable(
                "WebKit2GTK shared library not loaded".to_string(),
            ));
        }
        let entry = self
            .tabs
            .entry(tab)
            .or_insert_with(|| (String::new(), TabStats::default()));
        entry.0 = req.url.clone();
        entry.1.suspended = false;
        self.events
            .push(BackendEvent::UrlChanged { tab, url: req.url });
        Ok(())
    }

    fn input(&mut self, _tab: TabId, _ev: InputEvent) {}

    fn resize(&mut self, _tab: TabId, _w: u32, _h: u32, _scale: f32) {}

    fn apply_policy(&mut self, _tab: TabId, _policy: &TabSecurityPolicy) {}

    fn suspend(&mut self, tab: TabId) -> ReleasedBytes {
        if let Some((_, stats)) = self.tabs.get_mut(&tab) {
            if !stats.suspended {
                let prev = stats.estimated_pss_bytes;
                stats.suspended = true;
                stats.estimated_pss_bytes = 512 * 1024;
                must_sys::mem::compact_host_heap();
                return prev.saturating_sub(stats.estimated_pss_bytes);
            }
        }
        0
    }

    fn resume(&mut self, tab: TabId) -> Result<(), MustError> {
        let (_, stats) = self.tabs.get_mut(&tab).ok_or(MustError::UnknownTab(tab))?;
        stats.suspended = false;
        Ok(())
    }

    fn stats(&self, tab: TabId) -> TabStats {
        self.tabs
            .get(&tab)
            .map(|(_, s)| s.clone())
            .unwrap_or_default()
    }

    fn poll(&mut self) -> Vec<BackendEvent> {
        std::mem::take(&mut self.events)
    }
}
