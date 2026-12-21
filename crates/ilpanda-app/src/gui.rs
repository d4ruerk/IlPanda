//! IlPanda Desktop Browser GUI & Interactive Window Event Loop
//!
//! Powered by the Must Rust Architecture:
//! - Full-bleed rounded webpage viewport inside a GtkOverlay
//! - Smooth auto-hiding floating sidebar driven by GtkRevealer (230ms slide animation):
//!   appears when the cursor approaches the screen edge, collapses when leaving, or stays pinned
//! - Flicker-free GdkEventCrossing detail filtering + URL focus lock
//! - Zero third-party browser names, clean left-aligned controls, no cluttered status bars
//!
//! Copyright (C) 2026 d4ruerk <https://github.com/d4ruerk/IlPanda>
//! Licensed under the GNU General Public License v3.0.

#![allow(clippy::manual_c_str_literals)]
#![allow(clippy::missing_safety_doc)]
#![allow(clippy::missing_transmute_annotations)]
#![allow(clippy::useless_format)]

use ilpanda_core::audio_ui;
use ilpanda_core::config::{
    ChromeColorMode, MasterConfig, SearchEngine, SidebarPosition, StartupBehavior, TabLayout,
    ThemeMode, TranslationMode, VaultUnlockMode, WebSecurityProfile,
};
use ilpanda_core::crypto::{
    open_vault_v2_returning_key, seal_vault_v2_with_key, try_generate_random_bytes, SecureKey,
    PBKDF2_DEFAULT_ITERATIONS,
};
use ilpanda_core::discord_rpc::DiscordRpcClient;
use ilpanda_core::downloads::{
    is_dangerous_download_url, DownloadCategory, DownloadManager, DownloadStartOutcome,
};
use ilpanda_core::importer::{
    detect_installed_browsers, import_from_profile, ImportSelection, SupportedBrowser,
};
use ilpanda_core::news::{fetch_news_cached, NewsItem};
use ilpanda_core::permissions::{PermissionInterceptor, PermissionState, PermissionType};
use ilpanda_core::privacy::{export_profile_gdpr, BookmarkItem, ExportableUserData, HistoryItem};
use ilpanda_core::translator::LocalTranslatorManager;
use ilpanda_core::wallpapers::WallpaperManager;
use ilpanda_core::workspace::WorkspaceStore;
use ilpanda_core::{APP_ID, KOFI_URL};
use ilpanda_engine::{
    BlockTechnique, ContextMenuGuardState, MustAntiFingerprintEngine, MustEngine,
    MustMemoryManager, MustShieldEngine, MustTab, NetworkDecision, TabState,
};
use ilpanda_ui::{
    AdaptiveChromaticEngine, InternalPagesRenderer, RgbColor, RuntimeStatusSnapshot,
    VaultEntryView, WebAppView,
};
use ilpanda_updater::{AppliedUpdateOutcome, GitHubRelease, PandaUpdater, UpdateStatus};
use ilpanda_webapp::{WebAppIsolationMode, WebAppManager};
use must_backend_webkit::{WebKitAdapter, WebKitSandboxReport};
use must_extensions::MustExtensionManager;
use must_render_api::compat::{probe as compat_probe, LfrTracker, ResponseHead, SiteMemory};
use must_sys::webkit::{
    PermissionRequestHandle, PolicyDecisionHandle, WebContextHandle, WebKitPermissionKind,
    WebViewHandle,
};
use std::collections::hash_map::DefaultHasher;
use std::collections::{HashMap, HashSet};
use std::ffi::{c_char, c_int, c_uint, c_ulong, c_void, CStr, CString};
use std::hash::{Hash, Hasher};
use std::path::PathBuf;
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::Mutex;
use std::time::Instant;

#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq)]
enum SidebarMode {
    Pinned = 0,
    AutoHide = 1,
    Hidden = 2,
}

#[derive(Clone, Copy)]
struct UiShellHandles {
    window: *mut c_void,
    overlay: *mut c_void,
    main_hbox: *mut c_void,
    dock_revealer: *mut c_void,
    hover_box: *mut c_void,
    hover_hbox: *mut c_void,
    edge_sensor: *mut c_void,
    revealer: *mut c_void,
    tab_bar: *mut c_void,
    pin_btn: *mut c_void,
    popover: *mut c_void,
    lock_btn: *mut c_void,
    top_chrome_revealer: *mut c_void,
    top_hover_box: *mut c_void,
    site_popover: *mut c_void,
    site_main_box: *mut c_void,
    site_sec_box: *mut c_void,
    zoom_label: *mut c_void,
    seg_pinned: *mut c_void,
    seg_auto: *mut c_void,
    seg_hidden: *mut c_void,
    profile_top_btn: *mut c_void,
    profile_top_lbl: *mut c_void,
    profile_popover: *mut c_void,
    shield_btn: *mut c_void,
    shield_popover: *mut c_void,
    titlebar_lbl: *mut c_void,
    webapp_install_btn: *mut c_void,
    reader_btn: *mut c_void,
    translate_btn: *mut c_void,
    workspaces_box: *mut c_void,
    bookmarks_box: *mut c_void,
    tabs_container: *mut c_void,
    entry: *mut c_void,
    webview: Option<WebViewHandle>,
    text_buffer: *mut c_void,
    css_provider: *mut c_void,
    topbar: *mut c_void,
    card_box: *mut c_void,
    ctx_banner: *mut c_void,
    ctx_banner_lbl: *mut c_void,
    update_banner: *mut c_void,
    update_banner_lbl: *mut c_void,
    update_banner_btn_now: *mut c_void,
    current_context: Option<WebContextHandle>,
    webapp_mode: bool,
}

// SAFETY: GTK/WebKit widget handles are only dereferenced on the GTK main loop thread.
unsafe impl Send for UiShellHandles {}

impl UiShellHandles {
    const fn empty() -> Self {
        Self {
            window: ptr::null_mut(),
            overlay: ptr::null_mut(),
            main_hbox: ptr::null_mut(),
            dock_revealer: ptr::null_mut(),
            hover_box: ptr::null_mut(),
            hover_hbox: ptr::null_mut(),
            edge_sensor: ptr::null_mut(),
            revealer: ptr::null_mut(),
            pin_btn: ptr::null_mut(),
            tab_bar: ptr::null_mut(),
            popover: ptr::null_mut(),
            lock_btn: ptr::null_mut(),
            top_chrome_revealer: ptr::null_mut(),
            top_hover_box: ptr::null_mut(),
            site_popover: ptr::null_mut(),
            site_main_box: ptr::null_mut(),
            site_sec_box: ptr::null_mut(),
            zoom_label: ptr::null_mut(),
            seg_pinned: ptr::null_mut(),
            seg_auto: ptr::null_mut(),
            seg_hidden: ptr::null_mut(),
            profile_top_btn: ptr::null_mut(),
            profile_top_lbl: ptr::null_mut(),
            profile_popover: ptr::null_mut(),
            shield_btn: ptr::null_mut(),
            shield_popover: ptr::null_mut(),
            titlebar_lbl: ptr::null_mut(),
            webapp_install_btn: ptr::null_mut(),
            reader_btn: ptr::null_mut(),
            translate_btn: ptr::null_mut(),
            workspaces_box: ptr::null_mut(),
            bookmarks_box: ptr::null_mut(),
            tabs_container: ptr::null_mut(),
            entry: ptr::null_mut(),
            webview: None,
            text_buffer: ptr::null_mut(),
            css_provider: ptr::null_mut(),
            topbar: ptr::null_mut(),
            card_box: ptr::null_mut(),
            ctx_banner: ptr::null_mut(),
            ctx_banner_lbl: ptr::null_mut(),
            update_banner: ptr::null_mut(),
            update_banner_lbl: ptr::null_mut(),
            update_banner_btn_now: ptr::null_mut(),
            current_context: None,
            webapp_mode: false,
        }
    }
}

static SHELL_HANDLES: Mutex<UiShellHandles> = Mutex::new(UiShellHandles::empty());
static SIDEBAR_MODE: AtomicU8 = AtomicU8::new(SidebarMode::AutoHide as u8);
static ENTRY_FOCUSED: AtomicBool = AtomicBool::new(false);
static SHIELD_LEVEL: AtomicU8 = AtomicU8::new(1); // 0=Minima, 1=Ottimale, 2=Aggressiva
static SHIELD_POPUP_BLOCK: AtomicBool = AtomicBool::new(true);
static CHROME_VISIBLE: AtomicBool = AtomicBool::new(true);
static SIDEBAR_DIRTY: AtomicBool = AtomicBool::new(false);
static SITE_PERMS_UPDATING: AtomicBool = AtomicBool::new(false);
static INTERNAL_PAGE_LOADING: AtomicBool = AtomicBool::new(false);

static SESSION: Mutex<Option<BrowserSession>> = Mutex::new(None);
static LAST_GTK_CSS: Mutex<String> = Mutex::new(String::new());
static LAST_PERM_PROMPT: Mutex<Option<(String, Instant)>> = Mutex::new(None);
/// Thread-safe queue of `(webview_raw_ptr, js_code)` produced by background workers (e.g. online translator)
/// and drained safely on the GTK main loop.
static PENDING_JS_QUEUE: Mutex<Vec<(usize, String)>> = Mutex::new(Vec::new());
struct UpdateFeedback {
    message: String,
    show_action_button: bool,
    open_fallback_url: Option<String>,
}

static UPDATE_IN_PROGRESS: AtomicBool = AtomicBool::new(false);
type PendingUpdateInfo = (String, String, String, bool, Option<GitHubRelease>);
/// Pending GitHub update notification produced by the background updater thread.
static PENDING_UPDATE_INFO: Mutex<Option<PendingUpdateInfo>> = Mutex::new(None);
/// Live progress/completion feedback for interactive update download & apply.
static PENDING_UPDATE_FEEDBACK: Mutex<Option<UpdateFeedback>> = Mutex::new(None);
static LIVE_WEBVIEWS: Mutex<Option<HashSet<usize>>> = Mutex::new(None);

fn mark_webview_live(ptr: *mut c_void) {
    if ptr.is_null() {
        return;
    }
    let mut guard = LIVE_WEBVIEWS.lock().unwrap_or_else(|e| e.into_inner());
    guard.get_or_insert_with(HashSet::new).insert(ptr as usize);
}

fn unmark_webview_live(ptr: *mut c_void) {
    if ptr.is_null() {
        return;
    }
    let mut guard = LIVE_WEBVIEWS.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(set) = guard.as_mut() {
        set.remove(&(ptr as usize));
    }
}

fn is_webview_live(ptr: *mut c_void) -> bool {
    if ptr.is_null() {
        return false;
    }
    let guard = LIVE_WEBVIEWS.lock().unwrap_or_else(|e| e.into_inner());
    guard
        .as_ref()
        .map(|s| s.contains(&(ptr as usize)))
        .unwrap_or(false)
}

fn safe_cstr(s: &str) -> CString {
    // BUG-134: Truncate at the first NUL byte instead of silently concatenating fragments
    let truncated = s.split('\0').next().unwrap_or("");
    CString::new(truncated).unwrap_or_default()
}

fn lock_session() -> std::sync::MutexGuard<'static, Option<BrowserSession>> {
    SESSION.lock().unwrap_or_else(|e| e.into_inner())
}

#[repr(C)]
struct GList {
    data: *mut c_void,
    next: *mut GList,
    prev: *mut GList,
}

/// Partial layout of GdkEventCrossing (enough to read `detail` cleanly)
#[repr(C)]
struct GdkEventCrossingHeader {
    event_type: c_int,
    window: *mut c_void,
    send_event: i8,
    subwindow: *mut c_void,
    time: u32,
    x: f64,
    y: f64,
    x_root: f64,
    y_root: f64,
    mode: c_int,
    detail: c_int,
}

const GDK_NOTIFY_INFERIOR: c_int = 2;

#[repr(C)]
struct GdkEventKeyHeader {
    event_type: c_int,
    window: *mut c_void,
    send_event: i8,
    time: u32,
    state: c_uint,
    keyval: c_uint,
}

#[repr(C)]
struct GdkEventButtonHeader {
    event_type: c_int,
    window: *mut c_void,
    send_event: i8,
    time: u32,
    x: f64,
    y: f64,
    axes: *mut f64,
    state: c_uint,
    button: c_uint,
}

#[repr(C)]
struct GDBusNodeInfoHeader {
    ref_count: c_int,
    path: *mut c_char,
    interfaces: *mut *mut c_void,
}

#[repr(C)]
struct GDBusInterfaceVTable {
    method_call: Option<
        unsafe extern "C" fn(
            *mut c_void,
            *const c_char,
            *const c_char,
            *const c_char,
            *const c_char,
            *mut c_void,
            *mut c_void,
            *mut c_void,
        ),
    >,
    get_property: Option<
        unsafe extern "C" fn(
            *mut c_void,
            *const c_char,
            *const c_char,
            *const c_char,
            *const c_char,
            *mut *mut c_void,
            *mut c_void,
        ) -> *mut c_void,
    >,
    set_property: *const c_void,
    padding: [*const c_void; 8],
}

unsafe impl Sync for GDBusInterfaceVTable {}

#[derive(Clone, Copy)]
struct GioSymbols {
    g_bus_own_name: unsafe extern "C" fn(
        c_int,
        *const c_char,
        c_uint,
        *const c_void,
        *const c_void,
        *const c_void,
        *mut c_void,
        *const c_void,
    ) -> c_uint,
    g_dbus_node_info_new_for_xml:
        unsafe extern "C" fn(*const c_char, *mut *mut c_void) -> *mut c_void,
    g_dbus_node_info_unref: Option<unsafe extern "C" fn(*mut c_void)>,
    g_dbus_connection_register_object: unsafe extern "C" fn(
        *mut c_void,
        *const c_char,
        *mut c_void,
        *const GDBusInterfaceVTable,
        *mut c_void,
        *const c_void,
        *mut *mut c_void,
    ) -> c_uint,
    g_dbus_method_invocation_return_value: unsafe extern "C" fn(*mut c_void, *mut c_void),
    g_variant_new_string: unsafe extern "C" fn(*const c_char) -> *mut c_void,
    g_variant_new_boolean: unsafe extern "C" fn(c_int) -> *mut c_void,
    g_variant_new_parsed: unsafe extern "C" fn(*const c_char) -> *mut c_void,
}

struct InjectionPlan {
    webkit: WebKitAdapter,
    webview: WebViewHandle,
    is_internal: bool,
    zoom_percent: u16,
    shield_on: bool,
    content_filter: Option<(PathBuf, String, String)>,
    fp_js: Option<String>,
    perm_js: Option<String>,
    vp_js: Option<String>,
    ctx_js: Option<String>,
    smart_dark: bool,
    allow_dns_prefetch: bool,
    is_store_detail: bool,
    prefetch_host: Option<String>,
    ext_css: Vec<String>,
    ext_js_start: Vec<(String, bool)>,
    ext_js_end: Vec<(String, bool)>,
}

struct BrowserSession {
    config: MasterConfig,
    config_path: PathBuf,
    data_dir: PathBuf,
    workspace: WorkspaceStore,
    workspace_path: PathBuf,
    ext_mgr: MustExtensionManager,
    webapp_mgr: WebAppManager,
    translator_mgr: LocalTranslatorManager,
    news_items: Vec<NewsItem>,
    webapp_mode: bool,
    webapp_title: Option<String>,
    must_engine: MustEngine,
    downloads: DownloadManager,
    permissions_map: HashMap<String, HashMap<PermissionType, PermissionState>>,
    vault_key: Option<SecureKey>,
    vault_salt: [u8; 16],
    vault_iters: u32,
    vault_entries: Vec<VaultEntryView>,
    vault_error: Option<String>,
    last_loaded_url: String,
    tabs: Vec<MustTab>,
    closed_tabs: Vec<String>,
    active_tab_idx: usize,
    active_space: String,
    tab_counter: usize,
    history: Vec<String>,
    history_idx: usize,
    last_injected_origin: String,
    last_ext_count: usize,
    tab_webviews: HashMap<String, WebViewHandle>,
    injected_tab_cache: HashMap<String, (String, usize)>,
    compiled_filter_hash: u64,
    filter_applied_views: HashSet<usize>,
    ctx_guards: HashMap<String, ContextMenuGuardState>,
    session_unlocked_ctx_origins: HashSet<String>,
    pending_ctx_origin: Option<(String, BlockTechnique)>,
    wallpapers: WallpaperManager,
    discord_rpc: DiscordRpcClient,
    current_profile_context_id: String,
    is_fullscreen: bool,
    gtk: GtkSymbols,
    webkit: Option<WebKitAdapter>,
    sandbox_report: WebKitSandboxReport,
    lfr_tracker: LfrTracker,
    site_memory: SiteMemory,
    gio: Option<GioSymbols>,
    action_token: String,
    last_vault_activity: Instant,
    is_private: bool,
    live_site_color: Option<RgbColor>,
    pending_update_version: Option<String>,
    pending_update_url: Option<String>,
    pending_update_release: Option<GitHubRelease>,
}

#[derive(Clone, Copy)]
struct GtkSymbols {
    gtk_init_check: unsafe extern "C" fn(*mut c_int, *mut *mut *mut c_char) -> c_int,
    gtk_window_new: unsafe extern "C" fn(c_int) -> *mut c_void,
    gtk_window_set_title: unsafe extern "C" fn(*mut c_void, *const c_char),
    gtk_window_set_default_size: unsafe extern "C" fn(*mut c_void, c_int, c_int),
    gtk_window_set_wmclass: unsafe extern "C" fn(*mut c_void, *const c_char, *const c_char),
    gtk_window_set_decorated: unsafe extern "C" fn(*mut c_void, c_int),
    gtk_window_set_titlebar: unsafe extern "C" fn(*mut c_void, *mut c_void),
    gtk_window_iconify: unsafe extern "C" fn(*mut c_void),
    gtk_window_maximize: unsafe extern "C" fn(*mut c_void),
    gtk_window_unmaximize: unsafe extern "C" fn(*mut c_void),
    gtk_window_is_maximized: unsafe extern "C" fn(*mut c_void) -> c_int,
    gtk_window_close: unsafe extern "C" fn(*mut c_void),
    gtk_widget_queue_draw: unsafe extern "C" fn(*mut c_void),
    gtk_header_bar_new: unsafe extern "C" fn() -> *mut c_void,
    gtk_header_bar_set_show_close_button: unsafe extern "C" fn(*mut c_void, c_int),
    gtk_header_bar_set_custom_title: unsafe extern "C" fn(*mut c_void, *mut c_void),
    gtk_header_bar_pack_end: unsafe extern "C" fn(*mut c_void, *mut c_void),
    gtk_overlay_new: unsafe extern "C" fn() -> *mut c_void,
    gtk_overlay_add_overlay: unsafe extern "C" fn(*mut c_void, *mut c_void),
    gtk_revealer_new: unsafe extern "C" fn() -> *mut c_void,
    gtk_revealer_set_transition_type: unsafe extern "C" fn(*mut c_void, c_int),
    gtk_revealer_set_transition_duration: unsafe extern "C" fn(*mut c_void, c_uint),
    gtk_revealer_set_reveal_child: unsafe extern "C" fn(*mut c_void, c_int),
    gtk_box_new: unsafe extern "C" fn(c_int, c_int) -> *mut c_void,
    gtk_box_pack_start: unsafe extern "C" fn(*mut c_void, *mut c_void, c_int, c_int, c_int),
    gtk_box_pack_end: unsafe extern "C" fn(*mut c_void, *mut c_void, c_int, c_int, c_int),
    gtk_box_reorder_child: unsafe extern "C" fn(*mut c_void, *mut c_void, c_int),
    gtk_button_new: unsafe extern "C" fn() -> *mut c_void,
    gtk_button_new_with_label: unsafe extern "C" fn(*const c_char) -> *mut c_void,
    gtk_button_new_from_icon_name: unsafe extern "C" fn(*const c_char, c_int) -> *mut c_void,
    gtk_image_new_from_icon_name: unsafe extern "C" fn(*const c_char, c_int) -> *mut c_void,
    gtk_label_new: unsafe extern "C" fn(*const c_char) -> *mut c_void,
    gtk_label_set_text: unsafe extern "C" fn(*mut c_void, *const c_char),
    gtk_label_set_xalign: unsafe extern "C" fn(*mut c_void, f32),
    gtk_entry_new: unsafe extern "C" fn() -> *mut c_void,
    gtk_entry_set_text: unsafe extern "C" fn(*mut c_void, *const c_char),
    gtk_entry_get_text: unsafe extern "C" fn(*mut c_void) -> *const c_char,
    gtk_entry_set_placeholder_text: unsafe extern "C" fn(*mut c_void, *const c_char),
    gtk_separator_new: unsafe extern "C" fn(c_int) -> *mut c_void,
    gtk_event_box_new: unsafe extern "C" fn() -> *mut c_void,
    gtk_popover_new: unsafe extern "C" fn(*mut c_void) -> *mut c_void,
    gtk_popover_popup: unsafe extern "C" fn(*mut c_void),
    gtk_popover_popdown: unsafe extern "C" fn(*mut c_void),
    gtk_popover_set_position: unsafe extern "C" fn(*mut c_void, c_int),
    gtk_dialog_new_with_buttons: unsafe extern "C" fn(
        *const c_char,
        *mut c_void,
        c_int,
        *const c_char,
        c_int,
        *const c_char,
        c_int,
        *const c_char,
    ) -> *mut c_void,
    gtk_dialog_get_content_area: unsafe extern "C" fn(*mut c_void) -> *mut c_void,
    gtk_widget_set_visible: unsafe extern "C" fn(*mut c_void, c_int),
    gtk_scrolled_window_new: unsafe extern "C" fn(*mut c_void, *mut c_void) -> *mut c_void,
    gtk_text_view_new: unsafe extern "C" fn() -> *mut c_void,
    gtk_text_view_get_buffer: unsafe extern "C" fn(*mut c_void) -> *mut c_void,
    gtk_text_view_set_editable: unsafe extern "C" fn(*mut c_void, c_int),
    gtk_text_view_set_wrap_mode: unsafe extern "C" fn(*mut c_void, c_int),
    gtk_text_buffer_set_text: unsafe extern "C" fn(*mut c_void, *const c_char, c_int),
    gtk_switch_new: Option<unsafe extern "C" fn() -> *mut c_void>,
    gtk_switch_set_active: Option<unsafe extern "C" fn(*mut c_void, c_int)>,
    gtk_switch_get_active: Option<unsafe extern "C" fn(*mut c_void) -> c_int>,
    gtk_button_set_image: Option<unsafe extern "C" fn(*mut c_void, *mut c_void)>,
    gtk_container_add: unsafe extern "C" fn(*mut c_void, *mut c_void),
    gtk_container_get_children: unsafe extern "C" fn(*mut c_void) -> *mut GList,
    gtk_container_remove: unsafe extern "C" fn(*mut c_void, *mut c_void),
    gtk_widget_destroy: unsafe extern "C" fn(*mut c_void),
    gtk_widget_show_all: unsafe extern "C" fn(*mut c_void),
    gtk_widget_set_size_request: unsafe extern "C" fn(*mut c_void, c_int, c_int),
    gtk_widget_set_halign: unsafe extern "C" fn(*mut c_void, c_int),
    gtk_widget_set_valign: unsafe extern "C" fn(*mut c_void, c_int),
    gtk_widget_add_events: unsafe extern "C" fn(*mut c_void, c_int),
    gtk_widget_set_tooltip_text: unsafe extern "C" fn(*mut c_void, *const c_char),
    gtk_widget_get_style_context: unsafe extern "C" fn(*mut c_void) -> *mut c_void,
    gtk_style_context_add_class: unsafe extern "C" fn(*mut c_void, *const c_char),
    gtk_style_context_remove_class: unsafe extern "C" fn(*mut c_void, *const c_char),
    gtk_css_provider_new: unsafe extern "C" fn() -> *mut c_void,
    gtk_css_provider_load_from_data:
        unsafe extern "C" fn(*mut c_void, *const c_char, isize, *mut *mut c_void) -> c_int,
    gtk_style_context_add_provider_for_screen:
        unsafe extern "C" fn(*mut c_void, *mut c_void, c_int),
    gdk_screen_get_default: unsafe extern "C" fn() -> *mut c_void,
    g_signal_connect_data: unsafe extern "C" fn(
        *mut c_void,
        *const c_char,
        unsafe extern "C" fn(*mut c_void, *mut c_void),
        *mut c_void,
        *mut c_void,
        c_int,
    ) -> c_ulong,
    gtk_file_chooser_dialog_new: unsafe extern "C" fn(
        *const c_char,
        *mut c_void,
        c_int,
        *const c_char,
        c_int,
        *const c_char,
        c_int,
        *const c_char,
    ) -> *mut c_void,
    gtk_dialog_run: unsafe extern "C" fn(*mut c_void) -> c_int,
    gtk_file_chooser_get_filename: unsafe extern "C" fn(*mut c_void) -> *mut c_char,
    gtk_file_filter_new: unsafe extern "C" fn() -> *mut c_void,
    gtk_file_filter_set_name: unsafe extern "C" fn(*mut c_void, *const c_char),
    gtk_file_filter_add_pattern: unsafe extern "C" fn(*mut c_void, *const c_char),
    gtk_file_chooser_add_filter: unsafe extern "C" fn(*mut c_void, *mut c_void),
    g_list_free: unsafe extern "C" fn(*mut GList),
    g_free: unsafe extern "C" fn(*mut c_void),
    g_strfreev: unsafe extern "C" fn(*mut *mut c_char),
    g_timeout_add_seconds: unsafe extern "C" fn(
        c_uint,
        unsafe extern "C" fn(*mut c_void) -> c_int,
        *mut c_void,
    ) -> c_uint,
    gtk_window_fullscreen: unsafe extern "C" fn(*mut c_void),
    gtk_window_unfullscreen: unsafe extern "C" fn(*mut c_void),
    gtk_widget_grab_focus: unsafe extern "C" fn(*mut c_void),
    gtk_editable_select_region: unsafe extern "C" fn(*mut c_void, c_int, c_int),
    gtk_drag_dest_set: unsafe extern "C" fn(*mut c_void, c_int, *const c_void, c_int, c_int),
    gtk_drag_dest_add_uri_targets: unsafe extern "C" fn(*mut c_void),
    gtk_drag_dest_add_text_targets: unsafe extern "C" fn(*mut c_void),
    gtk_drag_finish: unsafe extern "C" fn(*mut c_void, c_int, c_int, u32),
    gtk_selection_data_get_uris: unsafe extern "C" fn(*mut c_void) -> *mut *mut c_char,
    gtk_selection_data_get_text: unsafe extern "C" fn(*mut c_void) -> *mut c_char,
    gtk_main_quit: unsafe extern "C" fn(),
    gtk_main: unsafe extern "C" fn(),
}

pub struct GuiRunner;

impl GuiRunner {
    fn shell_handles() -> UiShellHandles {
        *SHELL_HANDLES.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn set_shell_handle(f: impl FnOnce(&mut UiShellHandles)) {
        let mut guard = SHELL_HANDLES.lock().unwrap_or_else(|e| e.into_inner());
        f(&mut guard);
    }

    fn origin_key_from_url(raw: &str) -> String {
        url::Url::parse(raw)
            .ok()
            .and_then(|u| {
                let host = u.host_str()?.to_ascii_lowercase();
                Some(match u.port() {
                    Some(p) => format!("{}://{}:{}", u.scheme(), host, p),
                    None => format!("{}://{}", u.scheme(), host),
                })
            })
            .unwrap_or_else(|| raw.to_string())
    }

    fn resolve_xdg_applications_dir() -> Option<PathBuf> {
        #[cfg(target_os = "linux")]
        {
            if let Ok(xdg) = std::env::var("XDG_DATA_HOME") {
                if !xdg.trim().is_empty() {
                    return Some(PathBuf::from(xdg).join("applications"));
                }
            }
            if let Ok(home) = std::env::var("HOME") {
                if !home.trim().is_empty() {
                    return Some(PathBuf::from(home).join(".local/share/applications"));
                }
            }
            None
        }
        #[cfg(not(target_os = "linux"))]
        {
            None
        }
    }

    fn invalidate_all_injections(session: &mut BrowserSession) {
        session.last_injected_origin.clear();
        session.injected_tab_cache.clear();
        session.compiled_filter_hash = 0;
        session.filter_applied_views.clear();
    }

    /// Unified single viewport mount helper replacing duplicate `card_box` packing logic.
    unsafe fn mount_viewport_widget(
        gtk: GtkSymbols,
        card_box: *mut c_void,
        old_widget: *mut c_void,
        new_widget: *mut c_void,
    ) {
        if card_box.is_null() || new_widget.is_null() {
            return;
        }
        if !old_widget.is_null() && old_widget != new_widget {
            // In GTK3, gtk_widget_destroy safely removes the widget from its parent container;
            // calling gtk_container_remove first risks a Use-After-Free when the parent holds the sole ref.
            (gtk.gtk_widget_destroy)(old_widget);
        }
        (gtk.gtk_box_pack_start)(card_box, new_widget, 1, 1, 0);
        (gtk.gtk_widget_set_visible)(new_widget, 1);
    }
    fn generate_session_token() -> String {
        let mut rnd = [0u8; 32];
        if let Err(e) = try_generate_random_bytes(&mut rnd) {
            panic!("Security Abort: OS CSPRNG unavailable for session token: {e}");
        }
        rnd.iter().map(|b| format!("{:02x}", b)).collect()
    }

    fn is_exact_localhost_url(raw_url: &str) -> bool {
        let Ok(parsed) = url::Url::parse(raw_url.trim()) else {
            return false;
        };
        if !matches!(parsed.scheme(), "http" | "https") {
            return false;
        }
        let host = parsed
            .host_str()
            .unwrap_or("")
            .trim_matches(['[', ']'])
            .trim_end_matches('.')
            .to_ascii_lowercase();
        matches!(host.as_str(), "localhost" | "127.0.0.1" | "::1")
    }

    fn is_internal_webview_uri(uri: &str) -> bool {
        let trimmed = uri.trim();
        trimmed.starts_with("panda://")
    }

    fn constant_time_str_eq(a: &str, b: &str) -> bool {
        if a.len() != b.len() {
            return false;
        }
        let mut diff = 0u8;
        for (x, y) in a.bytes().zip(b.bytes()) {
            diff |= std::hint::black_box(x ^ y);
        }
        std::hint::black_box(diff) == 0
    }

    fn trusted_action_url(path_and_query: &str) -> String {
        let tok = {
            let guard = lock_session();
            guard
                .as_ref()
                .map(|s| s.action_token.clone())
                .unwrap_or_default()
        };
        if tok.is_empty() {
            path_and_query.to_string()
        } else if path_and_query.contains('?') {
            format!("{}&_tok={}", path_and_query, tok)
        } else {
            format!("{}?_tok={}", path_and_query, tok)
        }
    }

    fn is_safe_profile_dir_id(id: &str) -> bool {
        let t = id.trim();
        !t.is_empty()
            && !t.contains("..")
            && !t.contains('/')
            && !t.contains('\\')
            && !t.contains('\0')
            && t.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn try_run_gtk_window(
        title: &str,
        html_content: &str,
        target_url: &str,
        has_explicit_url: bool,
        webapp_mode: Option<(String, Option<String>)>,
        config: MasterConfig,
        config_path: PathBuf,
        extensions_dir: PathBuf,
        is_private_mode: bool,
    ) -> bool {
        #[cfg(target_os = "linux")]
        {
            unsafe {
                Self::run_gtk_linux(
                    title,
                    html_content,
                    target_url,
                    has_explicit_url,
                    webapp_mode,
                    config,
                    config_path,
                    extensions_dir,
                    is_private_mode,
                )
            }
        }
        #[cfg(target_os = "windows")]
        {
            let _ = (html_content, has_explicit_url, webapp_mode, is_private_mode);
            Self::run_cross_platform_bridge(
                title,
                target_url,
                config,
                config_path,
                extensions_dir,
                true,
            )
        }
        #[cfg(target_os = "macos")]
        {
            let _ = (html_content, has_explicit_url, webapp_mode, is_private_mode);
            Self::run_cross_platform_bridge(
                title,
                target_url,
                config,
                config_path,
                extensions_dir,
                false,
            )
        }
        #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
        {
            let _ = (
                title,
                html_content,
                target_url,
                has_explicit_url,
                webapp_mode,
                config,
                config_path,
                extensions_dir,
                is_private_mode,
            );
            false
        }
    }

    #[cfg(any(target_os = "windows", target_os = "macos"))]
    fn run_cross_platform_bridge(
        title: &str,
        target_url: &str,
        mut config: MasterConfig,
        config_path: PathBuf,
        extensions_dir: PathBuf,
        is_windows: bool,
    ) -> bool {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        let listener = match TcpListener::bind("127.0.0.1:0") {
            Ok(l) => l,
            Err(_) => return false,
        };
        let port = match listener.local_addr() {
            Ok(a) => a.port(),
            Err(_) => return false,
        };
        let bridge_token = Self::generate_session_token();
        let expected_host = format!("127.0.0.1:{}", port);

        let initial_path = if target_url.starts_with("panda://") {
            format!("/{}", target_url.trim_start_matches("panda://"))
        } else {
            "/newtab".to_string()
        };
        // H-08: Use one-time bootstrap redirect to place session token in HttpOnly; SameSite=Strict cookie
        let bootstrap_code = Self::generate_session_token();
        let bootstrap_used = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let launch_url = match url::Url::parse(target_url.trim()) {
            Ok(u) if matches!(u.scheme(), "http" | "https") => u.to_string(),
            _ => format!(
                "http://127.0.0.1:{}/__ilpanda_boot?code={}&next={}",
                port,
                bootstrap_code,
                url::form_urlencoded::byte_serialize(initial_path.as_bytes()).collect::<String>()
            ),
        };

        println!(
            "🐼 Launching {} ({} loopback bridge mode) -> {}",
            title,
            if is_windows { "Windows 10/11" } else { "macOS" },
            launch_url
        );

        if is_windows {
            let launched = std::process::Command::new("msedge")
                .args([&format!("--app={}", launch_url)])
                .spawn()
                .is_ok();
            if !launched {
                let _ = std::process::Command::new("rundll32")
                    .args(["url.dll,FileProtocolHandler", &launch_url])
                    .spawn();
            }
        } else {
            let _ = std::process::Command::new("open").arg(&launch_url).spawn();
        }

        let ext_mgr = MustExtensionManager::new(extensions_dir);
        let active_workers = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        for stream in listener.incoming().flatten() {
            if active_workers.load(Ordering::Acquire) >= 16 {
                continue;
            }
            active_workers.fetch_add(1, Ordering::AcqRel);
            let mut stream = stream;
            let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(5)));
            let _ = stream.set_write_timeout(Some(std::time::Duration::from_secs(5)));
            let mut buf = [0u8; 8192];
            let n = stream.read(&mut buf).unwrap_or(0);
            active_workers.fetch_sub(1, Ordering::AcqRel);
            if n == 0 {
                continue;
            }
            let req = String::from_utf8_lossy(&buf[..n]);
            // H-08: Strict Host header validation against DNS rebinding
            let host_hdr = req
                .lines()
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    if k.trim().eq_ignore_ascii_case("host") {
                        Some(v.trim())
                    } else {
                        None
                    }
                })
                .unwrap_or("");
            if host_hdr != expected_host {
                let deny = "HTTP/1.1 403 Forbidden\r\nContent-Length: 9\r\nConnection: close\r\n\r\nForbidden";
                let _ = stream.write_all(deny.as_bytes());
                continue;
            }
            let req_path = req
                .lines()
                .next()
                .and_then(|l| l.split_whitespace().nth(1))
                .unwrap_or("/newtab");

            // One-time bootstrap code -> HttpOnly; SameSite=Strict cookie + 302 redirect
            if req_path.starts_with("/__ilpanda_boot") {
                let mut code_q = String::new();
                let mut next_q = "/newtab".to_string();
                if let Ok(parsed) = url::Url::parse(&format!("http://127.0.0.1{}", req_path)) {
                    for (k, v) in parsed.query_pairs() {
                        if k == "code" {
                            code_q = v.into_owned();
                        } else if k == "next"
                            && v.starts_with('/')
                            && !v.starts_with("//")
                            && !v.chars().any(|c| c.is_control())
                        {
                            next_q = v.into_owned();
                        }
                    }
                }
                if !bootstrap_used.swap(true, Ordering::AcqRel)
                    && Self::constant_time_str_eq(&code_q, &bootstrap_code)
                {
                    let redir = format!(
                        "HTTP/1.1 302 Found\r\nLocation: {}\r\nSet-Cookie: ilpanda_sid={}; HttpOnly; SameSite=Strict; Path=/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        next_q, bridge_token
                    );
                    let _ = stream.write_all(redir.as_bytes());
                } else {
                    let deny = "HTTP/1.1 403 Forbidden\r\nContent-Length: 9\r\nConnection: close\r\n\r\nForbidden";
                    let _ = stream.write_all(deny.as_bytes());
                }
                continue;
            }

            let origin_hdr = req
                .lines()
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    if k.trim().eq_ignore_ascii_case("origin") {
                        Some(v.trim())
                    } else {
                        None
                    }
                })
                .unwrap_or("");
            let expected_origin = format!("http://127.0.0.1:{}", port);
            if !origin_hdr.is_empty() && origin_hdr != expected_origin {
                let deny = "HTTP/1.1 403 Forbidden\r\nContent-Length: 9\r\nConnection: close\r\n\r\nForbidden";
                let _ = stream.write_all(deny.as_bytes());
                continue;
            }
            let cookie_ok = req
                .lines()
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    if k.trim().eq_ignore_ascii_case("cookie") {
                        Some(v.trim())
                    } else {
                        None
                    }
                })
                .map(|cookies| {
                    cookies.split(';').any(|c| {
                        let c = c.trim();
                        c.strip_prefix("ilpanda_sid=")
                            .is_some_and(|val| Self::constant_time_str_eq(val, &bridge_token))
                    })
                })
                .unwrap_or(false);

            let (status_line, body) = if req_path.starts_with("/action/set") {
                let mut tab_q = "generale".to_string();
                let mut tok_q = String::new();
                if let Ok(parsed) = url::Url::parse(&format!("http://127.0.0.1{}", req_path)) {
                    let mut key = String::new();
                    let mut val = String::new();
                    for (k, v) in parsed.query_pairs() {
                        if k == "key" {
                            key = v.into_owned();
                        } else if k == "val" {
                            val = v.into_owned();
                        } else if k == "tab" {
                            tab_q = v.into_owned();
                        } else if k == "_tok" {
                            tok_q = v.into_owned();
                        }
                    }
                    if cookie_ok || Self::constant_time_str_eq(&tok_q, &bridge_token) {
                        if config.apply_setting(&key, &val) {
                            let _ = config.save_to_file(&config_path);
                        }
                    }
                }
                let exts = ext_mgr.list_extensions();
                let html = InternalPagesRenderer::render_page_with_context_and_token(
                    &format!("panda://settings?tab={}", tab_q),
                    &config,
                    &exts,
                    1,
                    &bridge_token,
                )
                .replace(
                    "panda://action/",
                    &format!("http://127.0.0.1:{}/action/", port),
                )
                .replace("panda://", &format!("http://127.0.0.1:{}/", port));
                ("200 OK", html)
            } else {
                let page_uri = format!("panda://{}", req_path.trim_start_matches('/'));
                let exts = ext_mgr.list_extensions();
                let html = InternalPagesRenderer::render_page_with_context_and_token(
                    &page_uri,
                    &config,
                    &exts,
                    1,
                    &bridge_token,
                )
                .replace(
                    "panda://action/",
                    &format!("http://127.0.0.1:{}/action/", port),
                )
                .replace("panda://", &format!("http://127.0.0.1:{}/", port));
                ("200 OK", html)
            };

            let resp = format!(
                "HTTP/1.1 {}\r\nContent-Type: text/html; charset=utf-8\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_line,
                body.len(),
                body
            );
            let _ = stream.write_all(resp.as_bytes());
        }

        true
    }

    #[cfg(target_os = "linux")]
    #[allow(clippy::too_many_arguments)]
    unsafe fn run_gtk_linux(
        title: &str,
        html_content: &str,
        target_url: &str,
        has_explicit_url: bool,
        webapp_mode: Option<(String, Option<String>)>,
        config: MasterConfig,
        config_path: PathBuf,
        extensions_dir: PathBuf,
        is_private_mode: bool,
    ) -> bool {
        let has_display =
            std::env::var("WAYLAND_DISPLAY").is_ok() || std::env::var("DISPLAY").is_ok();
        if !has_display {
            return false;
        }
        if std::env::var("MALLOC_ARENA_MAX").is_err() {
            std::env::set_var("MALLOC_ARENA_MAX", "2");
        }
        if std::env::var("MALLOC_MMAP_THRESHOLD_").is_err() {
            std::env::set_var("MALLOC_MMAP_THRESHOLD_", "65536");
        }
        if std::env::var("MALLOC_TRIM_THRESHOLD_").is_err() {
            std::env::set_var("MALLOC_TRIM_THRESHOLD_", "65536");
        }
        if std::env::var("G_SLICE").is_err() {
            std::env::set_var("G_SLICE", "always-malloc");
        }
        if std::env::var("GDK_BACKEND").is_err() {
            std::env::set_var("GDK_BACKEND", "wayland,x11");
        }
        if !config.performance.hardware_acceleration
            && std::env::var("WEBKIT_DISABLE_COMPOSITING_MODE").is_err()
        {
            std::env::set_var("WEBKIT_DISABLE_COMPOSITING_MODE", "1");
        }

        let gtk_lib_names = [
            c"libgtk-3.so.0",
            c"/usr/lib/libgtk-3.so.0",
            c"/usr/lib64/libgtk-3.so.0",
            c"/usr/lib/x86_64-linux-gnu/libgtk-3.so.0",
            c"libgtk-3.so",
        ];
        let mut gtk_handle: *mut c_void = ptr::null_mut();
        for name in &gtk_lib_names {
            gtk_handle = must_sys::dlopen_lazy(name);
            if !gtk_handle.is_null() {
                break;
            }
        }
        if gtk_handle.is_null() {
            return false;
        }

        macro_rules! get_gtk {
            ($name:expr, $t:ty) => {{
                let c_name = CStr::from_bytes_with_nul($name).unwrap();
                let sym = must_sys::dlsym(gtk_handle, c_name);
                if sym.is_null() {
                    eprintln!(
                        "⚠️ Missing GTK symbol: {:?}",
                        String::from_utf8_lossy($name)
                    );
                    return false;
                }
                std::mem::transmute::<*mut c_void, $t>(sym)
            }};
        }

        let gtk = GtkSymbols {
            gtk_init_check: get_gtk!(
                b"gtk_init_check\0",
                unsafe extern "C" fn(*mut c_int, *mut *mut *mut c_char) -> c_int
            ),
            gtk_window_new: get_gtk!(
                b"gtk_window_new\0",
                unsafe extern "C" fn(c_int) -> *mut c_void
            ),
            gtk_window_set_title: get_gtk!(
                b"gtk_window_set_title\0",
                unsafe extern "C" fn(*mut c_void, *const c_char)
            ),
            gtk_window_set_default_size: get_gtk!(
                b"gtk_window_set_default_size\0",
                unsafe extern "C" fn(*mut c_void, c_int, c_int)
            ),
            gtk_window_set_wmclass: get_gtk!(
                b"gtk_window_set_wmclass\0",
                unsafe extern "C" fn(*mut c_void, *const c_char, *const c_char)
            ),
            gtk_window_set_decorated: get_gtk!(
                b"gtk_window_set_decorated\0",
                unsafe extern "C" fn(*mut c_void, c_int)
            ),
            gtk_window_set_titlebar: get_gtk!(
                b"gtk_window_set_titlebar\0",
                unsafe extern "C" fn(*mut c_void, *mut c_void)
            ),
            gtk_window_iconify: get_gtk!(
                b"gtk_window_iconify\0",
                unsafe extern "C" fn(*mut c_void)
            ),
            gtk_window_maximize: get_gtk!(
                b"gtk_window_maximize\0",
                unsafe extern "C" fn(*mut c_void)
            ),
            gtk_window_unmaximize: get_gtk!(
                b"gtk_window_unmaximize\0",
                unsafe extern "C" fn(*mut c_void)
            ),
            gtk_window_is_maximized: get_gtk!(
                b"gtk_window_is_maximized\0",
                unsafe extern "C" fn(*mut c_void) -> c_int
            ),
            gtk_window_close: get_gtk!(b"gtk_window_close\0", unsafe extern "C" fn(*mut c_void)),
            gtk_widget_queue_draw: get_gtk!(
                b"gtk_widget_queue_draw\0",
                unsafe extern "C" fn(*mut c_void)
            ),
            gtk_header_bar_new: get_gtk!(
                b"gtk_header_bar_new\0",
                unsafe extern "C" fn() -> *mut c_void
            ),
            gtk_header_bar_set_show_close_button: get_gtk!(
                b"gtk_header_bar_set_show_close_button\0",
                unsafe extern "C" fn(*mut c_void, c_int)
            ),
            gtk_header_bar_set_custom_title: get_gtk!(
                b"gtk_header_bar_set_custom_title\0",
                unsafe extern "C" fn(*mut c_void, *mut c_void)
            ),
            gtk_header_bar_pack_end: get_gtk!(
                b"gtk_header_bar_pack_end\0",
                unsafe extern "C" fn(*mut c_void, *mut c_void)
            ),
            gtk_overlay_new: get_gtk!(b"gtk_overlay_new\0", unsafe extern "C" fn() -> *mut c_void),
            gtk_overlay_add_overlay: get_gtk!(
                b"gtk_overlay_add_overlay\0",
                unsafe extern "C" fn(*mut c_void, *mut c_void)
            ),
            gtk_revealer_new: get_gtk!(
                b"gtk_revealer_new\0",
                unsafe extern "C" fn() -> *mut c_void
            ),
            gtk_revealer_set_transition_type: get_gtk!(
                b"gtk_revealer_set_transition_type\0",
                unsafe extern "C" fn(*mut c_void, c_int)
            ),
            gtk_revealer_set_transition_duration: get_gtk!(
                b"gtk_revealer_set_transition_duration\0",
                unsafe extern "C" fn(*mut c_void, c_uint)
            ),
            gtk_revealer_set_reveal_child: get_gtk!(
                b"gtk_revealer_set_reveal_child\0",
                unsafe extern "C" fn(*mut c_void, c_int)
            ),
            gtk_box_new: get_gtk!(
                b"gtk_box_new\0",
                unsafe extern "C" fn(c_int, c_int) -> *mut c_void
            ),
            gtk_box_pack_start: get_gtk!(
                b"gtk_box_pack_start\0",
                unsafe extern "C" fn(*mut c_void, *mut c_void, c_int, c_int, c_int)
            ),
            gtk_box_pack_end: get_gtk!(
                b"gtk_box_pack_end\0",
                unsafe extern "C" fn(*mut c_void, *mut c_void, c_int, c_int, c_int)
            ),
            gtk_box_reorder_child: get_gtk!(
                b"gtk_box_reorder_child\0",
                unsafe extern "C" fn(*mut c_void, *mut c_void, c_int)
            ),
            gtk_button_new: get_gtk!(b"gtk_button_new\0", unsafe extern "C" fn() -> *mut c_void),
            gtk_button_new_with_label: get_gtk!(
                b"gtk_button_new_with_label\0",
                unsafe extern "C" fn(*const c_char) -> *mut c_void
            ),
            gtk_button_new_from_icon_name: get_gtk!(
                b"gtk_button_new_from_icon_name\0",
                unsafe extern "C" fn(*const c_char, c_int) -> *mut c_void
            ),
            gtk_image_new_from_icon_name: get_gtk!(
                b"gtk_image_new_from_icon_name\0",
                unsafe extern "C" fn(*const c_char, c_int) -> *mut c_void
            ),
            gtk_label_new: get_gtk!(
                b"gtk_label_new\0",
                unsafe extern "C" fn(*const c_char) -> *mut c_void
            ),
            gtk_label_set_text: get_gtk!(
                b"gtk_label_set_text\0",
                unsafe extern "C" fn(*mut c_void, *const c_char)
            ),
            gtk_label_set_xalign: get_gtk!(
                b"gtk_label_set_xalign\0",
                unsafe extern "C" fn(*mut c_void, f32)
            ),
            gtk_entry_new: get_gtk!(b"gtk_entry_new\0", unsafe extern "C" fn() -> *mut c_void),
            gtk_entry_set_text: get_gtk!(
                b"gtk_entry_set_text\0",
                unsafe extern "C" fn(*mut c_void, *const c_char)
            ),
            gtk_entry_get_text: get_gtk!(
                b"gtk_entry_get_text\0",
                unsafe extern "C" fn(*mut c_void) -> *const c_char
            ),
            gtk_entry_set_placeholder_text: get_gtk!(
                b"gtk_entry_set_placeholder_text\0",
                unsafe extern "C" fn(*mut c_void, *const c_char)
            ),
            gtk_separator_new: get_gtk!(
                b"gtk_separator_new\0",
                unsafe extern "C" fn(c_int) -> *mut c_void
            ),
            gtk_event_box_new: get_gtk!(
                b"gtk_event_box_new\0",
                unsafe extern "C" fn() -> *mut c_void
            ),
            gtk_popover_new: get_gtk!(
                b"gtk_popover_new\0",
                unsafe extern "C" fn(*mut c_void) -> *mut c_void
            ),
            gtk_popover_popup: get_gtk!(b"gtk_popover_popup\0", unsafe extern "C" fn(*mut c_void)),
            gtk_popover_popdown: get_gtk!(
                b"gtk_popover_popdown\0",
                unsafe extern "C" fn(*mut c_void)
            ),
            gtk_popover_set_position: get_gtk!(
                b"gtk_popover_set_position\0",
                unsafe extern "C" fn(*mut c_void, c_int)
            ),
            gtk_dialog_new_with_buttons: get_gtk!(
                b"gtk_dialog_new_with_buttons\0",
                unsafe extern "C" fn(
                    *const c_char,
                    *mut c_void,
                    c_int,
                    *const c_char,
                    c_int,
                    *const c_char,
                    c_int,
                    *const c_char,
                ) -> *mut c_void
            ),
            gtk_dialog_get_content_area: get_gtk!(
                b"gtk_dialog_get_content_area\0",
                unsafe extern "C" fn(*mut c_void) -> *mut c_void
            ),
            gtk_widget_set_visible: get_gtk!(
                b"gtk_widget_set_visible\0",
                unsafe extern "C" fn(*mut c_void, c_int)
            ),
            gtk_scrolled_window_new: get_gtk!(
                b"gtk_scrolled_window_new\0",
                unsafe extern "C" fn(*mut c_void, *mut c_void) -> *mut c_void
            ),
            gtk_text_view_new: get_gtk!(
                b"gtk_text_view_new\0",
                unsafe extern "C" fn() -> *mut c_void
            ),
            gtk_text_view_get_buffer: get_gtk!(
                b"gtk_text_view_get_buffer\0",
                unsafe extern "C" fn(*mut c_void) -> *mut c_void
            ),
            gtk_text_view_set_editable: get_gtk!(
                b"gtk_text_view_set_editable\0",
                unsafe extern "C" fn(*mut c_void, c_int)
            ),
            gtk_text_view_set_wrap_mode: get_gtk!(
                b"gtk_text_view_set_wrap_mode\0",
                unsafe extern "C" fn(*mut c_void, c_int)
            ),
            gtk_text_buffer_set_text: get_gtk!(
                b"gtk_text_buffer_set_text\0",
                unsafe extern "C" fn(*mut c_void, *const c_char, c_int)
            ),
            gtk_switch_new: {
                let sym = must_sys::dlsym(gtk_handle, c"gtk_switch_new");
                if sym.is_null() {
                    None
                } else {
                    Some(std::mem::transmute::<
                        *mut c_void,
                        unsafe extern "C" fn() -> *mut c_void,
                    >(sym))
                }
            },
            gtk_switch_set_active: {
                let sym = must_sys::dlsym(gtk_handle, c"gtk_switch_set_active");
                if sym.is_null() {
                    None
                } else {
                    Some(std::mem::transmute::<
                        *mut c_void,
                        unsafe extern "C" fn(*mut c_void, c_int),
                    >(sym))
                }
            },
            gtk_switch_get_active: {
                let sym = must_sys::dlsym(gtk_handle, c"gtk_switch_get_active");
                if sym.is_null() {
                    None
                } else {
                    Some(std::mem::transmute::<
                        *mut c_void,
                        unsafe extern "C" fn(*mut c_void) -> c_int,
                    >(sym))
                }
            },
            gtk_button_set_image: {
                let sym = must_sys::dlsym(gtk_handle, c"gtk_button_set_image");
                if sym.is_null() {
                    None
                } else {
                    Some(std::mem::transmute::<
                        *mut c_void,
                        unsafe extern "C" fn(*mut c_void, *mut c_void),
                    >(sym))
                }
            },
            gtk_container_add: get_gtk!(
                b"gtk_container_add\0",
                unsafe extern "C" fn(*mut c_void, *mut c_void)
            ),
            gtk_container_get_children: get_gtk!(
                b"gtk_container_get_children\0",
                unsafe extern "C" fn(*mut c_void) -> *mut GList
            ),
            gtk_container_remove: get_gtk!(
                b"gtk_container_remove\0",
                unsafe extern "C" fn(*mut c_void, *mut c_void)
            ),
            gtk_widget_destroy: get_gtk!(
                b"gtk_widget_destroy\0",
                unsafe extern "C" fn(*mut c_void)
            ),
            gtk_widget_show_all: get_gtk!(
                b"gtk_widget_show_all\0",
                unsafe extern "C" fn(*mut c_void)
            ),
            gtk_widget_set_size_request: get_gtk!(
                b"gtk_widget_set_size_request\0",
                unsafe extern "C" fn(*mut c_void, c_int, c_int)
            ),
            gtk_widget_set_halign: get_gtk!(
                b"gtk_widget_set_halign\0",
                unsafe extern "C" fn(*mut c_void, c_int)
            ),
            gtk_widget_set_valign: get_gtk!(
                b"gtk_widget_set_valign\0",
                unsafe extern "C" fn(*mut c_void, c_int)
            ),
            gtk_widget_add_events: get_gtk!(
                b"gtk_widget_add_events\0",
                unsafe extern "C" fn(*mut c_void, c_int)
            ),
            gtk_widget_set_tooltip_text: get_gtk!(
                b"gtk_widget_set_tooltip_text\0",
                unsafe extern "C" fn(*mut c_void, *const c_char)
            ),
            gtk_widget_get_style_context: get_gtk!(
                b"gtk_widget_get_style_context\0",
                unsafe extern "C" fn(*mut c_void) -> *mut c_void
            ),
            gtk_style_context_add_class: get_gtk!(
                b"gtk_style_context_add_class\0",
                unsafe extern "C" fn(*mut c_void, *const c_char)
            ),
            gtk_style_context_remove_class: get_gtk!(
                b"gtk_style_context_remove_class\0",
                unsafe extern "C" fn(*mut c_void, *const c_char)
            ),
            gtk_css_provider_new: get_gtk!(
                b"gtk_css_provider_new\0",
                unsafe extern "C" fn() -> *mut c_void
            ),
            gtk_css_provider_load_from_data: get_gtk!(
                b"gtk_css_provider_load_from_data\0",
                unsafe extern "C" fn(*mut c_void, *const c_char, isize, *mut *mut c_void) -> c_int
            ),
            gtk_style_context_add_provider_for_screen: get_gtk!(
                b"gtk_style_context_add_provider_for_screen\0",
                unsafe extern "C" fn(*mut c_void, *mut c_void, c_int)
            ),
            gdk_screen_get_default: get_gtk!(
                b"gdk_screen_get_default\0",
                unsafe extern "C" fn() -> *mut c_void
            ),
            g_signal_connect_data: get_gtk!(
                b"g_signal_connect_data\0",
                unsafe extern "C" fn(
                    *mut c_void,
                    *const c_char,
                    unsafe extern "C" fn(*mut c_void, *mut c_void),
                    *mut c_void,
                    *mut c_void,
                    c_int,
                ) -> c_ulong
            ),
            gtk_file_chooser_dialog_new: get_gtk!(
                b"gtk_file_chooser_dialog_new\0",
                unsafe extern "C" fn(
                    *const c_char,
                    *mut c_void,
                    c_int,
                    *const c_char,
                    c_int,
                    *const c_char,
                    c_int,
                    *const c_char,
                ) -> *mut c_void
            ),
            gtk_dialog_run: get_gtk!(
                b"gtk_dialog_run\0",
                unsafe extern "C" fn(*mut c_void) -> c_int
            ),
            gtk_file_chooser_get_filename: get_gtk!(
                b"gtk_file_chooser_get_filename\0",
                unsafe extern "C" fn(*mut c_void) -> *mut c_char
            ),
            gtk_file_filter_new: get_gtk!(
                b"gtk_file_filter_new\0",
                unsafe extern "C" fn() -> *mut c_void
            ),
            gtk_file_filter_set_name: get_gtk!(
                b"gtk_file_filter_set_name\0",
                unsafe extern "C" fn(*mut c_void, *const c_char)
            ),
            gtk_file_filter_add_pattern: get_gtk!(
                b"gtk_file_filter_add_pattern\0",
                unsafe extern "C" fn(*mut c_void, *const c_char)
            ),
            gtk_file_chooser_add_filter: get_gtk!(
                b"gtk_file_chooser_add_filter\0",
                unsafe extern "C" fn(*mut c_void, *mut c_void)
            ),
            g_list_free: get_gtk!(b"g_list_free\0", unsafe extern "C" fn(*mut GList)),
            g_free: get_gtk!(b"g_free\0", unsafe extern "C" fn(*mut c_void)),
            g_strfreev: get_gtk!(b"g_strfreev\0", unsafe extern "C" fn(*mut *mut c_char)),
            g_timeout_add_seconds: get_gtk!(
                b"g_timeout_add_seconds\0",
                unsafe extern "C" fn(
                    c_uint,
                    unsafe extern "C" fn(*mut c_void) -> c_int,
                    *mut c_void,
                ) -> c_uint
            ),
            gtk_window_fullscreen: get_gtk!(
                b"gtk_window_fullscreen\0",
                unsafe extern "C" fn(*mut c_void)
            ),
            gtk_window_unfullscreen: get_gtk!(
                b"gtk_window_unfullscreen\0",
                unsafe extern "C" fn(*mut c_void)
            ),
            gtk_widget_grab_focus: get_gtk!(
                b"gtk_widget_grab_focus\0",
                unsafe extern "C" fn(*mut c_void)
            ),
            gtk_editable_select_region: get_gtk!(
                b"gtk_editable_select_region\0",
                unsafe extern "C" fn(*mut c_void, c_int, c_int)
            ),
            gtk_drag_dest_set: get_gtk!(
                b"gtk_drag_dest_set\0",
                unsafe extern "C" fn(*mut c_void, c_int, *const c_void, c_int, c_int)
            ),
            gtk_drag_dest_add_uri_targets: get_gtk!(
                b"gtk_drag_dest_add_uri_targets\0",
                unsafe extern "C" fn(*mut c_void)
            ),
            gtk_drag_dest_add_text_targets: get_gtk!(
                b"gtk_drag_dest_add_text_targets\0",
                unsafe extern "C" fn(*mut c_void)
            ),
            gtk_drag_finish: get_gtk!(
                b"gtk_drag_finish\0",
                unsafe extern "C" fn(*mut c_void, c_int, c_int, u32)
            ),
            gtk_selection_data_get_uris: get_gtk!(
                b"gtk_selection_data_get_uris\0",
                unsafe extern "C" fn(*mut c_void) -> *mut *mut c_char
            ),
            gtk_selection_data_get_text: get_gtk!(
                b"gtk_selection_data_get_text\0",
                unsafe extern "C" fn(*mut c_void) -> *mut c_char
            ),
            gtk_main_quit: get_gtk!(b"gtk_main_quit\0", unsafe extern "C" fn()),
            gtk_main: get_gtk!(b"gtk_main\0", unsafe extern "C" fn()),
        };

        let gio_syms = {
            let gio_handle = {
                let direct = must_sys::dlsym(gtk_handle, c"g_bus_own_name");
                if !direct.is_null() {
                    gtk_handle
                } else {
                    must_sys::dlopen_lazy(c"libgio-2.0.so.0")
                }
            };
            if !gio_handle.is_null() {
                let g = |sym: &[u8]| {
                    let c_sym = CStr::from_bytes_with_nul(sym).unwrap();
                    must_sys::dlsym(gio_handle, c_sym)
                };
                let ptrs = [
                    g(b"g_bus_own_name\0"),
                    g(b"g_dbus_node_info_new_for_xml\0"),
                    g(b"g_dbus_connection_register_object\0"),
                    g(b"g_dbus_method_invocation_return_value\0"),
                    g(b"g_variant_new_string\0"),
                    g(b"g_variant_new_boolean\0"),
                    g(b"g_variant_new_parsed\0"),
                ];
                if ptrs.iter().all(|p| !p.is_null()) {
                    Some(GioSymbols {
                        g_bus_own_name: std::mem::transmute(ptrs[0]),
                        g_dbus_node_info_new_for_xml: std::mem::transmute(ptrs[1]),
                        g_dbus_node_info_unref: {
                            let u = g(b"g_dbus_node_info_unref\0");
                            if u.is_null() {
                                None
                            } else {
                                Some(std::mem::transmute(u))
                            }
                        },
                        g_dbus_connection_register_object: std::mem::transmute(ptrs[2]),
                        g_dbus_method_invocation_return_value: std::mem::transmute(ptrs[3]),
                        g_variant_new_string: std::mem::transmute(ptrs[4]),
                        g_variant_new_boolean: std::mem::transmute(ptrs[5]),
                        g_variant_new_parsed: std::mem::transmute(ptrs[6]),
                    })
                } else {
                    None
                }
            } else {
                None
            }
        };

        if (gtk.gtk_init_check)(ptr::null_mut(), ptr::null_mut()) == 0 {
            return false;
        }

        let g_set_prgname = must_sys::dlsym(gtk_handle, c"g_set_prgname");
        if !g_set_prgname.is_null() {
            let fn_prgname: unsafe extern "C" fn(*const c_char) =
                std::mem::transmute(g_set_prgname);
            let c_id = safe_cstr(APP_ID);
            fn_prgname(c_id.as_ptr());
        }

        let mut legacy_adapter = WebKitAdapter::load();
        let mut sandbox_report =
            WebKitSandboxReport::unavailable("WebKit2GTK non disponibile in questo ambiente");

        let Some(data_dir) = extensions_dir.parent().map(|p| p.to_path_buf()) else {
            return false;
        };
        let workspace_path = data_dir.join("workspace.json");
        let mut workspace = WorkspaceStore::load_from_file(&workspace_path);
        if is_private_mode {
            workspace.create_profile("Sessione Privata (RAM)", true);
        }
        let active_prof_opt = workspace.active_profile();
        let initial_ws_id = active_prof_opt
            .map(|p| p.active_workspace_id.clone())
            .unwrap_or_default();
        let is_webapp = webapp_mode.is_some();
        let webapp_title = webapp_mode.as_ref().and_then(|(_, n)| n.clone());
        let persistent_count = workspace.persistent_profile_count();
        let startup_resolved: String = match &config.general.startup_behavior {
            StartupBehavior::RestoreSession => active_prof_opt
                .and_then(|p| p.visited_sites.first().map(|s| s.origin.clone()))
                .unwrap_or_else(|| target_url.to_string()),
            StartupBehavior::CustomUrl(ref u)
                if u.starts_with("http://")
                    || u.starts_with("https://")
                    || u.starts_with("panda://") =>
            {
                u.clone()
            }
            StartupBehavior::NewTab | StartupBehavior::CustomUrl(_) => target_url.to_string(),
        };
        let effective_target: &str = if is_webapp || has_explicit_url || is_private_mode {
            target_url
        } else if persistent_count == 0 {
            "panda://onboarding"
        } else if persistent_count > 1 && config.general.show_profile_picker_on_startup {
            "panda://welcome"
        } else {
            startup_resolved.as_str()
        };
        let is_chromeless = is_webapp
            || effective_target.starts_with("panda://welcome")
            || effective_target.starts_with("panda://onboarding");
        let initial_tab = MustTab::new(
            "tab-1",
            Self::tab_title_for_url(effective_target),
            effective_target,
            &initial_ws_id,
        );
        let permissions_map = active_prof_opt
            .filter(|p| !p.is_temporary)
            .map(|p| {
                PermissionInterceptor::load_disk_sync(
                    &data_dir
                        .join("profiles")
                        .join(&p.id)
                        .join("permissions.json"),
                )
            })
            .unwrap_or_default();
        let webapp_mgr = match (!is_private_mode)
            .then(Self::resolve_xdg_applications_dir)
            .flatten()
        {
            Some(apps_dir) => WebAppManager::with_desktop_dir(data_dir.join("webapps"), apps_dir),
            None => WebAppManager::new(data_dir.join("webapps")),
        };
        let mut must_engine = MustEngine::new();
        let custom_rules_path = data_dir.join("shield_rules.txt");
        if custom_rules_path.is_file() {
            if let Ok(bytes) = std::fs::read(&custom_rules_path) {
                let _ = must_engine.shield.load_custom_rulepack(&bytes);
            }
        }
        let translator_mgr = LocalTranslatorManager::new(data_dir.join("langpacks"));
        let initial_news = if config.general.news_enabled
            && !is_webapp
            && effective_target.starts_with("panda://newtab")
        {
            fetch_news_cached(
                &config.general.news_category,
                &config.general.news_language,
                60,
                false,
            )
        } else {
            Vec::new()
        };
        let ext_mgr = MustExtensionManager::new(extensions_dir);

        let action_token = Self::generate_session_token();
        let initial_is_temp =
            is_private_mode || active_prof_opt.map(|p| p.is_temporary).unwrap_or(false);
        let initial_prof_id = active_prof_opt.map(|p| p.id.clone()).unwrap_or_default();
        if let Some(ref mut webkit) = legacy_adapter {
            webkit.apply_security_profile(
                config.privacy.security_profile == WebSecurityProfile::Lockdown,
            );
            let prof_key = ilpanda_engine::MustMemoryGovernor::infer_profile_key(
                config.performance.max_active_tabs,
            );
            let budget = ilpanda_engine::MustMemoryGovernor::budget_for_profile(
                prof_key,
                config.performance.max_ram_mb_per_tab,
            );
            webkit.apply_memory_pressure_budget(
                budget.limit_mb,
                budget.conservative_threshold,
                budget.strict_threshold,
                budget.poll_interval_secs,
            );
            // CR-02: Create an ephemeral context in --private/temporary mode (fail-closed if unavailable),
            // or a per-profile isolated WebContext for persistent profiles.
            let ctx_opt = if initial_is_temp {
                let ep = webkit.create_ephemeral_context();
                if ep.is_none() && is_private_mode {
                    eprintln!("❌ Security Abort: ephemeral WebKit context unavailable for --private mode");
                    return false;
                }
                ep
            } else if !initial_prof_id.is_empty() && Self::is_safe_profile_dir_id(&initial_prof_id)
            {
                let prof_dir = data_dir.join("profiles").join(&initial_prof_id);
                let data_p = prof_dir.join("data");
                let cache_p = prof_dir.join("cache");
                let _ = std::fs::create_dir_all(&data_p);
                let _ = std::fs::create_dir_all(&cache_p);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ =
                        std::fs::set_permissions(&prof_dir, std::fs::Permissions::from_mode(0o700));
                    let _ =
                        std::fs::set_permissions(&data_p, std::fs::Permissions::from_mode(0o700));
                    let _ =
                        std::fs::set_permissions(&cache_p, std::fs::Permissions::from_mode(0o700));
                }
                webkit
                    .create_isolated_context(&data_p, &cache_p)
                    .or_else(|| webkit.default_context())
            } else {
                webkit.default_context()
            };
            if let Some(ctx) = ctx_opt {
                Self::set_shell_handle(|h| h.current_context = Some(ctx));
                let prof_key = ilpanda_engine::MustMemoryGovernor::infer_profile_key(
                    config.performance.max_active_tabs,
                );
                let budget = ilpanda_engine::MustMemoryGovernor::budget_for_profile(
                    prof_key,
                    config.performance.max_ram_mb_per_tab,
                );
                webkit.apply_context_memory_pressure_budget(
                    ctx,
                    budget.limit_mb,
                    budget.conservative_threshold,
                    budget.strict_threshold,
                    budget.poll_interval_secs,
                );
                webkit.set_cookie_accept_policy(ctx, config.privacy.block_third_party_cookies);
                let search_host = if config.privacy.zero_telemetry {
                    None
                } else {
                    url::Url::parse(&config.search.default_engine.search_url(""))
                        .ok()
                        .and_then(|u| u.host_str().map(str::to_string))
                };
                sandbox_report =
                    webkit.configure_context_and_verify_sandbox(ctx, 0, search_host.as_deref());
            }
        }

        Self::set_shell_handle(|h| h.webapp_mode = is_webapp);

        {
            let mut s = lock_session();
            *s = Some(BrowserSession {
                config: config.clone(),
                config_path,
                data_dir: data_dir.clone(),
                workspace,
                workspace_path,
                ext_mgr,
                webapp_mgr,
                translator_mgr,
                news_items: initial_news,
                webapp_mode: is_webapp,
                webapp_title: webapp_title.clone(),
                must_engine,
                downloads: DownloadManager::with_journal(data_dir.join("downloads_journal.json")),
                permissions_map,
                vault_key: None,
                vault_salt: [0u8; 16],
                vault_iters: PBKDF2_DEFAULT_ITERATIONS,
                vault_entries: Vec::new(),
                vault_error: None,
                last_loaded_url: String::new(),
                tabs: vec![initial_tab],
                closed_tabs: Vec::new(),
                active_tab_idx: 0,
                active_space: initial_ws_id,
                tab_counter: 1,
                history: vec![effective_target.to_string()],
                history_idx: 0,
                last_injected_origin: String::new(),
                last_ext_count: 0,
                tab_webviews: HashMap::new(),
                injected_tab_cache: HashMap::new(),
                compiled_filter_hash: 0,
                filter_applied_views: HashSet::new(),
                ctx_guards: HashMap::new(),
                session_unlocked_ctx_origins: HashSet::new(),
                pending_ctx_origin: None,
                wallpapers: WallpaperManager::new(data_dir.join("wallpapers")),
                discord_rpc: DiscordRpcClient::new(),
                current_profile_context_id: if initial_is_temp {
                    String::new()
                } else {
                    initial_prof_id.clone()
                },
                is_fullscreen: false,
                gtk,
                webkit: legacy_adapter.clone(),
                sandbox_report,
                lfr_tracker: LfrTracker::new(),
                site_memory: SiteMemory::default(),
                gio: gio_syms,
                action_token,
                last_vault_activity: Instant::now(),
                is_private: is_private_mode,
                live_site_color: None,
                pending_update_version: None,
                pending_update_url: None,
                pending_update_release: None,
            });
        }

        // Apply initial Must CSS theme
        let site_color = AdaptiveChromaticEngine::extract_site_color_from_url(effective_target);
        let palette =
            AdaptiveChromaticEngine::resolve_theme(&config.appearance.theme_mode, site_color);
        let css = palette.generate_gtk_css_with_options(
            config.appearance.viewport_border_radius_px,
            config.appearance.liquid_glass_enabled,
        );

        let provider = (gtk.gtk_css_provider_new)();
        let screen = (gtk.gdk_screen_get_default)();
        if !provider.is_null() && !screen.is_null() {
            Self::set_shell_handle(|h| h.css_provider = provider);
            if let Ok(mut last_css) = LAST_GTK_CSS.lock() {
                *last_css = css.clone();
            }
            if let Ok(c_css) = CString::new(css) {
                (gtk.gtk_css_provider_load_from_data)(
                    provider,
                    c_css.as_ptr(),
                    -1,
                    ptr::null_mut(),
                );
            }
            (gtk.gtk_style_context_add_provider_for_screen)(screen, provider, 600);
        }

        // Main Window
        let window = (gtk.gtk_window_new)(0);
        if window.is_null() {
            return false;
        }
        Self::set_shell_handle(|h| h.window = window);

        let c_title = safe_cstr(title);
        (gtk.gtk_window_set_title)(window, c_title.as_ptr());
        (gtk.gtk_window_set_default_size)(window, 1340, 860);
        let c_id = safe_cstr(APP_ID);
        (gtk.gtk_window_set_wmclass)(
            window,
            c_id.as_ptr(),
            b"IlPanda\0".as_ptr() as *const c_char,
        );
        (gtk.gtk_window_set_decorated)(window, 1);

        // Minimal Windows 11-inspired CSD GtkHeaderBar with native drag/resize & dynamic title
        let hb = (gtk.gtk_header_bar_new)();
        if !hb.is_null() {
            (gtk.gtk_header_bar_set_show_close_button)(hb, 0);
            let hb_ctx = (gtk.gtk_widget_get_style_context)(hb);
            if !hb_ctx.is_null() {
                (gtk.gtk_style_context_add_class)(
                    hb_ctx,
                    b"must-titlebar\0".as_ptr() as *const c_char,
                );
            }
            let title_lbl = (gtk.gtk_label_new)(c_title.as_ptr());
            let tl_ctx = (gtk.gtk_widget_get_style_context)(title_lbl);
            if !tl_ctx.is_null() {
                (gtk.gtk_style_context_add_class)(
                    tl_ctx,
                    b"must-titlebar-lbl\0".as_ptr() as *const c_char,
                );
            }
            Self::set_shell_handle(|h| h.titlebar_lbl = title_lbl);
            (gtk.gtk_header_bar_set_custom_title)(hb, title_lbl);

            let btn_close =
                (gtk.gtk_button_new_with_label)(b"\xC3\x97\0".as_ptr() as *const c_char);
            let bc_ctx = (gtk.gtk_widget_get_style_context)(btn_close);
            if !bc_ctx.is_null() {
                (gtk.gtk_style_context_add_class)(
                    bc_ctx,
                    b"must-win-btn\0".as_ptr() as *const c_char,
                );
                (gtk.gtk_style_context_add_class)(
                    bc_ctx,
                    b"must-win-close\0".as_ptr() as *const c_char,
                );
            }
            let btn_max =
                (gtk.gtk_button_new_with_label)(b"\xE2\x96\xA1\0".as_ptr() as *const c_char);
            let bm_ctx = (gtk.gtk_widget_get_style_context)(btn_max);
            if !bm_ctx.is_null() {
                (gtk.gtk_style_context_add_class)(
                    bm_ctx,
                    b"must-win-btn\0".as_ptr() as *const c_char,
                );
            }
            let btn_min =
                (gtk.gtk_button_new_with_label)(b"\xE2\x80\x94\0".as_ptr() as *const c_char);
            let bi_ctx = (gtk.gtk_widget_get_style_context)(btn_min);
            if !bi_ctx.is_null() {
                (gtk.gtk_style_context_add_class)(
                    bi_ctx,
                    b"must-win-btn\0".as_ptr() as *const c_char,
                );
            }
            (gtk.gtk_header_bar_pack_end)(hb, btn_close);
            (gtk.gtk_header_bar_pack_end)(hb, btn_max);
            (gtk.gtk_header_bar_pack_end)(hb, btn_min);
            (gtk.g_signal_connect_data)(
                btn_min,
                b"clicked\0".as_ptr() as *const c_char,
                Self::on_win_minimize_clicked,
                ptr::null_mut(),
                ptr::null_mut(),
                0,
            );
            (gtk.g_signal_connect_data)(
                btn_max,
                b"clicked\0".as_ptr() as *const c_char,
                Self::on_win_maximize_clicked,
                ptr::null_mut(),
                ptr::null_mut(),
                0,
            );
            (gtk.g_signal_connect_data)(
                btn_close,
                b"clicked\0".as_ptr() as *const c_char,
                Self::on_win_close_clicked,
                ptr::null_mut(),
                ptr::null_mut(),
                0,
            );
            (gtk.gtk_window_set_titlebar)(window, hb);
        }

        let win_ctx = (gtk.gtk_widget_get_style_context)(window);
        if !win_ctx.is_null() {
            (gtk.gtk_style_context_add_class)(win_ctx, b"must-window\0".as_ptr() as *const c_char);
        }
        (gtk.g_signal_connect_data)(
            window,
            b"destroy\0".as_ptr() as *const c_char,
            Self::on_window_destroy,
            ptr::null_mut(),
            ptr::null_mut(),
            0,
        );
        (gtk.gtk_drag_dest_set)(window, 7, ptr::null(), 0, 2);
        (gtk.gtk_drag_dest_add_uri_targets)(window);
        (gtk.gtk_drag_dest_add_text_targets)(window);
        (gtk.g_signal_connect_data)(
            window,
            b"drag-data-received\0".as_ptr() as *const c_char,
            std::mem::transmute::<
                unsafe extern "C" fn(
                    *mut c_void,
                    *mut c_void,
                    c_int,
                    c_int,
                    *mut c_void,
                    c_uint,
                    u32,
                    *mut c_void,
                ),
                unsafe extern "C" fn(*mut c_void, *mut c_void),
            >(Self::on_drag_data_received),
            ptr::null_mut(),
            ptr::null_mut(),
            0,
        );
        (gtk.g_signal_connect_data)(
            window,
            b"key-press-event\0".as_ptr() as *const c_char,
            std::mem::transmute::<
                unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void) -> c_int,
                unsafe extern "C" fn(*mut c_void, *mut c_void),
            >(Self::on_window_key_press),
            ptr::null_mut(),
            ptr::null_mut(),
            0,
        );
        (gtk.g_signal_connect_data)(
            window,
            b"button-press-event\0".as_ptr() as *const c_char,
            std::mem::transmute::<
                unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void) -> c_int,
                unsafe extern "C" fn(*mut c_void, *mut c_void),
            >(Self::on_mouse_button_press),
            ptr::null_mut(),
            ptr::null_mut(),
            0,
        );
        (gtk.g_signal_connect_data)(
            window,
            b"focus-out-event\0".as_ptr() as *const c_char,
            std::mem::transmute::<
                unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void) -> c_int,
                unsafe extern "C" fn(*mut c_void, *mut c_void),
            >(Self::on_window_focus_out),
            ptr::null_mut(),
            ptr::null_mut(),
            0,
        );
        Self::setup_mpris2(gio_syms);

        // =====================================================================
        // ROOT CHROME: Auto-Hiding Revealer (Horizontal Tab Bar + Top Toolbar) + Overlay
        // =====================================================================
        let root_vbox = (gtk.gtk_box_new)(1, 0);

        let top_chrome_revealer = (gtk.gtk_revealer_new)();
        Self::set_shell_handle(|h| h.top_chrome_revealer = top_chrome_revealer);
        (gtk.gtk_revealer_set_transition_type)(top_chrome_revealer, 5); // SLIDE_DOWN
        (gtk.gtk_revealer_set_transition_duration)(top_chrome_revealer, 180);
        (gtk.gtk_revealer_set_reveal_child)(top_chrome_revealer, 1);

        let top_chrome_vbox = (gtk.gtk_box_new)(1, 0);

        let top_tabbar = (gtk.gtk_box_new)(0, 4);
        Self::set_shell_handle(|h| h.tab_bar = top_tabbar);
        let ttb_ctx = (gtk.gtk_widget_get_style_context)(top_tabbar);
        if !ttb_ctx.is_null() {
            (gtk.gtk_style_context_add_class)(
                ttb_ctx,
                b"must-top-tabbar\0".as_ptr() as *const c_char,
            );
        }
        (gtk.gtk_box_pack_start)(top_chrome_vbox, top_tabbar, 0, 0, 0);

        let topbar = (gtk.gtk_box_new)(0, 4);
        Self::set_shell_handle(|h| h.topbar = topbar);
        let tb_ctx = (gtk.gtk_widget_get_style_context)(topbar);
        if !tb_ctx.is_null() {
            (gtk.gtk_style_context_add_class)(tb_ctx, b"must-topbar\0".as_ptr() as *const c_char);
        }

        let btn_pin =
            Self::make_sym_btn(&gtk, "view-pin-symbolic", "Blocca o sblocca barra laterale");
        Self::set_shell_handle(|h| h.pin_btn = btn_pin);
        let btn_back = Self::make_sym_btn(&gtk, "go-previous-symbolic", "Indietro");
        let btn_forward = Self::make_sym_btn(&gtk, "go-next-symbolic", "Avanti");
        let btn_reload = Self::make_sym_btn(&gtk, "view-refresh-symbolic", "Ricarica");
        let btn_home = Self::make_sym_btn(&gtk, "go-home-symbolic", "Pagina iniziale");
        let btn_star =
            Self::make_sym_btn(&gtk, "bookmark-new-symbolic", "Salva pagina nei segnalibri");

        for btn in [btn_back, btn_forward, btn_reload, btn_home, btn_star] {
            (gtk.gtk_box_pack_start)(topbar, btn, 0, 0, 0);
        }

        let url_bar_box = (gtk.gtk_box_new)(0, 2);
        let ub_ctx = (gtk.gtk_widget_get_style_context)(url_bar_box);
        if !ub_ctx.is_null() {
            (gtk.gtk_style_context_add_class)(
                ub_ctx,
                b"must-url-container\0".as_ptr() as *const c_char,
            );
        }

        let btn_perms = Self::make_sym_btn(
            &gtk,
            "channel-secure-symbolic",
            "Informazioni sito e permessi",
        );
        Self::set_shell_handle(|h| h.lock_btn = btn_perms);
        let bp_ctx = (gtk.gtk_widget_get_style_context)(btn_perms);
        if !bp_ctx.is_null() {
            (gtk.gtk_style_context_remove_class)(
                bp_ctx,
                b"must-icon-btn\0".as_ptr() as *const c_char,
            );
            (gtk.gtk_style_context_add_class)(
                bp_ctx,
                b"must-url-lock-btn\0".as_ptr() as *const c_char,
            );
        }

        let url_entry = (gtk.gtk_entry_new)();
        if let Ok(c_u) = CString::new(effective_target) {
            (gtk.gtk_entry_set_text)(url_entry, c_u.as_ptr());
        }
        (gtk.gtk_entry_set_placeholder_text)(
            url_entry,
            b"Cerca o inserisci un indirizzo web...\0".as_ptr() as *const c_char,
        );
        let entry_ctx = (gtk.gtk_widget_get_style_context)(url_entry);
        if !entry_ctx.is_null() {
            (gtk.gtk_style_context_add_class)(
                entry_ctx,
                b"must-url-entry\0".as_ptr() as *const c_char,
            );
        }
        Self::set_shell_handle(|h| h.entry = url_entry);

        let btn_reader = Self::make_sym_btn(&gtk, "view-paged-symbolic", "Modalità lettura (F9)");
        let brd_ctx = (gtk.gtk_widget_get_style_context)(btn_reader);
        if !brd_ctx.is_null() {
            (gtk.gtk_style_context_remove_class)(
                brd_ctx,
                b"must-icon-btn\0".as_ptr() as *const c_char,
            );
            (gtk.gtk_style_context_add_class)(
                brd_ctx,
                b"must-url-action-btn\0".as_ptr() as *const c_char,
            );
        }
        Self::set_shell_handle(|h| h.reader_btn = btn_reader);

        let btn_translate =
            Self::make_sym_btn(&gtk, "accessories-dictionary-symbolic", "Traduci pagina");
        let btx_ctx = (gtk.gtk_widget_get_style_context)(btn_translate);
        if !btx_ctx.is_null() {
            (gtk.gtk_style_context_remove_class)(
                btx_ctx,
                b"must-icon-btn\0".as_ptr() as *const c_char,
            );
            (gtk.gtk_style_context_add_class)(
                btx_ctx,
                b"must-url-action-btn\0".as_ptr() as *const c_char,
            );
        }
        Self::set_shell_handle(|h| h.translate_btn = btn_translate);

        let btn_webapp_install =
            Self::make_sym_btn(&gtk, "window-new-symbolic", "Installa come WebApp");
        let bwa_ctx = (gtk.gtk_widget_get_style_context)(btn_webapp_install);
        if !bwa_ctx.is_null() {
            (gtk.gtk_style_context_remove_class)(
                bwa_ctx,
                b"must-icon-btn\0".as_ptr() as *const c_char,
            );
            (gtk.gtk_style_context_add_class)(
                bwa_ctx,
                b"must-url-action-btn\0".as_ptr() as *const c_char,
            );
        }
        Self::set_shell_handle(|h| h.webapp_install_btn = btn_webapp_install);

        (gtk.gtk_box_pack_start)(url_bar_box, btn_perms, 0, 0, 0);
        (gtk.gtk_box_pack_start)(url_bar_box, url_entry, 1, 1, 0);
        (gtk.gtk_box_pack_end)(url_bar_box, btn_webapp_install, 0, 0, 0);
        (gtk.gtk_box_pack_end)(url_bar_box, btn_translate, 0, 0, 0);
        (gtk.gtk_box_pack_end)(url_bar_box, btn_reader, 0, 0, 0);
        (gtk.gtk_box_pack_start)(topbar, url_bar_box, 1, 1, 8);

        let btn_shield = Self::make_sym_btn(&gtk, "security-high-symbolic", "AdBlock");
        let btn_downloads =
            Self::make_sym_btn(&gtk, "folder-download-symbolic", "Download (Ctrl+J)");
        let btn_exts = Self::make_sym_btn(&gtk, "application-x-addon-symbolic", "Estensioni");
        let (btn_profile_top, lbl_profile_top) = Self::make_icon_label_btn_with_lbl(
            &gtk,
            "avatar-default-symbolic",
            "Profilo",
            "must-icon-btn",
            "Profili",
        );
        Self::set_shell_handle(|h| h.profile_top_btn = btn_profile_top);
        Self::set_shell_handle(|h| h.profile_top_lbl = lbl_profile_top);
        let btn_menu = Self::make_sym_btn(&gtk, "open-menu-symbolic", "Menu");

        for btn in [
            btn_shield,
            btn_downloads,
            btn_exts,
            btn_profile_top,
            btn_menu,
        ] {
            (gtk.gtk_box_pack_start)(topbar, btn, 0, 0, 0);
        }
        (gtk.gtk_box_pack_start)(top_chrome_vbox, topbar, 0, 0, 0);
        (gtk.gtk_container_add)(top_chrome_revealer, top_chrome_vbox);
        (gtk.gtk_box_pack_start)(root_vbox, top_chrome_revealer, 0, 0, 0);

        // Non-blocking native GTK banner for Smart ContextMenu Unblocker (v1.1.3 §2)
        let ctx_banner = (gtk.gtk_box_new)(0, 8);
        let ctx_b_ctx = (gtk.gtk_widget_get_style_context)(ctx_banner);
        if !ctx_b_ctx.is_null() {
            (gtk.gtk_style_context_add_class)(
                ctx_b_ctx,
                b"must-topbar\0".as_ptr() as *const c_char,
            );
        }
        let ctx_lbl = (gtk.gtk_label_new)(
            b"Questo sito ha disabilitato il tasto destro.\0".as_ptr() as *const c_char,
        );
        (gtk.gtk_label_set_xalign)(ctx_lbl, 0.0);
        let btn_ctx_sess = (gtk.gtk_button_new_with_label)(
            b"Sblocca (questa sessione)\0".as_ptr() as *const c_char
        );
        let btn_ctx_always =
            (gtk.gtk_button_new_with_label)(b"Sblocca sempre\0".as_ptr() as *const c_char);
        let btn_ctx_ign = (gtk.gtk_button_new_with_label)(b"Ignora\0".as_ptr() as *const c_char);
        (gtk.gtk_box_pack_start)(ctx_banner, ctx_lbl, 1, 1, 8);
        (gtk.gtk_box_pack_end)(ctx_banner, btn_ctx_ign, 0, 0, 4);
        (gtk.gtk_box_pack_end)(ctx_banner, btn_ctx_always, 0, 0, 4);
        (gtk.gtk_box_pack_end)(ctx_banner, btn_ctx_sess, 0, 0, 4);
        (gtk.gtk_box_pack_start)(root_vbox, ctx_banner, 0, 0, 0);
        (gtk.g_signal_connect_data)(
            btn_ctx_sess,
            b"clicked\0".as_ptr() as *const c_char,
            Self::on_ctx_unlock_session_clicked,
            ptr::null_mut(),
            ptr::null_mut(),
            0,
        );
        (gtk.g_signal_connect_data)(
            btn_ctx_always,
            b"clicked\0".as_ptr() as *const c_char,
            Self::on_ctx_unlock_always_clicked,
            ptr::null_mut(),
            ptr::null_mut(),
            0,
        );
        (gtk.g_signal_connect_data)(
            btn_ctx_ign,
            b"clicked\0".as_ptr() as *const c_char,
            Self::on_ctx_ignore_clicked,
            ptr::null_mut(),
            ptr::null_mut(),
            0,
        );
        Self::set_shell_handle(|h| {
            h.ctx_banner = ctx_banner;
            h.ctx_banner_lbl = ctx_lbl;
        });

        // Non-blocking Liquid Glass Update Banner (GitHub Releases)
        let update_banner = (gtk.gtk_box_new)(0, 8);
        let upd_b_ctx = (gtk.gtk_widget_get_style_context)(update_banner);
        if !upd_b_ctx.is_null() {
            (gtk.gtk_style_context_add_class)(
                upd_b_ctx,
                b"must-update-banner\0".as_ptr() as *const c_char,
            );
        }
        let upd_lbl = (gtk.gtk_label_new)(
            b"Nuova versione di IlPanda disponibile su GitHub.\0".as_ptr() as *const c_char,
        );
        (gtk.gtk_label_set_xalign)(upd_lbl, 0.0);
        let btn_upd_now =
            (gtk.gtk_button_new_with_label)(b"Aggiorna ora\0".as_ptr() as *const c_char);
        let btn_upd_later =
            (gtk.gtk_button_new_with_label)(b"Pi\xC3\xB9 tardi\0".as_ptr() as *const c_char);
        let btn_upd_skip =
            (gtk.gtk_button_new_with_label)(b"Ignora versione\0".as_ptr() as *const c_char);
        (gtk.gtk_box_pack_start)(update_banner, upd_lbl, 1, 1, 8);
        (gtk.gtk_box_pack_end)(update_banner, btn_upd_skip, 0, 0, 4);
        (gtk.gtk_box_pack_end)(update_banner, btn_upd_later, 0, 0, 4);
        (gtk.gtk_box_pack_end)(update_banner, btn_upd_now, 0, 0, 4);
        (gtk.gtk_box_pack_start)(root_vbox, update_banner, 0, 0, 0);
        (gtk.g_signal_connect_data)(
            btn_upd_now,
            b"clicked\0".as_ptr() as *const c_char,
            Self::on_update_now_clicked,
            ptr::null_mut(),
            ptr::null_mut(),
            0,
        );
        (gtk.g_signal_connect_data)(
            btn_upd_later,
            b"clicked\0".as_ptr() as *const c_char,
            Self::on_update_later_clicked,
            ptr::null_mut(),
            ptr::null_mut(),
            0,
        );
        (gtk.g_signal_connect_data)(
            btn_upd_skip,
            b"clicked\0".as_ptr() as *const c_char,
            Self::on_update_skip_clicked,
            ptr::null_mut(),
            ptr::null_mut(),
            0,
        );
        Self::set_shell_handle(|h| {
            h.update_banner = update_banner;
            h.update_banner_lbl = upd_lbl;
            h.update_banner_btn_now = btn_upd_now;
        });

        (gtk.g_signal_connect_data)(
            btn_pin,
            b"clicked\0".as_ptr() as *const c_char,
            Self::on_sidebar_pin_clicked,
            ptr::null_mut(),
            ptr::null_mut(),
            0,
        );
        (gtk.g_signal_connect_data)(
            btn_back,
            b"clicked\0".as_ptr() as *const c_char,
            Self::on_back_clicked,
            ptr::null_mut(),
            ptr::null_mut(),
            0,
        );
        (gtk.g_signal_connect_data)(
            btn_forward,
            b"clicked\0".as_ptr() as *const c_char,
            Self::on_forward_clicked,
            ptr::null_mut(),
            ptr::null_mut(),
            0,
        );
        (gtk.g_signal_connect_data)(
            btn_reload,
            b"clicked\0".as_ptr() as *const c_char,
            Self::on_reload_clicked,
            ptr::null_mut(),
            ptr::null_mut(),
            0,
        );
        (gtk.g_signal_connect_data)(
            btn_home,
            b"clicked\0".as_ptr() as *const c_char,
            Self::on_home_clicked,
            ptr::null_mut(),
            ptr::null_mut(),
            0,
        );
        (gtk.g_signal_connect_data)(
            btn_star,
            b"clicked\0".as_ptr() as *const c_char,
            Self::on_bookmark_current_page_clicked,
            ptr::null_mut(),
            ptr::null_mut(),
            0,
        );
        Self::set_shell_handle(|h| h.shield_btn = btn_shield);
        (gtk.g_signal_connect_data)(
            btn_shield,
            b"clicked\0".as_ptr() as *const c_char,
            Self::on_shield_clicked,
            ptr::null_mut(),
            ptr::null_mut(),
            0,
        );
        (gtk.g_signal_connect_data)(
            btn_downloads,
            b"clicked\0".as_ptr() as *const c_char,
            Self::on_downloads_clicked,
            ptr::null_mut(),
            ptr::null_mut(),
            0,
        );
        (gtk.g_signal_connect_data)(
            btn_exts,
            b"clicked\0".as_ptr() as *const c_char,
            Self::on_extensions_clicked,
            ptr::null_mut(),
            ptr::null_mut(),
            0,
        );
        (gtk.g_signal_connect_data)(
            btn_perms,
            b"clicked\0".as_ptr() as *const c_char,
            Self::on_site_info_clicked,
            ptr::null_mut(),
            ptr::null_mut(),
            0,
        );
        (gtk.g_signal_connect_data)(
            btn_reader,
            b"clicked\0".as_ptr() as *const c_char,
            Self::on_reader_mode_clicked,
            ptr::null_mut(),
            ptr::null_mut(),
            0,
        );
        (gtk.g_signal_connect_data)(
            btn_translate,
            b"clicked\0".as_ptr() as *const c_char,
            Self::on_translate_page_clicked,
            ptr::null_mut(),
            ptr::null_mut(),
            0,
        );
        (gtk.g_signal_connect_data)(
            btn_webapp_install,
            b"clicked\0".as_ptr() as *const c_char,
            Self::on_webapp_install_clicked,
            ptr::null_mut(),
            ptr::null_mut(),
            0,
        );
        (gtk.g_signal_connect_data)(
            btn_profile_top,
            b"clicked\0".as_ptr() as *const c_char,
            Self::on_profiles_clicked,
            ptr::null_mut(),
            ptr::null_mut(),
            0,
        );
        (gtk.g_signal_connect_data)(
            btn_menu,
            b"clicked\0".as_ptr() as *const c_char,
            Self::on_menu_btn_clicked,
            ptr::null_mut(),
            ptr::null_mut(),
            0,
        );
        (gtk.g_signal_connect_data)(
            url_entry,
            b"activate\0".as_ptr() as *const c_char,
            Self::on_entry_activate,
            ptr::null_mut(),
            ptr::null_mut(),
            0,
        );
        (gtk.g_signal_connect_data)(
            url_entry,
            b"focus-in-event\0".as_ptr() as *const c_char,
            std::mem::transmute::<
                unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void) -> c_int,
                unsafe extern "C" fn(*mut c_void, *mut c_void),
            >(Self::on_entry_focus_in),
            ptr::null_mut(),
            ptr::null_mut(),
            0,
        );
        (gtk.g_signal_connect_data)(
            url_entry,
            b"focus-out-event\0".as_ptr() as *const c_char,
            std::mem::transmute::<
                unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void) -> c_int,
                unsafe extern "C" fn(*mut c_void, *mut c_void),
            >(Self::on_entry_focus_out),
            ptr::null_mut(),
            ptr::null_mut(),
            0,
        );

        let is_right = config.appearance.sidebar_position == SidebarPosition::Right;
        let overlay = (gtk.gtk_overlay_new)();
        Self::set_shell_handle(|h| h.overlay = overlay);

        // Base layer: dock_revealer (resizes viewport cleanly when Pinned) + WebView frame
        let main_hbox = (gtk.gtk_box_new)(0, 0);
        Self::set_shell_handle(|h| h.main_hbox = main_hbox);

        let dock_revealer = (gtk.gtk_revealer_new)();
        Self::set_shell_handle(|h| h.dock_revealer = dock_revealer);
        // Zero-duration NONE transition avoids right-edge GL surface resize artifacts when pinning/unpinning
        (gtk.gtk_revealer_set_transition_type)(dock_revealer, 0);
        (gtk.gtk_revealer_set_transition_duration)(dock_revealer, 0);
        (gtk.gtk_revealer_set_reveal_child)(dock_revealer, 0);
        let dock_spacer = (gtk.gtk_box_new)(1, 0);
        (gtk.gtk_widget_set_size_request)(dock_spacer, 248, -1);
        (gtk.gtk_container_add)(dock_revealer, dock_spacer);

        let card_box = (gtk.gtk_box_new)(1, 0);
        Self::set_shell_handle(|h| h.card_box = card_box);
        let card_ctx = (gtk.gtk_widget_get_style_context)(card_box);
        if !card_ctx.is_null() {
            (gtk.gtk_style_context_add_class)(
                card_ctx,
                b"must-viewport-frame\0".as_ptr() as *const c_char,
            );
        }

        if let Some(ref webkit) = legacy_adapter {
            // CR-02: Bind initial WebView to the isolated/ephemeral context stored in current_context
            let wv_opt = Self::shell_handles()
                .current_context
                .and_then(|ctx| webkit.create_web_view_with_context(ctx))
                .or_else(|| {
                    if is_private_mode {
                        None
                    } else {
                        webkit.create_web_view_default()
                    }
                });
            if let Some(webview) = wv_opt {
                Self::set_shell_handle(|h| h.webview = Some(webview));
                {
                    let mut guard = lock_session();
                    if let Some(s) = guard.as_mut() {
                        s.tab_webviews.insert("tab-1".to_string(), webview);
                    }
                }
                Self::configure_webview(gtk, webkit, webview, &config);
                Self::mount_viewport_widget(gtk, card_box, ptr::null_mut(), webview.as_raw());
            } else if is_private_mode {
                eprintln!("❌ Security Abort: cannot create isolated WebView for --private mode");
                return false;
            }
        } else {
            let scrolled = (gtk.gtk_scrolled_window_new)(ptr::null_mut(), ptr::null_mut());
            let text_view = (gtk.gtk_text_view_new)();
            (gtk.gtk_text_view_set_editable)(text_view, 0);
            (gtk.gtk_text_view_set_wrap_mode)(text_view, 2);
            let buffer = (gtk.gtk_text_view_get_buffer)(text_view);
            Self::set_shell_handle(|h| h.text_buffer = buffer);
            (gtk.gtk_container_add)(scrolled, text_view);
            Self::mount_viewport_widget(gtk, card_box, ptr::null_mut(), scrolled);
        }

        if is_right {
            (gtk.gtk_box_pack_start)(main_hbox, card_box, 1, 1, 0);
            (gtk.gtk_box_pack_start)(main_hbox, dock_revealer, 0, 0, 0);
        } else {
            (gtk.gtk_box_pack_start)(main_hbox, dock_revealer, 0, 0, 0);
            (gtk.gtk_box_pack_start)(main_hbox, card_box, 1, 1, 0);
        }
        (gtk.gtk_container_add)(overlay, main_hbox);

        // =====================================================================
        // OVERLAY LAYER: Edge Hover Sensor + Animated GtkRevealer Sidebar (248px)
        // =====================================================================
        let hover_event_box = (gtk.gtk_event_box_new)();
        Self::set_shell_handle(|h| h.hover_box = hover_event_box);
        (gtk.gtk_widget_set_halign)(hover_event_box, if is_right { 2 } else { 1 }); // GTK_ALIGN_END / START
        (gtk.gtk_widget_set_valign)(hover_event_box, 0); // GTK_ALIGN_FILL
        (gtk.gtk_widget_add_events)(hover_event_box, 0x3000); // GDK_ENTER_NOTIFY_MASK | GDK_LEAVE_NOTIFY_MASK

        let hover_hbox = (gtk.gtk_box_new)(0, 0);
        Self::set_shell_handle(|h| h.hover_hbox = hover_hbox);

        // Thin 2px invisible edge trigger strip (zero visible pixel bar, hidden when sidebar opens)
        let edge_sensor = (gtk.gtk_box_new)(1, 0);
        Self::set_shell_handle(|h| h.edge_sensor = edge_sensor);
        (gtk.gtk_widget_set_size_request)(edge_sensor, 2, -1);
        let es_ctx = (gtk.gtk_widget_get_style_context)(edge_sensor);
        if !es_ctx.is_null() {
            (gtk.gtk_style_context_add_class)(
                es_ctx,
                b"must-edge-sensor\0".as_ptr() as *const c_char,
            );
        }

        let revealer = (gtk.gtk_revealer_new)();
        Self::set_shell_handle(|h| h.revealer = revealer);
        (gtk.gtk_revealer_set_transition_type)(revealer, if is_right { 3 } else { 2 });
        (gtk.gtk_revealer_set_transition_duration)(revealer, 140);
        (gtk.gtk_revealer_set_reveal_child)(revealer, 0);

        let sidebar = (gtk.gtk_box_new)(1, 4);
        (gtk.gtk_widget_set_size_request)(sidebar, 248, -1);
        let sb_ctx = (gtk.gtk_widget_get_style_context)(sidebar);
        if !sb_ctx.is_null() {
            (gtk.gtk_style_context_add_class)(sb_ctx, b"must-sidebar\0".as_ptr() as *const c_char);
        }

        // Scrollable Sidebar Body: Tabs + Workspaces + Folders & Bookmarks
        let side_scroll = (gtk.gtk_scrolled_window_new)(ptr::null_mut(), ptr::null_mut());
        let side_body = (gtk.gtk_box_new)(1, 4);

        // A) Sidebar header row: "+ Nuova scheda Ctrl+T" + Lock/Pin button moved inside sidebar
        let side_hdr_row = (gtk.gtk_box_new)(0, 4);
        let btn_new_tab = Self::make_icon_label_btn(
            &gtk,
            "tab-new-symbolic",
            "Nuova scheda   Ctrl+T",
            "must-new-tab-btn",
            "Apri nuova scheda nella sezione corrente",
        );
        (gtk.gtk_box_pack_start)(side_hdr_row, btn_new_tab, 1, 1, 0);
        (gtk.gtk_box_pack_end)(side_hdr_row, btn_pin, 0, 0, 0);
        (gtk.gtk_box_pack_start)(side_body, side_hdr_row, 0, 0, 0);
        (gtk.g_signal_connect_data)(
            btn_new_tab,
            b"clicked\0".as_ptr() as *const c_char,
            Self::on_new_tab_clicked,
            ptr::null_mut(),
            ptr::null_mut(),
            0,
        );

        let tabs_box = (gtk.gtk_box_new)(1, 3);
        Self::set_shell_handle(|h| h.tabs_container = tabs_box);
        (gtk.gtk_box_pack_start)(side_body, tabs_box, 0, 0, 2);

        let sep_ws = (gtk.gtk_separator_new)(0);
        (gtk.gtk_box_pack_start)(side_body, sep_ws, 0, 0, 3);

        // B) Spazi Header + List
        let ws_hdr = (gtk.gtk_box_new)(0, 4);
        let wh_ctx = (gtk.gtk_widget_get_style_context)(ws_hdr);
        if !wh_ctx.is_null() {
            (gtk.gtk_style_context_add_class)(
                wh_ctx,
                b"must-section-header\0".as_ptr() as *const c_char,
            );
        }
        let ws_lbl = (gtk.gtk_label_new)(b"SPAZI\0".as_ptr() as *const c_char);
        (gtk.gtk_label_set_xalign)(ws_lbl, 0.0);
        let wl_ctx = (gtk.gtk_widget_get_style_context)(ws_lbl);
        if !wl_ctx.is_null() {
            (gtk.gtk_style_context_add_class)(
                wl_ctx,
                b"must-section-label\0".as_ptr() as *const c_char,
            );
        }
        let btn_add_ws = Self::make_section_icon_btn(&gtk, "list-add-symbolic", "Nuovo spazio");
        (gtk.gtk_box_pack_start)(ws_hdr, ws_lbl, 1, 1, 0);
        (gtk.gtk_box_pack_end)(ws_hdr, btn_add_ws, 0, 0, 0);
        (gtk.gtk_box_pack_start)(side_body, ws_hdr, 0, 0, 0);
        (gtk.g_signal_connect_data)(
            btn_add_ws,
            b"clicked\0".as_ptr() as *const c_char,
            Self::on_create_workspace_clicked,
            ptr::null_mut(),
            ptr::null_mut(),
            0,
        );

        let workspaces_box = (gtk.gtk_box_new)(1, 2);
        Self::set_shell_handle(|h| h.workspaces_box = workspaces_box);
        (gtk.gtk_box_pack_start)(side_body, workspaces_box, 0, 0, 2);

        let sep_bm = (gtk.gtk_separator_new)(0);
        (gtk.gtk_box_pack_start)(side_body, sep_bm, 0, 0, 3);

        // C) Segnalibri Header + Tree
        let bm_hdr = (gtk.gtk_box_new)(0, 2);
        let bh_ctx = (gtk.gtk_widget_get_style_context)(bm_hdr);
        if !bh_ctx.is_null() {
            (gtk.gtk_style_context_add_class)(
                bh_ctx,
                b"must-section-header\0".as_ptr() as *const c_char,
            );
        }
        let bm_lbl = (gtk.gtk_label_new)(b"SEGNALIBRI\0".as_ptr() as *const c_char);
        (gtk.gtk_label_set_xalign)(bm_lbl, 0.0);
        let bl_ctx = (gtk.gtk_widget_get_style_context)(bm_lbl);
        if !bl_ctx.is_null() {
            (gtk.gtk_style_context_add_class)(
                bl_ctx,
                b"must-section-label\0".as_ptr() as *const c_char,
            );
        }
        let btn_add_folder =
            Self::make_section_icon_btn(&gtk, "folder-new-symbolic", "Nuova cartella");
        let btn_add_bm =
            Self::make_section_icon_btn(&gtk, "bookmark-new-symbolic", "Aggiungi segnalibro");
        (gtk.gtk_box_pack_start)(bm_hdr, bm_lbl, 1, 1, 0);
        (gtk.gtk_box_pack_end)(bm_hdr, btn_add_bm, 0, 0, 0);
        (gtk.gtk_box_pack_end)(bm_hdr, btn_add_folder, 0, 0, 0);
        (gtk.gtk_box_pack_start)(side_body, bm_hdr, 0, 0, 0);
        (gtk.g_signal_connect_data)(
            btn_add_folder,
            b"clicked\0".as_ptr() as *const c_char,
            Self::on_create_folder_clicked,
            ptr::null_mut(),
            ptr::null_mut(),
            0,
        );
        (gtk.g_signal_connect_data)(
            btn_add_bm,
            b"clicked\0".as_ptr() as *const c_char,
            Self::on_bookmark_current_page_clicked,
            ptr::null_mut(),
            ptr::null_mut(),
            0,
        );

        let bookmarks_box = (gtk.gtk_box_new)(1, 2);
        Self::set_shell_handle(|h| h.bookmarks_box = bookmarks_box);
        (gtk.gtk_box_pack_start)(side_body, bookmarks_box, 0, 0, 2);

        (gtk.gtk_container_add)(side_scroll, side_body);
        (gtk.gtk_box_pack_start)(sidebar, side_scroll, 1, 1, 0);
        (gtk.gtk_container_add)(revealer, sidebar);

        if is_right {
            (gtk.gtk_box_pack_start)(hover_hbox, revealer, 0, 0, 0);
            (gtk.gtk_box_pack_start)(hover_hbox, edge_sensor, 0, 0, 0);
        } else {
            (gtk.gtk_box_pack_start)(hover_hbox, edge_sensor, 0, 0, 0);
            (gtk.gtk_box_pack_start)(hover_hbox, revealer, 0, 0, 0);
        }

        (gtk.gtk_container_add)(hover_event_box, hover_hbox);
        (gtk.g_signal_connect_data)(
            hover_event_box,
            b"enter-notify-event\0".as_ptr() as *const c_char,
            std::mem::transmute::<
                unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void) -> c_int,
                unsafe extern "C" fn(*mut c_void, *mut c_void),
            >(Self::on_sidebar_enter),
            ptr::null_mut(),
            ptr::null_mut(),
            0,
        );
        (gtk.g_signal_connect_data)(
            hover_event_box,
            b"leave-notify-event\0".as_ptr() as *const c_char,
            std::mem::transmute::<
                unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void) -> c_int,
                unsafe extern "C" fn(*mut c_void, *mut c_void),
            >(Self::on_sidebar_leave),
            ptr::null_mut(),
            ptr::null_mut(),
            0,
        );

        (gtk.gtk_overlay_add_overlay)(overlay, hover_event_box);

        // Top 6px hover sensor to smoothly reveal auto-hidden top chrome on mouse approach
        let top_hover_box = (gtk.gtk_event_box_new)();
        Self::set_shell_handle(|h| h.top_hover_box = top_hover_box);
        (gtk.gtk_widget_set_halign)(top_hover_box, 0); // GTK_ALIGN_FILL
        (gtk.gtk_widget_set_valign)(top_hover_box, 1); // GTK_ALIGN_START
        (gtk.gtk_widget_set_size_request)(top_hover_box, -1, 6);
        (gtk.gtk_widget_add_events)(top_hover_box, 0x1000); // GDK_ENTER_NOTIFY_MASK
        let thb_ctx = (gtk.gtk_widget_get_style_context)(top_hover_box);
        if !thb_ctx.is_null() {
            (gtk.gtk_style_context_add_class)(
                thb_ctx,
                b"must-top-sensor\0".as_ptr() as *const c_char,
            );
        }
        (gtk.g_signal_connect_data)(
            top_hover_box,
            b"enter-notify-event\0".as_ptr() as *const c_char,
            std::mem::transmute::<
                unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void) -> c_int,
                unsafe extern "C" fn(*mut c_void, *mut c_void),
            >(Self::on_top_edge_enter),
            ptr::null_mut(),
            ptr::null_mut(),
            0,
        );
        (gtk.gtk_overlay_add_overlay)(overlay, top_hover_box);
        (gtk.gtk_box_pack_start)(root_vbox, overlay, 1, 1, 0);
        (gtk.gtk_container_add)(window, root_vbox);

        // =====================================================================
        // SITE INFO & PERMISSIONS POPOVER (Images 1 & 2)
        // =====================================================================
        let site_popover = (gtk.gtk_popover_new)(btn_perms);
        Self::set_shell_handle(|h| h.site_popover = site_popover);
        (gtk.gtk_popover_set_position)(site_popover, 3); // GTK_POS_BOTTOM
        let sp_ctx = (gtk.gtk_widget_get_style_context)(site_popover);
        if !sp_ctx.is_null() {
            (gtk.gtk_style_context_add_class)(
                sp_ctx,
                b"must-site-popover\0".as_ptr() as *const c_char,
            );
        }
        let site_root = (gtk.gtk_box_new)(1, 0);
        (gtk.gtk_widget_set_size_request)(site_root, 328, -1);
        let site_main_box = (gtk.gtk_box_new)(1, 6);
        let site_sec_box = (gtk.gtk_box_new)(1, 6);
        Self::set_shell_handle(|h| {
            h.site_main_box = site_main_box;
            h.site_sec_box = site_sec_box;
        });
        (gtk.gtk_box_pack_start)(site_root, site_main_box, 0, 0, 0);
        (gtk.gtk_box_pack_start)(site_root, site_sec_box, 0, 0, 0);
        (gtk.gtk_container_add)(site_popover, site_root);
        (gtk.gtk_widget_show_all)(site_root);
        (gtk.gtk_widget_set_visible)(site_sec_box, 0);

        // =====================================================================
        // IMAGE 3 TOP-RIGHT MENU POPOVER (GtkPopover anchored to btn_menu)
        // =====================================================================
        let popover = (gtk.gtk_popover_new)(btn_menu);
        Self::set_shell_handle(|h| h.popover = popover);
        (gtk.gtk_popover_set_position)(popover, 3); // GTK_POS_BOTTOM
        let pop_ctx = (gtk.gtk_widget_get_style_context)(popover);
        if !pop_ctx.is_null() {
            (gtk.gtk_style_context_add_class)(pop_ctx, b"must-popover\0".as_ptr() as *const c_char);
        }

        let menu_vbox = (gtk.gtk_box_new)(1, 2);
        (gtk.gtk_widget_set_size_request)(menu_vbox, 330, -1);

        let m_new_tab = Self::make_menu_row(&gtk, "tab-new-symbolic", "Nuova scheda", "Ctrl+T");
        let m_new_win =
            Self::make_menu_row(&gtk, "window-new-symbolic", "Nuova finestra", "Ctrl+N");
        let m_temp_prof = Self::make_menu_row(
            &gtk,
            "security-medium-symbolic",
            "Nuova finestra privata",
            "Ctrl+Maiusc+N",
        );
        (gtk.g_signal_connect_data)(
            m_new_tab,
            b"clicked\0".as_ptr() as *const c_char,
            Self::on_menu_new_tab_clicked,
            ptr::null_mut(),
            ptr::null_mut(),
            0,
        );
        (gtk.g_signal_connect_data)(
            m_new_win,
            b"clicked\0".as_ptr() as *const c_char,
            Self::on_menu_new_window_clicked,
            ptr::null_mut(),
            ptr::null_mut(),
            0,
        );
        (gtk.g_signal_connect_data)(
            m_temp_prof,
            b"clicked\0".as_ptr() as *const c_char,
            Self::on_create_temp_profile_clicked,
            ptr::null_mut(),
            ptr::null_mut(),
            0,
        );
        for m in [m_new_tab, m_new_win, m_temp_prof] {
            (gtk.gtk_box_pack_start)(menu_vbox, m, 0, 0, 0);
        }
        Self::add_menu_sep(&gtk, menu_vbox);

        // Segmented Sidebar Mode Selector (Attivato | Nascondi automaticamente | Disattivato)
        let sb_row = (gtk.gtk_box_new)(0, 6);
        let sb_row_ico = (gtk.gtk_image_new_from_icon_name)(
            b"sidebar-show-symbolic\0".as_ptr() as *const c_char,
            1,
        );
        let sb_row_lbl = (gtk.gtk_label_new)(b"Barra laterale\0".as_ptr() as *const c_char);
        (gtk.gtk_label_set_xalign)(sb_row_lbl, 0.0);
        let seg_group = (gtk.gtk_box_new)(0, 2);
        let sg_ctx = (gtk.gtk_widget_get_style_context)(seg_group);
        if !sg_ctx.is_null() {
            (gtk.gtk_style_context_add_class)(
                sg_ctx,
                b"must-seg-group\0".as_ptr() as *const c_char,
            );
        }
        let seg_pinned = Self::make_seg_btn(&gtk, "Attivato", false);
        let seg_auto = Self::make_seg_btn(&gtk, "Nascondi automaticamente", true);
        let seg_hidden = Self::make_seg_btn(&gtk, "Disattivato", false);
        Self::set_shell_handle(|h| h.seg_pinned = seg_pinned);
        Self::set_shell_handle(|h| h.seg_auto = seg_auto);
        Self::set_shell_handle(|h| h.seg_hidden = seg_hidden);
        (gtk.gtk_box_pack_start)(seg_group, seg_pinned, 0, 0, 0);
        (gtk.gtk_box_pack_start)(seg_group, seg_auto, 0, 0, 0);
        (gtk.gtk_box_pack_start)(seg_group, seg_hidden, 0, 0, 0);
        (gtk.gtk_box_pack_start)(sb_row, sb_row_ico, 0, 0, 4);
        (gtk.gtk_box_pack_start)(sb_row, sb_row_lbl, 1, 1, 2);
        (gtk.gtk_box_pack_end)(sb_row, seg_group, 0, 0, 2);
        (gtk.gtk_box_pack_start)(menu_vbox, sb_row, 0, 0, 2);
        (gtk.g_signal_connect_data)(
            seg_pinned,
            b"clicked\0".as_ptr() as *const c_char,
            Self::on_sidebar_mode_pinned,
            ptr::null_mut(),
            ptr::null_mut(),
            0,
        );
        (gtk.g_signal_connect_data)(
            seg_auto,
            b"clicked\0".as_ptr() as *const c_char,
            Self::on_sidebar_mode_auto,
            ptr::null_mut(),
            ptr::null_mut(),
            0,
        );
        (gtk.g_signal_connect_data)(
            seg_hidden,
            b"clicked\0".as_ptr() as *const c_char,
            Self::on_sidebar_mode_hidden,
            ptr::null_mut(),
            ptr::null_mut(),
            0,
        );
        Self::add_menu_sep(&gtk, menu_vbox);

        let m_vault = Self::make_menu_row(
            &gtk,
            "dialog-password-symbolic",
            "Password e compilazione automatica",
            "\u{203A}",
        );
        let m_history = Self::make_menu_row(
            &gtk,
            "document-open-recent-symbolic",
            "Cronologia",
            "\u{203A}",
        );
        let m_bookmarks = Self::make_menu_row(
            &gtk,
            "user-bookmarks-symbolic",
            "Preferiti ed elenchi",
            "\u{203A}",
        );
        let m_downloads =
            Self::make_menu_row(&gtk, "folder-download-symbolic", "Download", "Ctrl+J");
        let m_exts = Self::make_menu_row(
            &gtk,
            "application-x-addon-symbolic",
            "Estensioni",
            "\u{203A}",
        );
        let m_clear = Self::make_menu_row(
            &gtk,
            "edit-clear-all-symbolic",
            "Elimina dati di navigazione...",
            "Ctrl+Maiusc+Canc",
        );
        (gtk.g_signal_connect_data)(
            m_vault,
            b"clicked\0".as_ptr() as *const c_char,
            Self::on_vault_clicked,
            ptr::null_mut(),
            ptr::null_mut(),
            0,
        );
        (gtk.g_signal_connect_data)(
            m_history,
            b"clicked\0".as_ptr() as *const c_char,
            Self::on_history_clicked,
            ptr::null_mut(),
            ptr::null_mut(),
            0,
        );
        (gtk.g_signal_connect_data)(
            m_bookmarks,
            b"clicked\0".as_ptr() as *const c_char,
            Self::on_bookmarks_clicked,
            ptr::null_mut(),
            ptr::null_mut(),
            0,
        );
        (gtk.g_signal_connect_data)(
            m_downloads,
            b"clicked\0".as_ptr() as *const c_char,
            Self::on_downloads_clicked,
            ptr::null_mut(),
            ptr::null_mut(),
            0,
        );
        (gtk.g_signal_connect_data)(
            m_exts,
            b"clicked\0".as_ptr() as *const c_char,
            Self::on_extensions_clicked,
            ptr::null_mut(),
            ptr::null_mut(),
            0,
        );
        (gtk.g_signal_connect_data)(
            m_clear,
            b"clicked\0".as_ptr() as *const c_char,
            Self::on_clear_browsing_data_clicked,
            ptr::null_mut(),
            ptr::null_mut(),
            0,
        );
        for m in [
            m_vault,
            m_history,
            m_bookmarks,
            m_downloads,
            m_exts,
            m_clear,
        ] {
            (gtk.gtk_box_pack_start)(menu_vbox, m, 0, 0, 0);
        }
        Self::add_menu_sep(&gtk, menu_vbox);

        // Zoom row (- | 100% | + | Fullscreen)
        let zoom_row = (gtk.gtk_box_new)(0, 6);
        let z_ico =
            (gtk.gtk_image_new_from_icon_name)(b"zoom-in-symbolic\0".as_ptr() as *const c_char, 1);
        let z_lbl = (gtk.gtk_label_new)(b"Zoom\0".as_ptr() as *const c_char);
        (gtk.gtk_label_set_xalign)(z_lbl, 0.0);
        let btn_z_out = Self::make_sym_btn(&gtk, "zoom-out-symbolic", "Riduci zoom");
        let z_pct_text = format!("{}%", config.appearance.page_zoom_percent);
        let c_zpct = safe_cstr(&z_pct_text);
        let zoom_val_lbl = (gtk.gtk_label_new)(c_zpct.as_ptr());
        let zv_ctx = (gtk.gtk_widget_get_style_context)(zoom_val_lbl);
        if !zv_ctx.is_null() {
            (gtk.gtk_style_context_add_class)(
                zv_ctx,
                b"must-zoom-label\0".as_ptr() as *const c_char,
            );
        }
        Self::set_shell_handle(|h| h.zoom_label = zoom_val_lbl);
        let btn_z_in = Self::make_sym_btn(&gtk, "zoom-in-symbolic", "Aumenta zoom");
        let btn_z_fs = Self::make_sym_btn(&gtk, "view-fullscreen-symbolic", "Schermo intero (F11)");
        (gtk.gtk_box_pack_start)(zoom_row, z_ico, 0, 0, 4);
        (gtk.gtk_box_pack_start)(zoom_row, z_lbl, 1, 1, 2);
        (gtk.gtk_box_pack_start)(zoom_row, btn_z_out, 0, 0, 0);
        (gtk.gtk_box_pack_start)(zoom_row, zoom_val_lbl, 0, 0, 0);
        (gtk.gtk_box_pack_start)(zoom_row, btn_z_in, 0, 0, 0);
        (gtk.gtk_box_pack_start)(zoom_row, btn_z_fs, 0, 0, 2);
        (gtk.gtk_box_pack_start)(menu_vbox, zoom_row, 0, 0, 2);
        (gtk.g_signal_connect_data)(
            btn_z_out,
            b"clicked\0".as_ptr() as *const c_char,
            Self::on_zoom_out_clicked,
            ptr::null_mut(),
            ptr::null_mut(),
            0,
        );
        (gtk.g_signal_connect_data)(
            btn_z_in,
            b"clicked\0".as_ptr() as *const c_char,
            Self::on_zoom_in_clicked,
            ptr::null_mut(),
            ptr::null_mut(),
            0,
        );
        (gtk.g_signal_connect_data)(
            btn_z_fs,
            b"clicked\0".as_ptr() as *const c_char,
            Self::on_menu_fullscreen_clicked,
            ptr::null_mut(),
            ptr::null_mut(),
            0,
        );
        Self::add_menu_sep(&gtk, menu_vbox);

        let m_print = Self::make_menu_row(&gtk, "document-print-symbolic", "Stampa...", "Ctrl+P");
        let m_find =
            Self::make_menu_row(&gtk, "edit-find-symbolic", "Trova e modifica", "\u{203A}");
        let m_save_share = Self::make_menu_row(
            &gtk,
            "document-save-symbolic",
            "Salva e condividi",
            "\u{203A}",
        );
        let m_more_tools = Self::make_menu_row(
            &gtk,
            "applications-utilities-symbolic",
            "Altri strumenti",
            "\u{203A}",
        );
        (gtk.g_signal_connect_data)(
            m_print,
            b"clicked\0".as_ptr() as *const c_char,
            Self::on_menu_print_clicked,
            ptr::null_mut(),
            ptr::null_mut(),
            0,
        );
        (gtk.g_signal_connect_data)(
            m_find,
            b"clicked\0".as_ptr() as *const c_char,
            Self::on_menu_find_clicked,
            ptr::null_mut(),
            ptr::null_mut(),
            0,
        );
        (gtk.g_signal_connect_data)(
            m_save_share,
            b"clicked\0".as_ptr() as *const c_char,
            Self::on_webapps_clicked,
            ptr::null_mut(),
            ptr::null_mut(),
            0,
        );
        (gtk.g_signal_connect_data)(
            m_more_tools,
            b"clicked\0".as_ptr() as *const c_char,
            Self::on_shield_clicked,
            ptr::null_mut(),
            ptr::null_mut(),
            0,
        );
        for m in [m_print, m_find, m_save_share, m_more_tools] {
            (gtk.gtk_box_pack_start)(menu_vbox, m, 0, 0, 0);
        }
        Self::add_menu_sep(&gtk, menu_vbox);

        let m_guide = Self::make_menu_row(&gtk, "help-about-symbolic", "Guida", "\u{203A}");
        let m_settings = Self::make_menu_row(&gtk, "emblem-system-symbolic", "Impostazioni", "");
        let m_quit = Self::make_menu_row(&gtk, "application-exit-symbolic", "Esci", "");
        (gtk.g_signal_connect_data)(
            m_guide,
            b"clicked\0".as_ptr() as *const c_char,
            Self::on_guide_clicked,
            ptr::null_mut(),
            ptr::null_mut(),
            0,
        );
        (gtk.g_signal_connect_data)(
            m_settings,
            b"clicked\0".as_ptr() as *const c_char,
            Self::on_tab_settings_clicked,
            ptr::null_mut(),
            ptr::null_mut(),
            0,
        );
        (gtk.g_signal_connect_data)(
            m_quit,
            b"clicked\0".as_ptr() as *const c_char,
            Self::on_quit_clicked,
            ptr::null_mut(),
            ptr::null_mut(),
            0,
        );
        for m in [m_guide, m_settings, m_quit] {
            (gtk.gtk_box_pack_start)(menu_vbox, m, 0, 0, 0);
        }

        (gtk.gtk_container_add)(popover, menu_vbox);
        (gtk.gtk_widget_show_all)(menu_vbox);

        let initial_pre = if effective_target.starts_with("panda://welcome")
            || effective_target.starts_with("panda://onboarding")
            || effective_target.starts_with("panda://newtab")
        {
            None
        } else {
            Some(html_content)
        };
        if !is_chromeless {
            Self::rebuild_tabs_ui();
            Self::rebuild_sidebar_workspace_ui();
            Self::sync_sidebar_mode_ui();
        } else {
            SIDEBAR_DIRTY.store(true, Ordering::SeqCst);
        }
        Self::load_url_into_active_viewport(effective_target, initial_pre);
        (gtk.gtk_widget_show_all)(window);
        let ctx_b = Self::shell_handles().ctx_banner;
        if !ctx_b.is_null() {
            (gtk.gtk_widget_set_visible)(ctx_b, 0);
        }
        let upd_b = Self::shell_handles().update_banner;
        if !upd_b.is_null() {
            (gtk.gtk_widget_set_visible)(upd_b, 0);
        }
        Self::sync_tab_layout_ui();
        Self::set_browser_chrome_visible(!is_chromeless);

        if config.general.auto_check_updates && !is_private_mode && !is_webapp {
            let cur_ver = ilpanda_core::version().to_string();
            let dismissed = config.general.dismissed_update_version.clone();
            let auto_apply = config.general.auto_apply_updates;
            let notify_user = config.general.notify_updates;
            let updates_dir = data_dir.join("updates");
            std::thread::spawn(move || {
                let updater = PandaUpdater::new(&cur_ver);
                let (status, release_opt) = updater.check_latest_update();
                if let UpdateStatus::UpdateAvailable {
                    latest_version,
                    release_url,
                    is_flatpak,
                    instruction_message,
                    ..
                } = status
                {
                    if latest_version != dismissed {
                        let mut auto_applied_msg: Option<String> = None;
                        if auto_apply {
                            if let Some(ref rel) = release_opt {
                                match PandaUpdater::download_verify_and_apply_update(
                                    rel,
                                    &updates_dir,
                                ) {
                                    Ok(AppliedUpdateOutcome::AppliedRestartRequired {
                                        version,
                                        installed_path,
                                        sha256_verified,
                                        ..
                                    }) => {
                                        let v_tag = if sha256_verified {
                                            " (SHA-256 verificato)"
                                        } else {
                                            ""
                                        };
                                        println!(
                                            "🔄 Aggiornamento {} applicato in {}{}",
                                            version,
                                            installed_path.display(),
                                            v_tag
                                        );
                                        auto_applied_msg = Some(format!(
                                            "✅ Aggiornamento {} scaricato{} e applicato automaticamente! Riavvia IlPanda per usare la nuova versione.",
                                            version, v_tag
                                        ));
                                    }
                                    Ok(AppliedUpdateOutcome::StagedForFlatpak {
                                        version,
                                        bundle_path,
                                        command_hint,
                                        ..
                                    }) => {
                                        println!(
                                            "📦 Pacchetto Flatpak {} scaricato in {} (esegui: {})",
                                            version,
                                            bundle_path.display(),
                                            command_hint
                                        );
                                    }
                                    Ok(AppliedUpdateOutcome::StagedManualInstall {
                                        version,
                                        artifact_path,
                                        reason,
                                        ..
                                    }) => {
                                        println!(
                                            "📦 Aggiornamento {} scaricato in {} ({})",
                                            version,
                                            artifact_path.display(),
                                            reason
                                        );
                                    }
                                    Err(e) => {
                                        eprintln!("⚠️ Auto-update non riuscito: {}", e);
                                    }
                                }
                            }
                        }
                        if let Some(msg) = auto_applied_msg {
                            if notify_user {
                                if let Ok(mut fb) = PENDING_UPDATE_FEEDBACK.lock() {
                                    *fb = Some(UpdateFeedback {
                                        message: msg,
                                        show_action_button: false,
                                        open_fallback_url: None,
                                    });
                                }
                            }
                        } else if notify_user {
                            let target_url = release_opt
                                .as_ref()
                                .and_then(PandaUpdater::pick_platform_asset)
                                .map(|a| a.browser_download_url.clone())
                                .unwrap_or(release_url);
                            if let Ok(mut slot) = PENDING_UPDATE_INFO.lock() {
                                *slot = Some((
                                    latest_version,
                                    target_url,
                                    instruction_message,
                                    is_flatpak,
                                    release_opt,
                                ));
                            }
                        }
                    }
                }
            });
        }

        (gtk.g_timeout_add_seconds)(1, Self::on_background_pump_tick, ptr::null_mut());
        (gtk.g_timeout_add_seconds)(30, Self::on_auto_optimize_tick, ptr::null_mut());
        (gtk.gtk_main)();
        true
    }

    unsafe fn configure_webview(
        gtk: GtkSymbols,
        webkit: &WebKitAdapter,
        webview: WebViewHandle,
        config: &MasterConfig,
    ) {
        let ua = if config.privacy.normalize_user_agent {
            Some(MustAntiFingerprintEngine::NORMALIZED_USER_AGENT.to_string())
        } else {
            None
        };
        webkit.apply_view_settings_with_hw(
            webview,
            ua,
            config.appearance.page_zoom_percent,
            config.privacy.security_profile == WebSecurityProfile::Lockdown,
            config.privacy.webrtc_ip_leak_protection,
            config.privacy.zero_telemetry,
            config.performance.hardware_acceleration,
        );
        mark_webview_live(webview.as_raw());
        // Register native IPC message handlers for Vault (H-03) and isolated Video Player (§10)
        if webkit.register_script_message_handler(webview, "ilpandaVault", None) {
            let cm = webkit.user_content_manager_raw(webview);
            if !cm.is_null() {
                (gtk.g_signal_connect_data)(
                    cm,
                    b"script-message-received::ilpandaVault\0".as_ptr() as *const c_char,
                    std::mem::transmute::<
                        unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void),
                        unsafe extern "C" fn(*mut c_void, *mut c_void),
                    >(Self::on_vault_script_message),
                    webview.as_raw(),
                    ptr::null_mut(),
                    0,
                );
            }
        }
        if webkit.register_script_message_handler(webview, "ilpandaMedia", Some("ilpanda_media")) {
            let cm = webkit.user_content_manager_raw(webview);
            if !cm.is_null() {
                (gtk.g_signal_connect_data)(
                    cm,
                    b"script-message-received::ilpandaMedia\0".as_ptr() as *const c_char,
                    std::mem::transmute::<
                        unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void),
                        unsafe extern "C" fn(*mut c_void, *mut c_void),
                    >(Self::on_media_script_message),
                    webview.as_raw(),
                    ptr::null_mut(),
                    0,
                );
            }
        }
        if webkit.register_script_message_handler(webview, "ilpandaCtx", Some("ilpanda_ctx")) {
            let cm = webkit.user_content_manager_raw(webview);
            if !cm.is_null() {
                (gtk.g_signal_connect_data)(
                    cm,
                    b"script-message-received::ilpandaCtx\0".as_ptr() as *const c_char,
                    std::mem::transmute::<
                        unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void),
                        unsafe extern "C" fn(*mut c_void, *mut c_void),
                    >(Self::on_ctx_script_message),
                    webview.as_raw(),
                    ptr::null_mut(),
                    0,
                );
            }
        }
        if webkit.register_script_message_handler(webview, "ilpandaTheme", None) {
            let cm = webkit.user_content_manager_raw(webview);
            if !cm.is_null() {
                (gtk.g_signal_connect_data)(
                    cm,
                    b"script-message-received::ilpandaTheme\0".as_ptr() as *const c_char,
                    std::mem::transmute::<
                        unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void),
                        unsafe extern "C" fn(*mut c_void, *mut c_void),
                    >(Self::on_theme_script_message),
                    webview.as_raw(),
                    ptr::null_mut(),
                    0,
                );
            }
        }
        if webkit.register_script_message_handler(webview, "ilpandaTranslate", None) {
            let cm = webkit.user_content_manager_raw(webview);
            if !cm.is_null() {
                (gtk.g_signal_connect_data)(
                    cm,
                    b"script-message-received::ilpandaTranslate\0".as_ptr() as *const c_char,
                    std::mem::transmute::<
                        unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void),
                        unsafe extern "C" fn(*mut c_void, *mut c_void),
                    >(Self::on_translate_script_message),
                    webview.as_raw(),
                    ptr::null_mut(),
                    0,
                );
            }
        }
        if webkit.register_script_message_handler(webview, "ilpandaChrome", None) {
            let cm = webkit.user_content_manager_raw(webview);
            if !cm.is_null() {
                (gtk.g_signal_connect_data)(
                    cm,
                    b"script-message-received::ilpandaChrome\0".as_ptr() as *const c_char,
                    std::mem::transmute::<
                        unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void),
                        unsafe extern "C" fn(*mut c_void, *mut c_void),
                    >(Self::on_chrome_script_message),
                    webview.as_raw(),
                    ptr::null_mut(),
                    0,
                );
            }
        }
        (gtk.g_signal_connect_data)(
            webview.as_raw(),
            b"decide-policy\0".as_ptr() as *const c_char,
            std::mem::transmute::<
                unsafe extern "C" fn(*mut c_void, *mut c_void, c_int, *mut c_void) -> c_int,
                unsafe extern "C" fn(*mut c_void, *mut c_void),
            >(Self::on_decide_policy),
            ptr::null_mut(),
            ptr::null_mut(),
            0,
        );
        (gtk.g_signal_connect_data)(
            webview.as_raw(),
            b"notify::uri\0".as_ptr() as *const c_char,
            std::mem::transmute::<
                unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void),
                unsafe extern "C" fn(*mut c_void, *mut c_void),
            >(Self::on_webview_uri_changed),
            ptr::null_mut(),
            ptr::null_mut(),
            0,
        );
        (gtk.g_signal_connect_data)(
            webview.as_raw(),
            b"notify::title\0".as_ptr() as *const c_char,
            std::mem::transmute::<
                unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void),
                unsafe extern "C" fn(*mut c_void, *mut c_void),
            >(Self::on_webview_title_changed),
            webview.as_raw(),
            ptr::null_mut(),
            0,
        );
        (gtk.g_signal_connect_data)(
            webview.as_raw(),
            b"web-process-terminated\0".as_ptr() as *const c_char,
            std::mem::transmute::<
                unsafe extern "C" fn(*mut c_void, c_int, *mut c_void),
                unsafe extern "C" fn(*mut c_void, *mut c_void),
            >(Self::on_web_process_terminated),
            webview.as_raw(),
            ptr::null_mut(),
            0,
        );
        (gtk.g_signal_connect_data)(
            webview.as_raw(),
            b"load-changed\0".as_ptr() as *const c_char,
            std::mem::transmute::<
                unsafe extern "C" fn(*mut c_void, c_int, *mut c_void),
                unsafe extern "C" fn(*mut c_void, *mut c_void),
            >(Self::on_webview_load_changed),
            ptr::null_mut(),
            ptr::null_mut(),
            0,
        );
        (gtk.g_signal_connect_data)(
            webview.as_raw(),
            b"button-press-event\0".as_ptr() as *const c_char,
            std::mem::transmute::<
                unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void) -> c_int,
                unsafe extern "C" fn(*mut c_void, *mut c_void),
            >(Self::on_mouse_button_press),
            ptr::null_mut(),
            ptr::null_mut(),
            0,
        );
        (gtk.g_signal_connect_data)(
            webview.as_raw(),
            b"permission-request\0".as_ptr() as *const c_char,
            std::mem::transmute::<
                unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void) -> c_int,
                unsafe extern "C" fn(*mut c_void, *mut c_void),
            >(Self::on_permission_request),
            ptr::null_mut(),
            ptr::null_mut(),
            0,
        );
    }

    fn set_browser_chrome_visible(visible: bool) {
        let handles = Self::shell_handles();
        let effective_visible = visible && !handles.webapp_mode;
        CHROME_VISIBLE.store(effective_visible, Ordering::SeqCst);
        let (gtk, custom_win_title, is_horizontal) = {
            let guard = lock_session();
            match guard.as_ref() {
                Some(s) => (
                    s.gtk,
                    s.webapp_title.clone(),
                    s.config.appearance.tab_layout == TabLayout::Horizontal,
                ),
                None => return,
            }
        };
        let win = handles.window;
        let topbar = handles.topbar;
        let tab_bar = handles.tab_bar;
        let hover_box = handles.hover_box;
        let dock_rev = handles.dock_revealer;
        let card_box = handles.card_box;
        let vis_int = if effective_visible { 1 } else { 0 };

        unsafe {
            if !topbar.is_null() {
                (gtk.gtk_widget_set_visible)(topbar, vis_int);
            }
            if !tab_bar.is_null() {
                (gtk.gtk_widget_set_visible)(
                    tab_bar,
                    if effective_visible && is_horizontal {
                        1
                    } else {
                        0
                    },
                );
            }
            if !hover_box.is_null() {
                (gtk.gtk_widget_set_visible)(hover_box, vis_int);
            }
            if !dock_rev.is_null() {
                (gtk.gtk_widget_set_visible)(dock_rev, vis_int);
            }
            if !card_box.is_null() {
                let ctx = (gtk.gtk_widget_get_style_context)(card_box);
                if !ctx.is_null() {
                    if effective_visible {
                        (gtk.gtk_style_context_remove_class)(
                            ctx,
                            b"must-welcome-mode\0".as_ptr() as *const c_char,
                        );
                    } else {
                        (gtk.gtk_style_context_add_class)(
                            ctx,
                            b"must-welcome-mode\0".as_ptr() as *const c_char,
                        );
                    }
                }
            }
            if !win.is_null() {
                let title_str = if handles.webapp_mode {
                    custom_win_title.unwrap_or_else(|| "IlPanda WebApp".to_string())
                } else {
                    "IlPanda".to_string()
                };
                if let Ok(c_t) = CString::new(title_str) {
                    (gtk.gtk_window_set_title)(win, c_t.as_ptr());
                }
            }
        }
        if effective_visible {
            Self::sync_sidebar_mode_ui();
            if SIDEBAR_DIRTY.swap(false, Ordering::SeqCst) {
                Self::rebuild_tabs_ui();
                Self::rebuild_sidebar_workspace_ui();
            }
        }
    }

    fn switch_profile_backend_isolation(profile_id: &str, is_temporary: bool) {
        let (gtk, mut webkit, config, data_dir, already_matches, old_tab_wvs, active_tab_id) = {
            let mut guard = lock_session();
            let session = match guard.as_mut() {
                Some(s) => s,
                None => return,
            };
            session.vault_key = None;
            session.vault_salt = [0u8; 16];
            session.vault_iters = PBKDF2_DEFAULT_ITERATIONS;
            session.vault_entries.clear();
            Self::invalidate_all_injections(session);
            session.permissions_map = if is_temporary {
                HashMap::new()
            } else {
                PermissionInterceptor::load_disk_sync(
                    &session
                        .data_dir
                        .join("profiles")
                        .join(profile_id)
                        .join("permissions.json"),
                )
            };
            let matches =
                !profile_id.is_empty() && session.current_profile_context_id == profile_id;
            if !matches {
                session.current_profile_context_id = profile_id.to_string();
            }
            let drained: Vec<WebViewHandle> = if matches {
                Vec::new()
            } else {
                session.tab_webviews.drain().map(|(_, v)| v).collect()
            };
            let active_id = session
                .tabs
                .get(session.active_tab_idx)
                .map(|t| t.id.clone())
                .unwrap_or_else(|| "tab-1".to_string());
            (
                session.gtk,
                session.webkit.clone(),
                session.config.clone(),
                session.data_dir.clone(),
                matches,
                drained,
                active_id,
            )
        };

        if already_matches {
            return;
        }
        let webkit = match webkit.as_mut() {
            Some(w) => w,
            None => return,
        };
        let handles = Self::shell_handles();
        let card_box = handles.card_box;
        if card_box.is_null() {
            return;
        }

        let new_ctx = if is_temporary {
            webkit.create_ephemeral_context()
        } else {
            let prof_dir = data_dir.join("profiles").join(profile_id);
            let data_path = prof_dir.join("data");
            let cache_path = prof_dir.join("cache");
            let _ = std::fs::create_dir_all(&data_path);
            let _ = std::fs::create_dir_all(&cache_path);
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(&prof_dir, std::fs::Permissions::from_mode(0o700));
                let _ =
                    std::fs::set_permissions(&data_path, std::fs::Permissions::from_mode(0o700));
                let _ =
                    std::fs::set_permissions(&cache_path, std::fs::Permissions::from_mode(0o700));
            }
            webkit.create_isolated_context(&data_path, &cache_path)
        };

        if let Some(new_ctx) = new_ctx {
            let prof_key = ilpanda_engine::MustMemoryGovernor::infer_profile_key(
                config.performance.max_active_tabs,
            );
            let budget = ilpanda_engine::MustMemoryGovernor::budget_for_profile(
                prof_key,
                config.performance.max_ram_mb_per_tab,
            );
            webkit.apply_context_memory_pressure_budget(
                new_ctx,
                budget.limit_mb,
                budget.conservative_threshold,
                budget.strict_threshold,
                budget.poll_interval_secs,
            );
            webkit.set_cookie_accept_policy(new_ctx, config.privacy.block_third_party_cookies);
            let report = webkit.configure_context_and_verify_sandbox(new_ctx, 0, None);
            // Destroy all previous profile tab WebViews unlocked before mounting the new isolated view
            unsafe {
                for old_wv in old_tab_wvs {
                    unmark_webview_live(old_wv.as_raw());
                    (gtk.gtk_widget_destroy)(old_wv.as_raw());
                }
            }
            let new_wv_opt = webkit.create_web_view_with_context(new_ctx);
            if let Some(new_wv) = new_wv_opt {
                Self::set_shell_handle(|h| {
                    h.current_context = Some(new_ctx);
                    h.webview = Some(new_wv);
                });
                unsafe {
                    Self::configure_webview(gtk, webkit, new_wv, &config);
                    Self::mount_viewport_widget(gtk, card_box, ptr::null_mut(), new_wv.as_raw());
                }
            }
            let mut guard = lock_session();
            if let Some(s) = guard.as_mut() {
                if let Some(new_wv) = new_wv_opt {
                    s.tab_webviews.insert(active_tab_id, new_wv);
                }
                s.sandbox_report = report;
                s.webkit = Some(webkit.clone());
            }
        }
    }

    /// Ensures the active tab has a live `WebViewHandle`, creating one lazily if it was
    /// brand-new or previously destroyed on `TabState::Suspended`, and toggles sibling
    /// visibility so switching between live tabs preserves DOM/scroll/media state (H-12).
    /// Returns `(webview_handle, created_new)`.
    fn ensure_active_tab_webview() -> (Option<WebViewHandle>, bool) {
        let handles = Self::shell_handles();
        let card_box = handles.card_box;
        if card_box.is_null() {
            return (handles.webview, false);
        }
        let (gtk, wk_opt, config, active_id, existing, all_wvs, ctx_opt) = {
            let guard = lock_session();
            let Some(session) = guard.as_ref() else {
                return (None, false);
            };
            let active_id = session
                .tabs
                .get(session.active_tab_idx)
                .map(|t| t.id.clone())
                .unwrap_or_else(|| "tab-1".to_string());
            let existing = session.tab_webviews.get(&active_id).copied();
            let all_wvs: Vec<(String, WebViewHandle)> = session
                .tab_webviews
                .iter()
                .map(|(k, v)| (k.clone(), *v))
                .collect();
            let ctx = handles
                .current_context
                .or_else(|| session.webkit.as_ref().and_then(|w| w.default_context()));
            (
                session.gtk,
                session.webkit.clone(),
                session.config.clone(),
                active_id,
                existing,
                all_wvs,
                ctx,
            )
        };

        let Some(webkit) = wk_opt else {
            return (None, false);
        };

        let (active_wv, created_new) = if let Some(wv) = existing {
            (wv, false)
        } else {
            let created = ctx_opt
                .and_then(|ctx| webkit.create_web_view_with_context(ctx))
                .or_else(|| {
                    if lock_session()
                        .as_ref()
                        .map(|s| s.is_private)
                        .unwrap_or(false)
                    {
                        None
                    } else {
                        webkit.create_web_view_default()
                    }
                });
            let Some(wv) = created else {
                return (None, false);
            };
            unsafe {
                Self::configure_webview(gtk, &webkit, wv, &config);
                (gtk.gtk_box_pack_start)(card_box, wv.as_raw(), 1, 1, 0);
            }
            let mut guard = lock_session();
            if let Some(s) = guard.as_mut() {
                s.tab_webviews.insert(active_id.clone(), wv);
            }
            (wv, true)
        };

        unsafe {
            for (tid, wv) in all_wvs {
                if tid != active_id {
                    (gtk.gtk_widget_set_visible)(wv.as_raw(), 0);
                }
            }
            (gtk.gtk_widget_set_visible)(active_wv.as_raw(), 1);
        }
        Self::set_shell_handle(|h| h.webview = Some(active_wv));
        (Some(active_wv), created_new)
    }

    fn destroy_tab_webviews(gtk: GtkSymbols, card_box: *mut c_void, views: Vec<WebViewHandle>) {
        if views.is_empty() {
            return;
        }
        let active_raw = Self::shell_handles().webview.map(|w| w.as_raw());
        for wv in views {
            unmark_webview_live(wv.as_raw());
            if Some(wv.as_raw()) == active_raw {
                Self::set_shell_handle(|h| h.webview = None);
            }
            unsafe {
                let _ = card_box;
                (gtk.gtk_widget_destroy)(wv.as_raw());
            }
        }
    }

    fn sync_active_tab_chrome_without_reload(url: &str) {
        let handles = Self::shell_handles();
        let gtk = {
            let guard = lock_session();
            match guard.as_ref() {
                Some(s) => s.gtk,
                None => return,
            }
        };
        let clean_display = url.split('?').next().unwrap_or(url);
        let shown = if url.starts_with("panda://") {
            clean_display
        } else {
            url
        };
        Self::update_lock_icon(gtk, url);
        if !handles.entry.is_null() && !ENTRY_FOCUSED.load(Ordering::SeqCst) {
            if let Ok(c_dest) = CString::new(shown) {
                unsafe { (gtk.gtk_entry_set_text)(handles.entry, c_dest.as_ptr()) };
            }
        }
        let show_web_actions =
            !handles.webapp_mode && (url.starts_with("http://") || url.starts_with("https://"));
        unsafe {
            if !handles.webapp_install_btn.is_null() {
                (gtk.gtk_widget_set_visible)(
                    handles.webapp_install_btn,
                    if show_web_actions { 1 } else { 0 },
                );
            }
            if !handles.translate_btn.is_null() {
                (gtk.gtk_widget_set_visible)(
                    handles.translate_btn,
                    if show_web_actions { 1 } else { 0 },
                );
            }
        }
    }

    unsafe fn make_sym_btn(gtk: &GtkSymbols, icon_name: &str, tooltip: &str) -> *mut c_void {
        let c_ico = safe_cstr(icon_name);
        let btn = (gtk.gtk_button_new_from_icon_name)(c_ico.as_ptr(), 1);
        let ctx = (gtk.gtk_widget_get_style_context)(btn);
        if !ctx.is_null() {
            (gtk.gtk_style_context_add_class)(ctx, b"must-icon-btn\0".as_ptr() as *const c_char);
        }
        if let Ok(c_tip) = CString::new(tooltip) {
            (gtk.gtk_widget_set_tooltip_text)(btn, c_tip.as_ptr());
        }
        btn
    }

    unsafe fn make_section_icon_btn(
        gtk: &GtkSymbols,
        icon_name: &str,
        tooltip: &str,
    ) -> *mut c_void {
        let c_ico = safe_cstr(icon_name);
        let btn = (gtk.gtk_button_new_from_icon_name)(c_ico.as_ptr(), 1);
        let ctx = (gtk.gtk_widget_get_style_context)(btn);
        if !ctx.is_null() {
            (gtk.gtk_style_context_add_class)(
                ctx,
                b"must-section-add-btn\0".as_ptr() as *const c_char,
            );
        }
        if let Ok(c_tip) = CString::new(tooltip) {
            (gtk.gtk_widget_set_tooltip_text)(btn, c_tip.as_ptr());
        }
        btn
    }

    unsafe fn make_icon_label_btn_with_lbl(
        gtk: &GtkSymbols,
        icon_name: &str,
        label_text: &str,
        class_name: &str,
        tooltip: &str,
    ) -> (*mut c_void, *mut c_void) {
        let btn = (gtk.gtk_button_new)();
        let hbox = (gtk.gtk_box_new)(0, 7);
        let c_ico = safe_cstr(icon_name);
        let img = (gtk.gtk_image_new_from_icon_name)(c_ico.as_ptr(), 1);
        let c_lbl = safe_cstr(label_text);
        let lbl = (gtk.gtk_label_new)(c_lbl.as_ptr());
        (gtk.gtk_label_set_xalign)(lbl, 0.0);
        (gtk.gtk_box_pack_start)(hbox, img, 0, 0, 0);
        (gtk.gtk_box_pack_start)(hbox, lbl, 1, 1, 0);
        (gtk.gtk_container_add)(btn, hbox);
        if let Ok(c_cls) = CString::new(class_name) {
            let ctx = (gtk.gtk_widget_get_style_context)(btn);
            if !ctx.is_null() {
                (gtk.gtk_style_context_add_class)(ctx, c_cls.as_ptr());
            }
        }
        if !tooltip.is_empty() {
            if let Ok(c_tip) = CString::new(tooltip) {
                (gtk.gtk_widget_set_tooltip_text)(btn, c_tip.as_ptr());
            }
        }
        (btn, lbl)
    }

    unsafe fn make_icon_label_btn(
        gtk: &GtkSymbols,
        icon_name: &str,
        label_text: &str,
        class_name: &str,
        tooltip: &str,
    ) -> *mut c_void {
        Self::make_icon_label_btn_with_lbl(gtk, icon_name, label_text, class_name, tooltip).0
    }

    unsafe fn make_menu_row(
        gtk: &GtkSymbols,
        icon_name: &str,
        label_text: &str,
        shortcut: &str,
    ) -> *mut c_void {
        let btn = (gtk.gtk_button_new)();
        let hbox = (gtk.gtk_box_new)(0, 9);
        let c_ico = safe_cstr(icon_name);
        let img = (gtk.gtk_image_new_from_icon_name)(c_ico.as_ptr(), 1);
        let c_lbl = safe_cstr(label_text);
        let lbl = (gtk.gtk_label_new)(c_lbl.as_ptr());
        (gtk.gtk_label_set_xalign)(lbl, 0.0);
        (gtk.gtk_box_pack_start)(hbox, img, 0, 0, 0);
        (gtk.gtk_box_pack_start)(hbox, lbl, 1, 1, 0);
        if !shortcut.is_empty() {
            if let Ok(c_sc) = CString::new(shortcut) {
                let sc_lbl = (gtk.gtk_label_new)(c_sc.as_ptr());
                let sc_ctx = (gtk.gtk_widget_get_style_context)(sc_lbl);
                if !sc_ctx.is_null() {
                    (gtk.gtk_style_context_add_class)(
                        sc_ctx,
                        b"must-menu-shortcut\0".as_ptr() as *const c_char,
                    );
                }
                (gtk.gtk_box_pack_end)(hbox, sc_lbl, 0, 0, 0);
            }
        }
        (gtk.gtk_container_add)(btn, hbox);
        let ctx = (gtk.gtk_widget_get_style_context)(btn);
        if !ctx.is_null() {
            (gtk.gtk_style_context_add_class)(ctx, b"must-menu-item\0".as_ptr() as *const c_char);
        }
        btn
    }

    unsafe fn make_seg_btn(gtk: &GtkSymbols, label_text: &str, active: bool) -> *mut c_void {
        let c_lbl = safe_cstr(label_text);
        let btn = (gtk.gtk_button_new_with_label)(c_lbl.as_ptr());
        let ctx = (gtk.gtk_widget_get_style_context)(btn);
        if !ctx.is_null() {
            (gtk.gtk_style_context_add_class)(ctx, b"must-seg-btn\0".as_ptr() as *const c_char);
            if active {
                (gtk.gtk_style_context_add_class)(
                    ctx,
                    b"must-seg-active\0".as_ptr() as *const c_char,
                );
            }
        }
        btn
    }

    unsafe fn add_menu_sep(gtk: &GtkSymbols, menu_vbox: *mut c_void) {
        let sep = (gtk.gtk_separator_new)(0);
        let ctx = (gtk.gtk_widget_get_style_context)(sep);
        if !ctx.is_null() {
            (gtk.gtk_style_context_add_class)(ctx, b"must-menu-sep\0".as_ptr() as *const c_char);
        }
        (gtk.gtk_box_pack_start)(menu_vbox, sep, 0, 0, 2);
    }

    unsafe fn clear_container(gtk: GtkSymbols, container: *mut c_void) {
        let children = (gtk.gtk_container_get_children)(container);
        let mut cur = children;
        while !cur.is_null() {
            let widget = (*cur).data;
            if !widget.is_null() {
                (gtk.gtk_container_remove)(container, widget);
            }
            cur = (*cur).next;
        }
        if !children.is_null() {
            (gtk.g_list_free)(children);
        }
    }

    unsafe fn prompt_text_dialog(title: &str, placeholder: &str) -> Option<String> {
        let gtk = {
            let guard = lock_session();
            guard.as_ref()?.gtk
        };
        let win = Self::shell_handles().window;
        let c_title = safe_cstr(title);
        let dlg = (gtk.gtk_dialog_new_with_buttons)(
            c_title.as_ptr(),
            win,
            3, // GTK_DIALOG_MODAL | GTK_DIALOG_DESTROY_WITH_PARENT
            b"Annulla\0".as_ptr() as *const c_char,
            0,
            b"Crea\0".as_ptr() as *const c_char,
            1,
            ptr::null(),
        );
        if dlg.is_null() {
            return None;
        }
        let dlg_ctx = (gtk.gtk_widget_get_style_context)(dlg);
        if !dlg_ctx.is_null() {
            (gtk.gtk_style_context_add_class)(dlg_ctx, b"must-dialog\0".as_ptr() as *const c_char);
        }
        let area = (gtk.gtk_dialog_get_content_area)(dlg);
        let entry = (gtk.gtk_entry_new)();
        let ent_ctx = (gtk.gtk_widget_get_style_context)(entry);
        if !ent_ctx.is_null() {
            (gtk.gtk_style_context_add_class)(
                ent_ctx,
                b"must-dialog-entry\0".as_ptr() as *const c_char,
            );
        }
        let c_ph = safe_cstr(placeholder);
        (gtk.gtk_entry_set_placeholder_text)(entry, c_ph.as_ptr());
        (gtk.gtk_widget_set_size_request)(entry, 360, -1);
        (gtk.gtk_box_pack_start)(area, entry, 0, 0, 10);
        (gtk.gtk_widget_show_all)(dlg);
        let resp = (gtk.gtk_dialog_run)(dlg);
        let result = if resp == 1 {
            let txt_p = (gtk.gtk_entry_get_text)(entry);
            if txt_p.is_null() {
                None
            } else {
                let s = CStr::from_ptr(txt_p).to_string_lossy().trim().to_string();
                if s.is_empty() {
                    None
                } else {
                    Some(s)
                }
            }
        } else {
            None
        };
        (gtk.gtk_widget_destroy)(dlg);
        result
    }

    fn show_themed_notice(dialog_title: &str, message: &str) {
        let gtk = {
            let guard = lock_session();
            match guard.as_ref() {
                Some(s) => s.gtk,
                None => return,
            }
        };
        let win = Self::shell_handles().window;
        unsafe {
            let c_title = safe_cstr(dialog_title);
            let dlg = (gtk.gtk_dialog_new_with_buttons)(
                c_title.as_ptr(),
                win,
                3,
                b"Chiudi\0".as_ptr() as *const c_char,
                0,
                b"OK\0".as_ptr() as *const c_char,
                1,
                ptr::null(),
            );
            if dlg.is_null() {
                return;
            }
            let dlg_ctx = (gtk.gtk_widget_get_style_context)(dlg);
            if !dlg_ctx.is_null() {
                (gtk.gtk_style_context_add_class)(
                    dlg_ctx,
                    b"must-dialog\0".as_ptr() as *const c_char,
                );
            }
            let area = (gtk.gtk_dialog_get_content_area)(dlg);
            let c_msg = safe_cstr(message);
            let lbl = (gtk.gtk_label_new)(c_msg.as_ptr());
            (gtk.gtk_widget_set_halign)(lbl, 1);
            (gtk.gtk_box_pack_start)(area, lbl, 0, 0, 12);
            (gtk.gtk_widget_set_size_request)(dlg, 380, -1);
            (gtk.gtk_widget_show_all)(dlg);
            (gtk.gtk_dialog_run)(dlg);
            (gtk.gtk_widget_destroy)(dlg);
        }
    }

    unsafe fn prompt_bookmark_dialog(
        dialog_title: &str,
        initial_title: &str,
        initial_url: &str,
    ) -> Option<(String, String)> {
        let gtk = {
            let guard = lock_session();
            guard.as_ref()?.gtk
        };
        let win = Self::shell_handles().window;
        let c_title = safe_cstr(dialog_title);
        let dlg = (gtk.gtk_dialog_new_with_buttons)(
            c_title.as_ptr(),
            win,
            3,
            b"Annulla\0".as_ptr() as *const c_char,
            0,
            b"Salva\0".as_ptr() as *const c_char,
            1,
            ptr::null(),
        );
        if dlg.is_null() {
            return None;
        }
        let dlg_ctx = (gtk.gtk_widget_get_style_context)(dlg);
        if !dlg_ctx.is_null() {
            (gtk.gtk_style_context_add_class)(dlg_ctx, b"must-dialog\0".as_ptr() as *const c_char);
        }
        let area = (gtk.gtk_dialog_get_content_area)(dlg);
        let lbl_t = (gtk.gtk_label_new)(b"Nome segnalibro\0".as_ptr() as *const c_char);
        (gtk.gtk_label_set_xalign)(lbl_t, 0.0);
        let lt_ctx = (gtk.gtk_widget_get_style_context)(lbl_t);
        if !lt_ctx.is_null() {
            (gtk.gtk_style_context_add_class)(
                lt_ctx,
                b"must-dialog-field-lbl\0".as_ptr() as *const c_char,
            );
        }
        let title_entry = (gtk.gtk_entry_new)();
        let c_it = safe_cstr(initial_title);
        (gtk.gtk_entry_set_text)(title_entry, c_it.as_ptr());
        (gtk.gtk_widget_set_size_request)(title_entry, 400, -1);

        let lbl_u = (gtk.gtk_label_new)(b"Indirizzo / URL\0".as_ptr() as *const c_char);
        (gtk.gtk_label_set_xalign)(lbl_u, 0.0);
        let lu_ctx = (gtk.gtk_widget_get_style_context)(lbl_u);
        if !lu_ctx.is_null() {
            (gtk.gtk_style_context_add_class)(
                lu_ctx,
                b"must-dialog-field-lbl\0".as_ptr() as *const c_char,
            );
        }
        let url_entry = (gtk.gtk_entry_new)();
        let c_iu = safe_cstr(initial_url);
        (gtk.gtk_entry_set_text)(url_entry, c_iu.as_ptr());
        (gtk.gtk_widget_set_size_request)(url_entry, 400, -1);

        (gtk.gtk_box_pack_start)(area, lbl_t, 0, 0, 2);
        (gtk.gtk_box_pack_start)(area, title_entry, 0, 0, 4);
        (gtk.gtk_box_pack_start)(area, lbl_u, 0, 0, 2);
        (gtk.gtk_box_pack_start)(area, url_entry, 0, 0, 6);
        (gtk.gtk_widget_show_all)(dlg);
        let resp = (gtk.gtk_dialog_run)(dlg);
        let result = if resp == 1 {
            let t_ptr = (gtk.gtk_entry_get_text)(title_entry);
            let u_ptr = (gtk.gtk_entry_get_text)(url_entry);
            let t = if t_ptr.is_null() {
                String::new()
            } else {
                CStr::from_ptr(t_ptr).to_string_lossy().trim().to_string()
            };
            let u = if u_ptr.is_null() {
                String::new()
            } else {
                CStr::from_ptr(u_ptr).to_string_lossy().trim().to_string()
            };
            if u.is_empty() {
                None
            } else {
                Some((if t.is_empty() { u.clone() } else { t }, u))
            }
        } else {
            None
        };
        (gtk.gtk_widget_destroy)(dlg);
        result
    }

    unsafe fn confirm_dialog(title: &str, message: &str) -> bool {
        let gtk = {
            let guard = lock_session();
            match guard.as_ref() {
                Some(s) => s.gtk,
                None => return false,
            }
        };
        let win = Self::shell_handles().window;
        let c_title = safe_cstr(title);
        let dlg = (gtk.gtk_dialog_new_with_buttons)(
            c_title.as_ptr(),
            win,
            3,
            b"Annulla\0".as_ptr() as *const c_char,
            0,
            b"Conferma\0".as_ptr() as *const c_char,
            1,
            ptr::null(),
        );
        if dlg.is_null() {
            return false;
        }
        let dlg_ctx = (gtk.gtk_widget_get_style_context)(dlg);
        if !dlg_ctx.is_null() {
            (gtk.gtk_style_context_add_class)(dlg_ctx, b"must-dialog\0".as_ptr() as *const c_char);
        }
        let area = (gtk.gtk_dialog_get_content_area)(dlg);
        if let Ok(c_msg) = CString::new(message) {
            let lbl = (gtk.gtk_label_new)(c_msg.as_ptr());
            if !lbl.is_null() {
                (gtk.gtk_box_pack_start)(area, lbl, 0, 0, 14);
            }
        }
        (gtk.gtk_widget_show_all)(dlg);
        let resp = (gtk.gtk_dialog_run)(dlg);
        (gtk.gtk_widget_destroy)(dlg);
        resp == 1
    }

    fn current_sidebar_mode() -> SidebarMode {
        match SIDEBAR_MODE.load(Ordering::SeqCst) {
            0 => SidebarMode::Pinned,
            2 => SidebarMode::Hidden,
            _ => SidebarMode::AutoHide,
        }
    }

    fn sync_sidebar_mode_ui() {
        let mode = Self::current_sidebar_mode();
        let gtk = {
            let guard = lock_session();
            match guard.as_ref() {
                Some(s) => s.gtk,
                None => return,
            }
        };
        let dock_rev = Self::shell_handles().dock_revealer;
        let rev = Self::shell_handles().revealer;
        let sensor = Self::shell_handles().edge_sensor;
        let pin_btn = Self::shell_handles().pin_btn;
        let seg_p = Self::shell_handles().seg_pinned;
        let seg_a = Self::shell_handles().seg_auto;
        let seg_h = Self::shell_handles().seg_hidden;

        unsafe {
            match mode {
                SidebarMode::Pinned => {
                    if !dock_rev.is_null() {
                        (gtk.gtk_revealer_set_reveal_child)(dock_rev, 1);
                    }
                    if !rev.is_null() {
                        (gtk.gtk_revealer_set_reveal_child)(rev, 1);
                    }
                    if !sensor.is_null() {
                        (gtk.gtk_widget_set_visible)(sensor, 0);
                    }
                }
                SidebarMode::AutoHide => {
                    if !dock_rev.is_null() {
                        (gtk.gtk_revealer_set_reveal_child)(dock_rev, 0);
                    }
                    if !sensor.is_null() {
                        (gtk.gtk_widget_set_visible)(sensor, 1);
                    }
                    if !ENTRY_FOCUSED.load(Ordering::SeqCst) && !rev.is_null() {
                        (gtk.gtk_revealer_set_reveal_child)(rev, 0);
                    }
                }
                SidebarMode::Hidden => {
                    if !dock_rev.is_null() {
                        (gtk.gtk_revealer_set_reveal_child)(dock_rev, 0);
                    }
                    if !rev.is_null() {
                        (gtk.gtk_revealer_set_reveal_child)(rev, 0);
                    }
                    if !sensor.is_null() {
                        (gtk.gtk_widget_set_visible)(sensor, 0);
                    }
                }
            }
            if !pin_btn.is_null() {
                let ctx = (gtk.gtk_widget_get_style_context)(pin_btn);
                if !ctx.is_null() {
                    if mode == SidebarMode::Pinned {
                        (gtk.gtk_style_context_add_class)(
                            ctx,
                            b"must-icon-btn-active\0".as_ptr() as *const c_char,
                        );
                    } else {
                        (gtk.gtk_style_context_remove_class)(
                            ctx,
                            b"must-icon-btn-active\0".as_ptr() as *const c_char,
                        );
                    }
                }
            }
            for (ptr_w, is_on) in [
                (seg_p, mode == SidebarMode::Pinned),
                (seg_a, mode == SidebarMode::AutoHide),
                (seg_h, mode == SidebarMode::Hidden),
            ] {
                if !ptr_w.is_null() {
                    let ctx = (gtk.gtk_widget_get_style_context)(ptr_w);
                    if !ctx.is_null() {
                        if is_on {
                            (gtk.gtk_style_context_add_class)(
                                ctx,
                                b"must-seg-active\0".as_ptr() as *const c_char,
                            );
                        } else {
                            (gtk.gtk_style_context_remove_class)(
                                ctx,
                                b"must-seg-active\0".as_ptr() as *const c_char,
                            );
                        }
                    }
                }
            }
            let win = Self::shell_handles().window;
            if !win.is_null() {
                (gtk.gtk_widget_queue_draw)(win);
            }
        }
    }

    fn update_window_title_dynamic(page_title: Option<&str>) {
        let handles = Self::shell_handles();
        if handles.window.is_null() {
            return;
        }
        let gtk = {
            let guard = lock_session();
            match guard.as_ref() {
                Some(s) => s.gtk,
                None => return,
            }
        };
        let display_title = match page_title.map(str::trim).filter(|s| !s.is_empty()) {
            Some(t) if !t.eq_ignore_ascii_case("IlPanda") => {
                let short: String = t.chars().take(72).collect();
                format!("{} — IlPanda", short)
            }
            _ => "IlPanda".to_string(),
        };
        unsafe {
            let c_t = safe_cstr(&display_title);
            (gtk.gtk_window_set_title)(handles.window, c_t.as_ptr());
            if !handles.titlebar_lbl.is_null() {
                (gtk.gtk_label_set_text)(handles.titlebar_lbl, c_t.as_ptr());
            }
        }
    }

    unsafe extern "C" fn on_win_minimize_clicked(_w: *mut c_void, _d: *mut c_void) {
        let win = Self::shell_handles().window;
        if win.is_null() {
            return;
        }
        let gtk = {
            let guard = lock_session();
            match guard.as_ref() {
                Some(s) => s.gtk,
                None => return,
            }
        };
        (gtk.gtk_window_iconify)(win);
    }

    unsafe extern "C" fn on_win_maximize_clicked(_w: *mut c_void, _d: *mut c_void) {
        let win = Self::shell_handles().window;
        if win.is_null() {
            return;
        }
        let gtk = {
            let guard = lock_session();
            match guard.as_ref() {
                Some(s) => s.gtk,
                None => return,
            }
        };
        if (gtk.gtk_window_is_maximized)(win) != 0 {
            (gtk.gtk_window_unmaximize)(win);
        } else {
            (gtk.gtk_window_maximize)(win);
        }
    }

    unsafe extern "C" fn on_win_close_clicked(_w: *mut c_void, _d: *mut c_void) {
        let win = Self::shell_handles().window;
        if win.is_null() {
            return;
        }
        let gtk = {
            let guard = lock_session();
            match guard.as_ref() {
                Some(s) => s.gtk,
                None => return,
            }
        };
        (gtk.gtk_window_close)(win);
    }

    unsafe extern "C" fn on_webview_title_changed(
        _webview_raw: *mut c_void,
        _pspec: *mut c_void,
        user_data: *mut c_void,
    ) {
        if !is_webview_live(user_data) {
            return;
        }
        let title_opt = {
            let mut guard = lock_session();
            let Some(session) = guard.as_mut() else {
                return;
            };
            let Some(ref wk) = session.webkit else {
                return;
            };
            let wv = WebViewHandle::from_raw(user_data);
            let t = wv.and_then(|h| wk.current_title(h));
            if let Some(ref title) = t {
                if let Some(active) = session.tabs.get_mut(session.active_tab_idx) {
                    active.title = title.clone();
                }
            }
            t
        };
        Self::update_window_title_dynamic(title_opt.as_deref());
    }

    fn tab_title_for_url(url: &str) -> String {
        if url.starts_with("panda://newtab") {
            return "Nuova scheda".to_string();
        }
        if url.starts_with("panda://settings") {
            return "Impostazioni".to_string();
        }
        if url.starts_with("panda://profiles") {
            return "Profili".to_string();
        }
        if url.starts_with("panda://extensions") {
            return "Estensioni".to_string();
        }
        if url.starts_with("panda://permissions") {
            return "Permessi".to_string();
        }
        if url.starts_with("panda://vault") {
            return "Cassaforte".to_string();
        }
        if url.starts_with("panda://about") {
            return "Informazioni".to_string();
        }
        if url.starts_with("panda://onboarding") || url.starts_with("panda://welcome") {
            return "Benvenuto".to_string();
        }
        if url.starts_with("panda://webapps") {
            return "WebApp".to_string();
        }
        if url.starts_with("panda://adblock")
            || url.starts_with("panda://shield")
            || url.starts_with("panda://security")
        {
            return "AdBlock".to_string();
        }
        if url.starts_with("panda://downloads") {
            return "Download".to_string();
        }
        if let Ok(parsed) = url::Url::parse(url) {
            if let Some(host) = parsed.host_str() {
                return host.trim_start_matches("www.").to_string();
            }
        }
        url.chars().take(22).collect()
    }

    fn sync_tab_layout_ui() {
        let handles = Self::shell_handles();
        let (gtk, is_horizontal) = {
            let guard = lock_session();
            match guard.as_ref() {
                Some(s) => (
                    s.gtk,
                    s.config.appearance.tab_layout == TabLayout::Horizontal,
                ),
                None => return,
            }
        };
        let visible_chrome = CHROME_VISIBLE.load(Ordering::SeqCst);
        unsafe {
            if !handles.tab_bar.is_null() {
                (gtk.gtk_widget_set_visible)(
                    handles.tab_bar,
                    if visible_chrome && is_horizontal {
                        1
                    } else {
                        0
                    },
                );
            }
            if !handles.tabs_container.is_null() {
                (gtk.gtk_widget_set_visible)(
                    handles.tabs_container,
                    if !is_horizontal { 1 } else { 0 },
                );
            }
        }
    }

    fn rebuild_tabs_ui() {
        if !CHROME_VISIBLE.load(Ordering::SeqCst) {
            SIDEBAR_DIRTY.store(true, Ordering::SeqCst);
            return;
        }
        let handles = Self::shell_handles();
        let guard = lock_session();
        let session = match guard.as_ref() {
            Some(s) => s,
            None => return,
        };
        let gtk = session.gtk;
        let is_horizontal = session.config.appearance.tab_layout == TabLayout::Horizontal;
        let container = if is_horizontal {
            handles.tab_bar
        } else {
            handles.tabs_container
        };
        if container.is_null() {
            return;
        }

        unsafe {
            Self::clear_container(gtk, container);
            if !is_horizontal && !handles.tab_bar.is_null() {
                Self::clear_container(gtk, handles.tab_bar);
            }
            if is_horizontal && !handles.tabs_container.is_null() {
                Self::clear_container(gtk, handles.tabs_container);
            }

            for (idx, tab) in session.tabs.iter().enumerate() {
                if tab.space_id != session.active_space {
                    continue;
                }
                let row = (gtk.gtk_box_new)(0, 4);
                let is_active = idx == session.active_tab_idx;
                let is_suspended = matches!(tab.state, TabState::Suspended { .. });
                let raw_title: String = tab
                    .title
                    .chars()
                    .take(if is_horizontal { 16 } else { 18 })
                    .collect();
                let short_title = if is_suspended {
                    format!("• {}", raw_title)
                } else {
                    raw_title
                };
                let tooltip = if is_suspended {
                    format!("{} (Sospesa — clicca per riattivare)", tab.current_url)
                } else {
                    tab.current_url.clone()
                };
                let btn_tab = Self::make_icon_label_btn(
                    &gtk,
                    if tab.current_url.starts_with("panda://") {
                        "emblem-system-symbolic"
                    } else {
                        "applications-internet-symbolic"
                    },
                    &short_title,
                    if is_active {
                        "must-tab-active"
                    } else {
                        "must-tab-inactive"
                    },
                    &tooltip,
                );

                let btn_close =
                    (gtk.gtk_button_new_with_label)(b"\xC3\x97\0".as_ptr() as *const c_char);
                let c_ctx = (gtk.gtk_widget_get_style_context)(btn_close);
                if !c_ctx.is_null() {
                    (gtk.gtk_style_context_add_class)(
                        c_ctx,
                        b"must-tab-close\0".as_ptr() as *const c_char,
                    );
                }

                (gtk.gtk_box_pack_start)(
                    row,
                    btn_tab,
                    !is_horizontal as c_int,
                    !is_horizontal as c_int,
                    0,
                );
                (gtk.gtk_box_pack_end)(row, btn_close, 0, 0, 0);
                (gtk.gtk_box_pack_start)(container, row, 0, 0, 0);

                let idx_ptr = idx as *mut c_void;
                (gtk.g_signal_connect_data)(
                    btn_tab,
                    b"clicked\0".as_ptr() as *const c_char,
                    Self::on_select_tab_clicked,
                    idx_ptr,
                    ptr::null_mut(),
                    0,
                );
                (gtk.g_signal_connect_data)(
                    btn_close,
                    b"clicked\0".as_ptr() as *const c_char,
                    Self::on_close_tab_clicked,
                    idx_ptr,
                    ptr::null_mut(),
                    0,
                );
            }

            if is_horizontal {
                let btn_plus =
                    Self::make_sym_btn(&gtk, "tab-new-symbolic", "Nuova scheda (Ctrl+T)");
                (gtk.gtk_box_pack_start)(container, btn_plus, 0, 0, 2);
                (gtk.g_signal_connect_data)(
                    btn_plus,
                    b"clicked\0".as_ptr() as *const c_char,
                    Self::on_new_tab_clicked,
                    ptr::null_mut(),
                    ptr::null_mut(),
                    0,
                );
            }

            (gtk.gtk_widget_show_all)(container);
        }
    }

    fn rebuild_sidebar_workspace_ui() {
        if !CHROME_VISIBLE.load(Ordering::SeqCst) {
            SIDEBAR_DIRTY.store(true, Ordering::SeqCst);
            return;
        }
        let ws_box = Self::shell_handles().workspaces_box;
        let bm_box = Self::shell_handles().bookmarks_box;
        let top_btn = Self::shell_handles().profile_top_btn;
        let top_lbl = Self::shell_handles().profile_top_lbl;

        let guard = lock_session();
        let session = match guard.as_ref() {
            Some(s) => s,
            None => return,
        };
        let gtk = session.gtk;
        let prof_opt = session.workspace.active_profile();
        let prof_is_temp = prof_opt.map(|p| p.is_temporary).unwrap_or(false);
        let prof_display = match prof_opt {
            Some(prof) if prof.is_temporary => format!("{} (RAM)", prof.name),
            Some(prof) => prof.name.clone(),
            None => "Ospite".to_string(),
        };

        unsafe {
            if !top_lbl.is_null() {
                if let Ok(c_p) = CString::new(prof_display.as_str()) {
                    (gtk.gtk_label_set_text)(top_lbl, c_p.as_ptr());
                }
            }
            if !top_btn.is_null() {
                let ctx = (gtk.gtk_widget_get_style_context)(top_btn);
                if !ctx.is_null() {
                    if prof_is_temp {
                        (gtk.gtk_style_context_add_class)(
                            ctx,
                            b"must-profile-temp-badge\0".as_ptr() as *const c_char,
                        );
                    } else {
                        (gtk.gtk_style_context_remove_class)(
                            ctx,
                            b"must-profile-temp-badge\0".as_ptr() as *const c_char,
                        );
                    }
                }
            }

            if !ws_box.is_null() {
                Self::clear_container(gtk, ws_box);
                if let Some(prof) = prof_opt {
                    for (idx, ws) in prof.workspaces.iter().enumerate() {
                        let is_act = ws.id == prof.active_workspace_id;
                        let btn = Self::make_icon_label_btn(
                            &gtk,
                            &ws.icon_name,
                            &ws.name,
                            if is_act {
                                "must-ws-btn must-ws-active"
                            } else {
                                "must-ws-btn"
                            },
                            &format!("Passa alla sezione {}", ws.name),
                        );
                        if is_act {
                            let b_ctx = (gtk.gtk_widget_get_style_context)(btn);
                            if !b_ctx.is_null() {
                                (gtk.gtk_style_context_add_class)(
                                    b_ctx,
                                    b"must-ws-active\0".as_ptr() as *const c_char,
                                );
                            }
                        }
                        (gtk.gtk_box_pack_start)(ws_box, btn, 0, 0, 0);
                        (gtk.g_signal_connect_data)(
                            btn,
                            b"clicked\0".as_ptr() as *const c_char,
                            Self::on_select_workspace_clicked,
                            idx as *mut c_void,
                            ptr::null_mut(),
                            0,
                        );
                    }
                }
                (gtk.gtk_widget_show_all)(ws_box);
            }

            if !bm_box.is_null() {
                Self::clear_container(gtk, bm_box);
                if let Some(prof) = prof_opt {
                    for (f_idx, fld) in prof.folders.iter().enumerate() {
                        let fld_icon = if fld.collapsed {
                            "folder-symbolic"
                        } else {
                            "folder-open-symbolic"
                        };
                        let btn_fld = Self::make_icon_label_btn(
                            &gtk,
                            fld_icon,
                            &format!("{} ({})", fld.name, fld.bookmarks.len()),
                            "must-folder-btn",
                            "Espandi o comprimi cartella",
                        );
                        (gtk.gtk_box_pack_start)(bm_box, btn_fld, 0, 0, 0);
                        (gtk.g_signal_connect_data)(
                            btn_fld,
                            b"clicked\0".as_ptr() as *const c_char,
                            Self::on_toggle_folder_clicked,
                            f_idx as *mut c_void,
                            ptr::null_mut(),
                            0,
                        );

                        if !fld.collapsed {
                            for (b_idx, bm) in fld.bookmarks.iter().enumerate() {
                                let row = (gtk.gtk_box_new)(0, 2);
                                let short_bm: String = bm.title.chars().take(18).collect();
                                let btn_bm = Self::make_icon_label_btn(
                                    &gtk,
                                    "emblem-favorite-symbolic",
                                    &short_bm,
                                    "must-bm-btn",
                                    &bm.url,
                                );
                                let btn_edit = (gtk.gtk_button_new_with_label)(
                                    "\u{270E}\0".as_ptr() as *const c_char,
                                );
                                let e_ctx = (gtk.gtk_widget_get_style_context)(btn_edit);
                                if !e_ctx.is_null() {
                                    (gtk.gtk_style_context_add_class)(
                                        e_ctx,
                                        b"must-tab-close\0".as_ptr() as *const c_char,
                                    );
                                }
                                let c_etip = safe_cstr("Modifica segnalibro");
                                (gtk.gtk_widget_set_tooltip_text)(btn_edit, c_etip.as_ptr());
                                let btn_del = (gtk.gtk_button_new_with_label)(
                                    b"\xC3\x97\0".as_ptr() as *const c_char,
                                );
                                let d_ctx = (gtk.gtk_widget_get_style_context)(btn_del);
                                if !d_ctx.is_null() {
                                    (gtk.gtk_style_context_add_class)(
                                        d_ctx,
                                        b"must-tab-close\0".as_ptr() as *const c_char,
                                    );
                                }
                                let packed = ((f_idx << 16) | (b_idx & 0xFFFF)) as *mut c_void;
                                (gtk.gtk_box_pack_start)(row, btn_bm, 1, 1, 0);
                                (gtk.gtk_box_pack_end)(row, btn_del, 0, 0, 0);
                                (gtk.gtk_box_pack_end)(row, btn_edit, 0, 0, 0);
                                (gtk.gtk_box_pack_start)(bm_box, row, 0, 0, 0);
                                (gtk.g_signal_connect_data)(
                                    btn_bm,
                                    b"clicked\0".as_ptr() as *const c_char,
                                    Self::on_open_bookmark_clicked,
                                    packed,
                                    ptr::null_mut(),
                                    0,
                                );
                                (gtk.g_signal_connect_data)(
                                    btn_edit,
                                    b"clicked\0".as_ptr() as *const c_char,
                                    Self::on_edit_bookmark_clicked,
                                    packed,
                                    ptr::null_mut(),
                                    0,
                                );
                                (gtk.g_signal_connect_data)(
                                    btn_del,
                                    b"clicked\0".as_ptr() as *const c_char,
                                    Self::on_remove_bookmark_clicked,
                                    packed,
                                    ptr::null_mut(),
                                    0,
                                );
                            }
                        }
                    }
                }
                (gtk.gtk_widget_show_all)(bm_box);
            }
        }
    }

    fn apply_theme_css(config: &MasterConfig, url: &str) {
        let css_provider = Self::shell_handles().css_provider;
        if css_provider.is_null() {
            return;
        }
        let (gtk, live_color) = {
            let guard = lock_session();
            match guard.as_ref() {
                Some(s) => (s.gtk, s.live_site_color),
                None => return,
            }
        };
        let use_dynamic = config.appearance.chrome_color_mode == ChromeColorMode::DynamicSite;
        let site_color = if use_dynamic {
            live_color.unwrap_or_else(|| AdaptiveChromaticEngine::extract_site_color_from_url(url))
        } else {
            RgbColor::new(0x16, 0x19, 0x24)
        };
        let effective_mode = if use_dynamic {
            &config.appearance.theme_mode
        } else if matches!(config.appearance.theme_mode, ThemeMode::Adaptive) {
            &ThemeMode::MustSlate
        } else {
            &config.appearance.theme_mode
        };
        let palette = AdaptiveChromaticEngine::resolve_theme(effective_mode, site_color);
        let css = palette.generate_gtk_css_with_options(
            config.appearance.viewport_border_radius_px,
            config.appearance.liquid_glass_enabled,
        );

        if let Ok(mut last) = LAST_GTK_CSS.lock() {
            if *last == css {
                return;
            }
            *last = css.clone();
        }

        // Release SESSION mutex BEFORE calling GTK CSS APIs (avoids re-entrancy deadlocks)
        let c_css = safe_cstr(&css);
        unsafe {
            (gtk.gtk_css_provider_load_from_data)(
                css_provider,
                c_css.as_ptr(),
                -1,
                ptr::null_mut(),
            );
        }
    }

    fn prepare_injection_plan(
        session: &mut BrowserSession,
        webview: WebViewHandle,
        destination: &str,
    ) -> Option<InjectionPlan> {
        let ext_list = session.ext_mgr.list_extensions();
        let ext_count = ext_list.len();
        let is_store_detail = destination.contains("chromewebstore.google.com/detail/")
            || destination.contains("chrome.google.com/webstore/detail/")
            || (destination.contains("addons.mozilla.org/") && destination.contains("/addon/"));

        let smart_dark = session.config.appearance.force_smart_dark_mode
            && !session
                .config
                .appearance
                .night_mode_exclusions
                .iter()
                .any(|ex| destination.contains(ex.as_str()));
        let liquid_glass = session.config.appearance.liquid_glass_enabled;
        let shield_on =
            session.config.privacy.must_shield_enabled && session.config.privacy.adblock_enabled;
        let priv_sig = format!(
            "sh={}|af={}|wr={}|ua={}|aa={}|dl={}|sl={}|vb={}|lg={}",
            shield_on,
            session.config.privacy.anti_fingerprinting,
            session.config.privacy.webrtc_ip_leak_protection,
            session.config.privacy.normalize_user_agent,
            session.config.privacy.anti_audio_fingerprint,
            session.config.media.download_enabled,
            session.config.media.subtitles_language,
            session.config.media.volume_boost_max,
            liquid_glass,
        );
        let cache_key = if destination.starts_with("panda://") {
            "panda://".to_string()
        } else if is_store_detail {
            format!(
                "{}|dark={}|{}",
                destination.split('?').next().unwrap_or(destination),
                smart_dark,
                priv_sig
            )
        } else {
            format!(
                "{}|dark={}|{}",
                Self::origin_key_from_url(destination),
                smart_dark,
                priv_sig
            )
        };

        let tab_id = session
            .tabs
            .get(session.active_tab_idx)
            .map(|t| t.id.clone())
            .unwrap_or_else(|| "tab-1".to_string());
        if let Some((cached_key, cached_ext)) = session.injected_tab_cache.get(&tab_id) {
            if *cached_key == cache_key && *cached_ext == ext_count {
                return None;
            }
        }
        session
            .injected_tab_cache
            .insert(tab_id, (cache_key.clone(), ext_count));
        session.last_injected_origin = cache_key;
        session.last_ext_count = ext_count;

        let webkit = session.webkit.clone()?;
        let zoom_percent = session.config.appearance.page_zoom_percent;

        if destination.starts_with("panda://") {
            return Some(InjectionPlan {
                webkit,
                webview,
                is_internal: true,
                zoom_percent,
                shield_on: false,
                content_filter: None,
                fp_js: None,
                perm_js: None,
                vp_js: None,
                ctx_js: None,
                smart_dark: false,
                allow_dns_prefetch: false,
                is_store_detail: false,
                prefetch_host: None,
                ext_css: Vec::new(),
                ext_js_start: Vec::new(),
                ext_js_end: Vec::new(),
            });
        }

        let content_filter = if shield_on {
            let dnr_rules = session.ext_mgr.to_content_blocker_rules();
            let cb_json = session
                .must_engine
                .shield
                .to_content_blocker_json(&dnr_rules);
            let mut hasher = DefaultHasher::new();
            cb_json.hash(&mut hasher);
            let filter_hash = hasher.finish();
            let wv_key = webview.as_raw() as usize;
            let needs_apply = session.compiled_filter_hash != filter_hash
                || !session.filter_applied_views.contains(&wv_key);
            if needs_apply {
                if session.compiled_filter_hash != filter_hash {
                    session.compiled_filter_hash = filter_hash;
                    session.filter_applied_views.clear();
                }
                session.filter_applied_views.insert(wv_key);
                Some((
                    session.data_dir.join("content_filters"),
                    format!("ilpanda_cb_{:016x}", filter_hash),
                    cb_json,
                ))
            } else {
                None
            }
        } else {
            None
        };

        let fp_js = Some(MustAntiFingerprintEngine::build_fortress_script(
            session.config.privacy.anti_fingerprinting,
            session.config.privacy.webrtc_ip_leak_protection,
            session.config.privacy.normalize_user_agent,
            session.config.privacy.anti_audio_fingerprint,
        ));

        let is_web = destination.starts_with("http://") || destination.starts_with("https://");
        let (perm_js, vp_js, ctx_js, prefetch_host) = if is_web {
            let origin_key = Self::origin_key_from_url(destination);
            let perms = session
                .permissions_map
                .get(&origin_key)
                .cloned()
                .unwrap_or_default();
            let p_js = PermissionInterceptor::generate_permission_enforcement_js(&perms);
            let target_lang = if session.config.media.subtitles_language == "auto" {
                session.config.general.translation_target_lang.as_str()
            } else {
                session.config.media.subtitles_language.as_str()
            };
            let packs_json = session
                .translator_mgr
                .export_packs_json_for_target(target_lang);
            let player_js = MustEngine::generate_advanced_video_player_script(
                session.config.media.speed_min,
                session.config.media.speed_max,
                session.config.media.speed_remember_per_site,
                session.config.media.volume_boost_max,
                session.config.media.subtitles_enabled,
                &session.config.media.subtitles_language,
                session.config.media.download_enabled,
                &packs_json,
            );
            let ctx_unlocked = session.session_unlocked_ctx_origins.contains(&origin_key)
                || session
                    .config
                    .context_menu
                    .allowed_origins
                    .iter()
                    .any(|o| o == &origin_key);
            let detected = session
                .tabs
                .get(session.active_tab_idx)
                .and_then(|t| session.ctx_guards.get(&t.id))
                .and_then(|g| g.detected_level);
            let ctx_script = if session.config.context_menu.smart_unblock_enabled || ctx_unlocked {
                Some(MustEngine::generate_context_menu_guard_script(
                    ctx_unlocked,
                    detected,
                ))
            } else {
                None
            };
            let pf = if !session.config.privacy.zero_telemetry {
                url::Url::parse(destination)
                    .ok()
                    .and_then(|u| u.host_str().map(str::to_string))
            } else {
                None
            };
            (Some(p_js), Some(player_js), ctx_script, pf)
        } else {
            (None, None, None, None)
        };

        let ext_bundle = session.ext_mgr.get_injections_for_url(destination);
        let ext_js_start = ext_bundle
            .js_document_start
            .into_iter()
            .zip(
                ext_bundle
                    .js_start_all_frames
                    .into_iter()
                    .chain(std::iter::repeat(false)),
            )
            .collect();
        let ext_js_end = ext_bundle
            .js_document_end
            .into_iter()
            .zip(
                ext_bundle
                    .js_end_all_frames
                    .into_iter()
                    .chain(std::iter::repeat(false)),
            )
            .collect();

        Some(InjectionPlan {
            webkit,
            webview,
            is_internal: false,
            zoom_percent,
            shield_on,
            content_filter,
            fp_js,
            perm_js,
            vp_js,
            ctx_js,
            smart_dark: is_web && smart_dark,
            allow_dns_prefetch: is_web && !session.config.privacy.zero_telemetry,
            is_store_detail: is_web && is_store_detail,
            prefetch_host,
            ext_css: ext_bundle.css,
            ext_js_start,
            ext_js_end,
        })
    }

    /// Applies an `InjectionPlan` strictly WITH `SESSION` UNLOCKED so
    /// `compile_and_apply_content_filter` pumping `g_main_context_iteration`
    /// can never re-entrantly deadlock on `SESSION`.
    fn apply_injection_plan(plan: InjectionPlan) {
        let webkit = &plan.webkit;
        let webview = plan.webview;
        if !webkit.reset_content_injections(webview) {
            return;
        }
        if plan.is_internal {
            webkit.remove_all_content_filters(webview);
            webkit.set_zoom_percent(webview, plan.zoom_percent);
            return;
        }
        if plan.shield_on {
            webkit.add_user_style_sheet(webview, MustShieldEngine::cosmetic_css());
            webkit.add_user_script(
                webview,
                MustShieldEngine::telemetry_neutralizer_js(),
                true,
                false,
            );
            if let Some((filter_dir, filter_id, cb_json)) = plan.content_filter {
                let _ = webkit.compile_and_apply_content_filter(
                    webview,
                    &filter_dir,
                    &filter_id,
                    &cb_json,
                );
            }
        } else {
            webkit.remove_all_content_filters(webview);
        }

        if let Some(fp_js) = plan.fp_js {
            webkit.add_user_script(webview, &fp_js, true, false);
        }
        if let Some(perm_js) = plan.perm_js {
            webkit.add_user_script(webview, &perm_js, true, false);
            webkit.add_user_script(
                webview,
                MustEngine::generate_page_accelerator_script_with_prefetch(plan.allow_dns_prefetch),
                true,
                true,
            );
            webkit.add_user_script(webview, MustEngine::generate_media_pip_script(), true, true);
        }
        if let Some(vp_js) = plan.vp_js {
            webkit.add_user_script_isolated(
                webview,
                &vp_js,
                "ilpanda_media",
                true,
                true,
                &["http://*/*", "https://*/*"],
            );
        }
        if let Some(ctx_js) = plan.ctx_js {
            webkit.add_user_script_isolated(
                webview,
                &ctx_js,
                "ilpanda_ctx",
                true,
                false,
                &["http://*/*", "https://*/*"],
            );
        }
        if plan.smart_dark {
            webkit.add_user_script(
                webview,
                MustEngine::generate_smart_dark_mode_script(),
                true,
                true,
            );
        }
        // Removed injected top blur band from web pages (eliminates dark halo & 4K/160Hz GPU lag).
        webkit.add_user_script(
            webview,
            MustEngine::generate_chrome_autohide_script(),
            true,
            false,
        );
        let frame_bg_hex = {
            let guard = lock_session();
            guard
                .as_ref()
                .map(|s| {
                    let pal = AdaptiveChromaticEngine::resolve_theme(
                        &s.config.appearance.theme_mode,
                        s.live_site_color.unwrap_or_else(|| {
                            AdaptiveChromaticEngine::extract_site_color_from_url("")
                        }),
                    );
                    (
                        pal.toolbar_bg,
                        s.config.appearance.viewport_border_radius_px,
                    )
                })
                .unwrap_or_else(|| ("#101219".to_string(), 10))
        };
        let corner_js = MustEngine::generate_corner_mask_script(&frame_bg_hex.0, frame_bg_hex.1);
        webkit.add_user_script(webview, &corner_js, true, true);
        let shield_stealth_js = MustShieldEngine::generate_stealth_anti_detect_script(
            ilpanda_engine::ShieldFilterLevel::Optimal,
            true,
        );
        webkit.add_user_script(webview, &shield_stealth_js, true, true);
        webkit.add_user_script(
            webview,
            MustEngine::generate_theme_color_extractor_script(),
            true,
            true,
        );
        webkit.add_user_script(webview, MustEngine::generate_drm_probe_script(), true, true);
        if plan.is_store_detail {
            let store_banner_js = r##"(function(){
if(document.getElementById('__ilpanda_store_bar'))return;
var b=document.createElement('a');
b.id='__ilpanda_store_bar';
b.textContent='+ Aggiungi a IlPanda';
b.href='panda://action/install-store?url='+encodeURIComponent(window.location.href);
b.style.cssText='position:fixed;bottom:22px;right:22px;z-index:2147483647;background:#7B8CFF;color:#fff;font-family:system-ui,sans-serif;font-weight:700;font-size:14px;padding:11px 18px;border-radius:999px;text-decoration:none;box-shadow:0 8px 28px rgba(0,0,0,0.45);';
document.body&&document.body.appendChild(b);
})();"##;
            webkit.add_user_script(webview, store_banner_js, true, true);
        }
        if let Some(host) = plan.prefetch_host {
            if let Some(ctx) = Self::shell_handles()
                .current_context
                .or_else(|| webkit.default_context())
            {
                webkit.prefetch_dns(ctx, &host);
            }
        }
        for css in plan.ext_css {
            webkit.add_user_style_sheet(webview, &css);
        }
        // H-07: Isolate third-party extension scripts from the page's main JS world
        for (js, all_frames) in plan.ext_js_start {
            webkit.add_user_script_isolated(
                webview,
                &js,
                "ilpanda_ext",
                all_frames,
                false,
                &["http://*/*", "https://*/*"],
            );
        }
        for (js, all_frames) in plan.ext_js_end {
            webkit.add_user_script_isolated(
                webview,
                &js,
                "ilpanda_ext",
                all_frames,
                true,
                &["http://*/*", "https://*/*"],
            );
        }

        webkit.set_zoom_percent(webview, plan.zoom_percent);
        webkit.disable_page_cache(webview);
    }

    fn play_ui_sound() {
        let (en, vol) = {
            let guard = lock_session();
            guard
                .as_ref()
                .map(|s| {
                    (
                        s.config.audio.ui_sounds_enabled,
                        s.config.audio.ui_sounds_volume,
                    )
                })
                .unwrap_or((false, 0.0))
        };
        audio_ui::play_ui_click(en, vol);
    }

    unsafe extern "C" fn on_window_focus_out(
        _w: *mut c_void,
        _ev: *mut c_void,
        _d: *mut c_void,
    ) -> c_int {
        let mut guard = lock_session();
        if let Some(session) = guard.as_mut() {
            for st in session.ctx_guards.values_mut() {
                st.reset();
            }
        }
        0
    }

    unsafe extern "C" fn on_ctx_script_message(
        _cm: *mut c_void,
        js_result: *mut c_void,
        user_data: *mut c_void,
    ) {
        if !is_webview_live(user_data)
            && !Self::shell_handles()
                .webview
                .map(|w| is_webview_live(w.as_raw()))
                .unwrap_or(false)
        {
            return;
        }
        let webkit = {
            let guard = lock_session();
            match guard.as_ref().and_then(|s| s.webkit.clone()) {
                Some(wk) => wk,
                None => return,
            }
        };
        if !is_webview_live(user_data) {
            return;
        }
        let Some(wv) = WebViewHandle::from_raw(user_data) else {
            return;
        };
        let cur_uri = webkit.current_uri(wv).unwrap_or_default();
        if !(cur_uri.starts_with("http://") || cur_uri.starts_with("https://")) {
            return;
        }
        let origin = Self::origin_key_from_url(&cur_uri);
        let Some(raw_json) = webkit.runtime().extract_js_result_string(js_result) else {
            return;
        };
        let Ok(payload) = serde_json::from_str::<serde_json::Value>(&raw_json) else {
            return;
        };
        if payload["action"].as_str() != Some("blocked") {
            return;
        }
        let level = BlockTechnique::from_tag(payload["level"].as_str().unwrap_or("L2"));
        let show_banner = {
            let mut guard = lock_session();
            let Some(session) = guard.as_mut() else {
                return;
            };
            if !session.config.context_menu.smart_unblock_enabled {
                return;
            }
            let already_unlocked = session.session_unlocked_ctx_origins.contains(&origin)
                || session
                    .config
                    .context_menu
                    .allowed_origins
                    .iter()
                    .any(|o| o == &origin);
            if already_unlocked {
                return;
            }
            let tab_id = session
                .tabs
                .get(session.active_tab_idx)
                .map(|t| t.id.clone())
                .unwrap_or_else(|| "tab-1".to_string());
            let thresh = session.config.context_menu.trigger_click_count;
            let triggered = session
                .ctx_guards
                .entry(tab_id)
                .or_default()
                .record_blocked_click(&origin, level, thresh);
            if triggered {
                session.pending_ctx_origin = Some((origin.clone(), level));
                Some(session.gtk)
            } else {
                None
            }
        };
        if let Some(gtk) = show_banner {
            let handles = Self::shell_handles();
            if !handles.ctx_banner_lbl.is_null() {
                let msg = format!(
                    "Questo sito ({}) ha disabilitato il tasto destro. Vuoi sbloccarlo?",
                    origin
                );
                if let Ok(c_msg) = CString::new(msg) {
                    (gtk.gtk_label_set_text)(handles.ctx_banner_lbl, c_msg.as_ptr());
                }
            }
            if !handles.ctx_banner.is_null() {
                (gtk.gtk_widget_set_visible)(handles.ctx_banner, 1);
            }
        }
    }

    unsafe extern "C" fn on_ctx_unlock_session_clicked(_w: *mut c_void, _d: *mut c_void) {
        Self::play_ui_sound();
        Self::apply_ctx_unblock_choice(false);
    }

    unsafe extern "C" fn on_ctx_unlock_always_clicked(_w: *mut c_void, _d: *mut c_void) {
        Self::play_ui_sound();
        Self::apply_ctx_unblock_choice(true);
    }

    unsafe extern "C" fn on_ctx_ignore_clicked(_w: *mut c_void, _d: *mut c_void) {
        Self::play_ui_sound();
        let gtk = {
            let mut guard = lock_session();
            let Some(s) = guard.as_mut() else {
                return;
            };
            s.pending_ctx_origin = None;
            s.gtk
        };
        let b = Self::shell_handles().ctx_banner;
        if !b.is_null() {
            (gtk.gtk_widget_set_visible)(b, 0);
        }
    }

    unsafe fn apply_ctx_unblock_choice(persist: bool) {
        let (gtk, wk_opt, level, reload_needed) = {
            let mut guard = lock_session();
            let Some(session) = guard.as_mut() else {
                return;
            };
            let Some((origin, lvl)) = session.pending_ctx_origin.take() else {
                return;
            };
            session.session_unlocked_ctx_origins.insert(origin.clone());
            if persist
                && !session
                    .config
                    .context_menu
                    .allowed_origins
                    .iter()
                    .any(|o| o == &origin)
            {
                session.config.context_menu.allowed_origins.push(origin);
                let _ = session.config.save_to_file(&session.config_path);
            }
            // M-27: Immediately invalidate injection cache
            Self::invalidate_all_injections(session);
            (
                session.gtk,
                session.webkit.clone(),
                lvl,
                matches!(
                    lvl,
                    BlockTechnique::PointerIntercept | BlockTechnique::StrictAntiTamper
                ),
            )
        };
        let b = Self::shell_handles().ctx_banner;
        if !b.is_null() {
            (gtk.gtk_widget_set_visible)(b, 0);
        }
        if let (Some(wv), Some(webkit)) = (Self::shell_handles().webview, wk_opt.as_ref()) {
            let js = MustEngine::generate_context_menu_guard_script(true, Some(level));
            webkit.run_javascript_in_world(wv, &js, "ilpanda_ctx");
            if reload_needed {
                webkit.reload(wv);
            }
        }
    }

    unsafe extern "C" fn on_vault_script_message(
        _cm: *mut c_void,
        js_result: *mut c_void,
        user_data: *mut c_void,
    ) {
        if !is_webview_live(user_data)
            && !Self::shell_handles()
                .webview
                .map(|w| is_webview_live(w.as_raw()))
                .unwrap_or(false)
        {
            return;
        }
        let webkit = {
            let guard = lock_session();
            match guard.as_ref().and_then(|s| s.webkit.clone()) {
                Some(wk) => wk,
                None => return,
            }
        };
        if !is_webview_live(user_data) {
            return;
        }
        let Some(wv) = WebViewHandle::from_raw(user_data) else {
            return;
        };
        let cur_uri = webkit.current_uri(wv).unwrap_or_default();
        if !Self::is_internal_webview_uri(&cur_uri) {
            eprintln!(
                "🛡️ Security Block: Rejected ilpandaVault IPC from non-internal origin '{}'",
                cur_uri
            );
            return;
        }
        let Some(raw_json) = webkit.runtime().extract_js_result_string(js_result) else {
            return;
        };
        let Ok(payload) = serde_json::from_str::<serde_json::Value>(&raw_json) else {
            return;
        };
        let action = payload["action"].as_str().unwrap_or("");
        match action {
            "setup" => {
                let mode = payload["mode"].as_str().unwrap_or("master_password");
                let password = payload["password"].as_str().unwrap_or("");
                {
                    let mut guard = lock_session();
                    if let Some(session) = guard.as_mut() {
                        Self::vault_setup_locked(session, mode, password);
                    }
                }
                Self::load_url_into_active_viewport("panda://vault", None);
            }
            "unlock" => {
                let password = payload["password"].as_str().unwrap_or("");
                {
                    let mut guard = lock_session();
                    if let Some(session) = guard.as_mut() {
                        Self::vault_unlock_locked(session, password);
                    }
                }
                Self::load_url_into_active_viewport("panda://vault", None);
            }
            "add" => {
                let domain = payload["domain"].as_str().unwrap_or("").trim().to_string();
                let user = payload["user"].as_str().unwrap_or("").trim().to_string();
                let pass = payload["pass"].as_str().unwrap_or("").to_string();
                if !domain.is_empty() && !user.is_empty() && !pass.is_empty() {
                    let mut guard = lock_session();
                    if let Some(session) = guard.as_mut() {
                        if session.vault_key.is_some() {
                            session.last_vault_activity = Instant::now();
                            let next_num = session.vault_entries.len() + 1;
                            session.vault_entries.push(VaultEntryView {
                                id: format!("v-{}-{}", Self::chrono_fallback_id(), next_num),
                                domain,
                                username: user,
                                password: pass,
                            });
                            Self::save_vault_to_disk(session);
                            session.vault_error = None;
                        }
                    }
                }
                Self::load_url_into_active_viewport("panda://vault", None);
            }
            "reveal" => {
                let id = payload["id"].as_str().unwrap_or("");
                let pwd_opt = {
                    let mut guard = lock_session();
                    guard.as_mut().and_then(|session| {
                        session.vault_key.as_ref()?;
                        session.last_vault_activity = Instant::now();
                        session
                            .vault_entries
                            .iter()
                            .find(|e| e.id == id)
                            .map(|e| e.password.clone())
                    })
                };
                if let Some(pwd) = pwd_opt {
                    let id_json = serde_json::to_string(id).unwrap_or_else(|_| "\"\"".to_string());
                    let pwd_json =
                        serde_json::to_string(&pwd).unwrap_or_else(|_| "\"\"".to_string());
                    let js = format!(
                        r#"(function(){{
var els=document.querySelectorAll('.v-pwd');
for(var i=0;i<els.length;i++){{
  if(els[i].getAttribute('data-id')==={id_json}){{
    var el=els[i];
    el.textContent={pwd_json};
    el.setAttribute('data-shown','1');
    setTimeout(function(){{
      if(el.getAttribute('data-shown')==='1'){{
        el.textContent='\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022';
        el.setAttribute('data-shown','0');
        var row=el.closest('.vault-row');
        var btns=row?row.querySelectorAll('button'):[];
        if(btns.length>0)btns[0].textContent='Mostra';
      }}
    }},10000);
    break;
  }}
}}
}})();"#
                    );
                    webkit.run_javascript(wv, &js);
                }
            }
            "copy" => {
                let id = payload["id"].as_str().unwrap_or("");
                let pwd_opt = {
                    let mut guard = lock_session();
                    guard.as_mut().and_then(|session| {
                        session.vault_key.as_ref()?;
                        session.last_vault_activity = Instant::now();
                        session
                            .vault_entries
                            .iter()
                            .find(|e| e.id == id)
                            .map(|e| e.password.clone())
                    })
                };
                if let Some(pwd) = pwd_opt {
                    let pwd_json =
                        serde_json::to_string(&pwd).unwrap_or_else(|_| "\"\"".to_string());
                    let js = format!(
                        r#"(function(){{
var p={pwd_json};
if(navigator.clipboard&&navigator.clipboard.writeText){{
  navigator.clipboard.writeText(p).catch(function(){{
    var ta=document.createElement('textarea');ta.value=p;ta.style.position='fixed';ta.style.opacity='0';
    document.body.appendChild(ta);ta.select();try{{document.execCommand('copy');}}catch(_){{}}document.body.removeChild(ta);
  }});
}}else{{
  var ta=document.createElement('textarea');ta.value=p;ta.style.position='fixed';ta.style.opacity='0';
  document.body.appendChild(ta);ta.select();try{{document.execCommand('copy');}}catch(_){{}}document.body.removeChild(ta);
}}
setTimeout(function(){{if(navigator.clipboard&&navigator.clipboard.writeText)navigator.clipboard.writeText('').catch(function(){{}});}},30000);
}})();"#
                    );
                    webkit.run_javascript(wv, &js);
                }
            }
            _ => {}
        }
    }

    unsafe extern "C" fn on_media_script_message(
        _cm: *mut c_void,
        js_result: *mut c_void,
        user_data: *mut c_void,
    ) {
        // BUG-129: Validate user_data WebView handle once upfront before acquiring SESSION
        if !is_webview_live(user_data) {
            return;
        }
        let (webkit, downloads, dl_dir, dl_enabled) = {
            let guard = lock_session();
            match guard.as_ref() {
                Some(s) => match s.webkit.clone() {
                    Some(wk) => {
                        let video_dir = if !s.config.downloads.video_dir.trim().is_empty() {
                            PathBuf::from(s.config.downloads.video_dir.trim())
                        } else {
                            PathBuf::from(&s.config.general.download_dir)
                        };
                        (
                            wk,
                            s.downloads.clone(),
                            video_dir,
                            s.config.media.download_enabled,
                        )
                    }
                    None => return,
                },
                None => return,
            }
        };
        if !dl_enabled {
            return;
        }
        if !is_webview_live(user_data) {
            return;
        }
        let Some(wv) = WebViewHandle::from_raw(user_data) else {
            return;
        };
        let cur_uri = webkit.current_uri(wv).unwrap_or_default();
        if !(cur_uri.starts_with("http://") || cur_uri.starts_with("https://")) {
            return;
        }
        let Some(raw_json) = webkit.runtime().extract_js_result_string(js_result) else {
            return;
        };
        let Ok(payload) = serde_json::from_str::<serde_json::Value>(&raw_json) else {
            return;
        };
        if payload["action"].as_str() != Some("download") {
            return;
        }
        let Some(video_url) = payload["url"].as_str().map(str::trim) else {
            return;
        };
        if is_dangerous_download_url(video_url) {
            return;
        }
        let Ok(parsed_url) = url::Url::parse(video_url) else {
            return;
        };
        if !matches!(parsed_url.scheme(), "http" | "https") {
            return;
        }
        // SSRF guard: reject loopback, private, and link-local destinations from media IPC
        if let Some(host) = parsed_url.host_str() {
            let hl = host.trim_matches(['[', ']']).to_ascii_lowercase();
            let is_local_name =
                hl == "localhost" || hl.ends_with(".localhost") || hl.ends_with(".local");
            let is_private_ip = hl
                .parse::<std::net::IpAddr>()
                .map(|ip| match ip {
                    std::net::IpAddr::V4(v4) => {
                        v4.is_loopback()
                            || v4.is_private()
                            || v4.is_link_local()
                            || v4.is_unspecified()
                    }
                    std::net::IpAddr::V6(v6) => {
                        v6.is_loopback()
                            || v6.is_unspecified()
                            || v6.is_unique_local()
                            || v6.is_unicast_link_local()
                            || v6.to_ipv4_mapped().is_some_and(|v4| {
                                v4.is_loopback()
                                    || v4.is_private()
                                    || v4.is_link_local()
                                    || v4.is_unspecified()
                            })
                    }
                })
                .unwrap_or(false);
            if is_local_name || is_private_ip {
                eprintln!("🛡️ Security Block: Blocked private/local media download target");
                return;
            }
        }
        let confirmed = Self::confirm_dialog(
            "Scarica Video",
            &format!(
                "Avviare il download del flusso video corrente?\n{}",
                video_url
            ),
        );
        if !confirmed {
            return;
        }
        let started_native = webkit.download_uri(wv, video_url);
        if !started_native {
            let _ = downloads.start_http_download(video_url, &dl_dir, 4);
            Self::navigate_to("panda://downloads");
        }
    }

    fn vault_setup_locked(session: &mut BrowserSession, mode: &str, password: &str) {
        if session.config.vault.configured && session.vault_key.is_none() {
            session.vault_error = Some(
                "La Cassaforte è già configurata: sbloccala prima di riconfigurarla.".to_string(),
            );
            return;
        }
        if password.chars().count() < 10 {
            session.vault_error =
                Some("La Master Password deve avere almeno 10 caratteri.".to_string());
            return;
        }
        let mut salt = [0u8; 16];
        if let Err(e) = try_generate_random_bytes(&mut salt) {
            session.vault_error = Some(format!("Errore CSPRNG di sistema: {}", e));
            return;
        }
        session.config.vault.unlock_mode = if mode == "explicit_approval" {
            VaultUnlockMode::ExplicitUserApproval
        } else {
            VaultUnlockMode::MasterPassword
        };
        session.config.vault.configured = true;
        session.config.vault.master_password_salt_hex =
            Some(salt.iter().map(|b| format!("{:02x}", b)).collect());
        session.vault_salt = salt;
        session.vault_iters = PBKDF2_DEFAULT_ITERATIONS;
        let key = SecureKey::derive_with_iterations(password, &salt, session.vault_iters);
        session.vault_entries.clear();
        session.vault_key = Some(key);
        session.last_vault_activity = Instant::now();
        session.vault_error = None;
        Self::save_vault_to_disk(session);
        let _ = session.config.save_to_file(&session.config_path);
    }

    fn vault_unlock_locked(session: &mut BrowserSession, password: &str) {
        if password.is_empty() {
            session.vault_error = Some("Inserisci la Master Password per sbloccare.".to_string());
            return;
        }
        let Some(prof) = session
            .workspace
            .active_profile()
            .filter(|p| !p.is_temporary)
        else {
            session.vault_error =
                Some("La Cassaforte persistente non è disponibile in modalità ospite.".to_string());
            return;
        };
        let prof_id = prof.id.clone();
        let vault_path = session
            .data_dir
            .join("profiles")
            .join(&prof_id)
            .join("vault.enc");
        if !vault_path.is_file() {
            session.vault_error = Some(
                "Archivio vault.enc non trovato: usa Reimposta per creare una nuova Cassaforte."
                    .to_string(),
            );
            return;
        }
        let Ok(raw) = std::fs::read(&vault_path) else {
            session.vault_error = Some("Impossibile leggere vault.enc.".to_string());
            return;
        };
        let is_legacy_v2 = raw.starts_with(b"MVLT2");
        match open_vault_v2_returning_key(password, &prof_id, &raw) {
            Ok((pt, key, salt, iters)) => {
                if let Ok(entries) = serde_json::from_slice::<Vec<VaultEntryView>>(&pt) {
                    session.vault_entries = entries;
                    session.vault_key = Some(key);
                    session.vault_salt = salt;
                    session.vault_iters = iters;
                    session.last_vault_activity = Instant::now();
                    session.vault_error = None;
                    if is_legacy_v2 {
                        // Transparently migrate MVLT2 -> MVLT3 authenticated-header envelope
                        Self::save_vault_to_disk(session);
                    }
                } else {
                    session.vault_error =
                        Some("Contenuto della Cassaforte non valido.".to_string());
                }
            }
            Err(_) => {
                session.vault_error =
                    Some("Master Password errata o archivio non decifrabile.".to_string());
            }
        }
    }

    fn update_lock_icon(gtk: GtkSymbols, url: &str) {
        let lock_btn = Self::shell_handles().lock_btn;
        if lock_btn.is_null() {
            return;
        }
        let icon_name = if url.starts_with("http://") {
            "channel-insecure-symbolic\0"
        } else {
            "channel-secure-symbolic\0"
        };
        if let Some(set_img) = gtk.gtk_button_set_image {
            unsafe {
                let img =
                    (gtk.gtk_image_new_from_icon_name)(icon_name.as_ptr() as *const c_char, 1);
                if !img.is_null() {
                    set_img(lock_btn, img);
                }
            }
        }
    }

    fn load_url_into_active_viewport(destination: &str, pre_rendered_html: Option<&str>) {
        // Always reveal top chrome on new navigations and internal pages
        Self::set_top_chrome_revealed(true);
        // H-12: Ensure the active tab has a live WebView before preparing injections.
        let (active_wv, _) = Self::ensure_active_tab_webview();
        let handles = Self::shell_handles();
        let (gtk, wk_opt, shown_url, show_web_actions, html_to_load, injection_plan) = {
            let mut guard = lock_session();
            let session = match guard.as_mut() {
                Some(s) => s,
                None => return,
            };

            session.last_loaded_url = destination.to_string();
            let plan =
                active_wv.and_then(|wv| Self::prepare_injection_plan(session, wv, destination));

            let clean_display = destination.split('?').next().unwrap_or(destination);
            let shown = if destination.starts_with("panda://") {
                clean_display.to_string()
            } else {
                destination.to_string()
            };
            let show_web_actions = !session.webapp_mode
                && (destination.starts_with("http://") || destination.starts_with("https://"));
            let html_opt = if !(destination.starts_with("http://")
                || destination.starts_with("https://"))
            {
                let exts = session.ext_mgr.list_extensions();
                let downloads_list = session.downloads.list_downloads();
                let lang_packs = session.translator_mgr.list_packs();
                let webapps_view: Vec<WebAppView> = session
                    .webapp_mgr
                    .list_installed_webapps()
                    .into_iter()
                    .map(|m| WebAppView {
                        id: m.id,
                        name: m.name,
                        start_url: m.start_url,
                        isolated: matches!(
                            m.isolation_mode,
                            WebAppIsolationMode::IsolatedMicroContainer { .. }
                        ),
                    })
                    .collect();
                let runtime_status = RuntimeStatusSnapshot {
                    backend_label: format!(
                        "{} (transitorio — {})",
                        if session.config.privacy.security_profile == WebSecurityProfile::Lockdown {
                            "Must Lockdown No-JIT + WebKit2GTK"
                        } else {
                            "WebKit2GTK Hardened"
                        },
                        session.lfr_tracker.last_verdict_label
                    ),
                    sandbox_status: session.sandbox_report.status_label.clone(),
                    sandbox_warning: session.sandbox_report.warning_message.clone(),
                    lfr_percent: session.lfr_tracker.lfr_percent(),
                };
                if destination.starts_with("panda://newtab")
                    && session.config.new_tab.wallpaper_enabled
                    && session.config.appearance.remote_newtab_wallpaper
                {
                    let wp = session.wallpapers.select_for_rotation(
                        &session.config.new_tab.wallpaper_rotation,
                        session.tab_counter as u64,
                    );
                    if wp.local_path.is_empty() {
                        let wp_mgr = session.wallpapers.clone();
                        std::thread::spawn(move || {
                            let _ = wp_mgr.refresh_local_cache_entry(&wp);
                        });
                    }
                }
                Some(pre_rendered_html.map(|s| s.to_string()).unwrap_or_else(|| {
                    InternalPagesRenderer::render_full_context_v4(
                        destination,
                        &session.config,
                        &exts,
                        session.tabs.len(),
                        &session.permissions_map,
                        session.config.vault.configured,
                        session.vault_key.is_some(),
                        &session.vault_entries,
                        session.vault_error.as_deref(),
                        &session.workspace,
                        &downloads_list,
                        &runtime_status,
                        &webapps_view,
                        &session.news_items,
                        &lang_packs,
                        &session.action_token,
                    )
                }))
            } else {
                None
            };
            (
                session.gtk,
                session.webkit.clone(),
                shown,
                show_web_actions,
                html_opt,
                plan,
            )
        }; // <-- SESSION mutex is now released!

        // Apply WebKit injections & content filters strictly UNLOCKED (prevents GLib re-entrant deadlock)
        if let Some(plan) = injection_plan {
            Self::apply_injection_plan(plan);
        }

        Self::update_lock_icon(gtk, destination);

        let entry = handles.entry;
        if !entry.is_null() && !ENTRY_FOCUSED.load(Ordering::SeqCst) {
            if let Ok(c_dest) = CString::new(shown_url) {
                unsafe { (gtk.gtk_entry_set_text)(entry, c_dest.as_ptr()) };
            }
        }
        let wa_btn = handles.webapp_install_btn;
        if !wa_btn.is_null() {
            unsafe { (gtk.gtk_widget_set_visible)(wa_btn, if show_web_actions { 1 } else { 0 }) };
        }
        let rd_btn = handles.reader_btn;
        if !rd_btn.is_null() {
            unsafe { (gtk.gtk_widget_set_visible)(rd_btn, if show_web_actions { 1 } else { 0 }) };
        }
        let tx_btn = handles.translate_btn;
        if !tx_btn.is_null() {
            unsafe { (gtk.gtk_widget_set_visible)(tx_btn, if show_web_actions { 1 } else { 0 }) };
        }

        if let (Some(webview), Some(webkit)) = (active_wv, wk_opt.as_ref()) {
            if destination.starts_with("http://") || destination.starts_with("https://") {
                INTERNAL_PAGE_LOADING.store(false, Ordering::Release);
                webkit.load_uri(webview, destination);
            } else if let Some(html) = html_to_load {
                INTERNAL_PAGE_LOADING.store(true, Ordering::Release);
                webkit.load_html(webview, &html, Some("panda://internal/"));
            }
        } else {
            let buffer = handles.text_buffer;
            if !buffer.is_null() {
                let txt = format!("IlPanda Must Browser — {}", destination);
                if let Ok(c_t) = CString::new(txt) {
                    unsafe { (gtk.gtk_text_buffer_set_text)(buffer, c_t.as_ptr(), -1) };
                }
            }
        }
    }

    pub fn navigate_to(raw_input: &str) {
        let trimmed = raw_input.trim();
        if trimmed.is_empty() {
            return;
        }

        if trimmed.starts_with("panda://action/") {
            Self::handle_panda_action(trimmed);
            return;
        }

        let (destination, cfg_snapshot) = {
            let mut guard = lock_session();
            let session = match guard.as_mut() {
                Some(s) => s,
                None => return,
            };

            let raw_candidate = if trimmed.starts_with("panda://")
                || trimmed.starts_with("chrome://")
                || trimmed.starts_with("brave://")
                || trimmed.starts_with("must://")
                || trimmed.starts_with("about:")
                || trimmed.starts_with("javascript:")
                || trimmed.starts_with("vbscript:")
                || trimmed.starts_with("data:")
            {
                MustEngine::normalize_and_route_url(trimmed)
            } else if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
                trimmed.to_string()
            } else {
                let host_candidate = trimmed.split(['/', '?', '#']).next().unwrap_or("").trim();
                let is_local_or_ip = host_candidate.eq_ignore_ascii_case("localhost")
                    || host_candidate
                        .to_ascii_lowercase()
                        .starts_with("localhost:")
                    || host_candidate.starts_with("127.0.0.1:")
                    || host_candidate == "127.0.0.1"
                    || host_candidate.starts_with("[::1]")
                    || host_candidate.ends_with(".local")
                    || host_candidate.ends_with(".lan")
                    || host_candidate
                        .rsplit_once(':')
                        .map(|(h, p)| {
                            p.parse::<u16>().is_ok()
                                && h.trim_matches(['[', ']'])
                                    .parse::<std::net::IpAddr>()
                                    .is_ok()
                        })
                        .unwrap_or(false)
                    || host_candidate
                        .trim_matches(['[', ']'])
                        .parse::<std::net::IpAddr>()
                        .is_ok();
                let looks_like_domain = !trimmed.contains(' ')
                    && host_candidate
                        .split(':')
                        .next()
                        .and_then(|h| h.rsplit_once('.'))
                        .map(|(_, tld)| {
                            (tld.len() >= 2 && tld.bytes().all(|b| b.is_ascii_alphabetic()))
                                || tld.to_ascii_lowercase().starts_with("xn--")
                        })
                        .unwrap_or(false);
                if is_local_or_ip {
                    format!("http://{}", trimmed)
                } else if looks_like_domain {
                    format!("https://{}", trimmed)
                } else {
                    session.config.search.default_engine.search_url(trimmed)
                }
            };

            let https_only = session.config.privacy.https_only_mode;
            let strip_track = session.config.search.strip_tracking_params;
            let shield_on = session.config.privacy.must_shield_enabled
                && session.config.privacy.adblock_enabled;
            let ext_mgr_ref = &session.ext_mgr;
            let decision = session.must_engine.pipeline.evaluate_navigation(
                &raw_candidate,
                https_only,
                strip_track,
                shield_on,
                |u| ext_mgr_ref.should_block_top_level_by_extensions(u),
            );
            let dest = match decision {
                NetworkDecision::Allow(u) => u,
                NetworkDecision::Redirect { to, .. } => to,
                NetworkDecision::Block { .. } => {
                    session.workspace.record_shield_savings(1, 32_768, 1);
                    if !session
                        .workspace
                        .active_profile()
                        .map(|p| p.is_temporary)
                        .unwrap_or(true)
                    {
                        let _ = session.workspace.save_to_file(&session.workspace_path);
                    }
                    "panda://adblock".to_string()
                }
            };

            if dest.starts_with("http://") || dest.starts_with("https://") {
                if let Some(prev_host) = session
                    .tabs
                    .get(session.active_tab_idx)
                    .and_then(|t| url::Url::parse(&t.current_url).ok())
                    .and_then(|u| u.host_str().map(str::to_string))
                {
                    if let Some(next_host) = url::Url::parse(&dest)
                        .ok()
                        .and_then(|u| u.host_str().map(str::to_string))
                    {
                        session
                            .must_engine
                            .preloader
                            .record_transition(&prev_host, &next_host);
                        if !session.config.privacy.zero_telemetry {
                            if let Some(ref webkit) = session.webkit {
                                if let Some(ctx) = Self::shell_handles()
                                    .current_context
                                    .or_else(|| webkit.default_context())
                                {
                                    for pred in session
                                        .must_engine
                                        .preloader
                                        .predict_next_hosts(&next_host)
                                        .into_iter()
                                        .take(2)
                                    {
                                        webkit.prefetch_dns(ctx, &pred);
                                    }
                                }
                            }
                        }
                    }
                }
                session.workspace.record_site_visit(&dest);
                if !session
                    .workspace
                    .active_profile()
                    .map(|p| p.is_temporary)
                    .unwrap_or(true)
                {
                    let _ = session.workspace.save_to_file(&session.workspace_path);
                }
            }

            let verdict = compat_probe(
                &ResponseHead {
                    url: dest.clone(),
                    content_type: None,
                },
                &[],
                &session.site_memory,
            );
            session.lfr_tracker.record(&verdict);

            let space = session.active_space.clone();
            let prof_id = session
                .workspace
                .active_profile()
                .map(|p| p.id.as_str())
                .unwrap_or("guest")
                .to_string();
            let cid = session.must_engine.register_tab_origin(&space, &dest);
            session
                .must_engine
                .scheduler
                .schedule_navigation(&prof_id, &space, &dest, 96);
            session.must_engine.scheduler.enforce_memory_budget(
                (session.config.performance.max_ram_mb_per_tab as usize).max(128) * 3,
            );
            if let Some(tab) = session.tabs.get_mut(session.active_tab_idx) {
                tab.current_url = dest.clone();
                tab.title = Self::tab_title_for_url(&dest);
                tab.container_id = cid;
                tab.state = TabState::Active;
            }
            if session.history_idx + 1 < session.history.len() {
                session.history.truncate(session.history_idx + 1);
            }
            session.history.push(dest.clone());
            session.history_idx = session.history.len() - 1;

            (dest, session.config.clone())
        };

        if destination.starts_with("panda://welcome")
            || destination.starts_with("panda://onboarding")
            || Self::shell_handles().webapp_mode
        {
            Self::set_browser_chrome_visible(false);
        } else if !CHROME_VISIBLE.load(Ordering::SeqCst) {
            Self::set_browser_chrome_visible(true);
        }
        Self::apply_theme_css(&cfg_snapshot, &destination);
        Self::rebuild_tabs_ui();
        Self::load_url_into_active_viewport(&destination, None);
        // Sync optional Discord Rich Presence (zero sockets when disabled)
        let (drpc, d_en, d_dom) = {
            let guard = lock_session();
            match guard.as_ref() {
                Some(s) => (
                    s.discord_rpc.clone(),
                    s.config.discord.rich_presence_enabled,
                    s.config.discord.share_active_domain,
                ),
                None => return,
            }
        };
        let host = url::Url::parse(&destination)
            .ok()
            .and_then(|u| u.host_str().map(str::to_string));
        drpc.sync_state(d_en, d_dom, host.as_deref());
    }

    fn handle_panda_action(action_url: &str) {
        let parsed = match url::Url::parse(action_url) {
            Ok(u) => u,
            Err(_) => return,
        };
        let tok_supplied = parsed
            .query_pairs()
            .find(|(k, _)| k == "_tok")
            .map(|(_, v)| v.into_owned())
            .unwrap_or_default();
        let expected_tok = {
            let guard = lock_session();
            guard
                .as_ref()
                .map(|s| s.action_token.clone())
                .unwrap_or_default()
        };
        if expected_tok.is_empty() || !Self::constant_time_str_eq(&tok_supplied, &expected_tok) {
            eprintln!("🛡️ Security Block: Rejected unauthenticated panda://action call");
            return;
        }
        let action_path = parsed.path().trim_start_matches('/');

        match action_path {
            "set" => {
                let mut key = String::new();
                let mut val = String::new();
                let mut tab = "generale".to_string();
                let mut ret = String::new();
                let mut silent = false;
                for (k, v) in parsed.query_pairs() {
                    match k.as_ref() {
                        "key" => key = v.into_owned(),
                        "val" => val = v.into_owned(),
                        "tab" => tab = v.into_owned(),
                        "return" => ret = v.into_owned(),
                        "silent" => silent = v == "1" || v == "true",
                        _ => {}
                    }
                }
                let updated_cfg = {
                    let mut guard = lock_session();
                    let session = match guard.as_mut() {
                        Some(s) => s,
                        None => return,
                    };
                    if session.config.apply_setting(&key, &val) {
                        if key == "appearance.smart_dark_mode"
                            || key == "appearance.liquid_glass_enabled"
                            || key == "appearance.chrome_color_mode"
                            || key.starts_with("privacy.")
                            || key.starts_with("media.")
                            || key.starts_with("performance.")
                        {
                            Self::invalidate_all_injections(session);
                        }
                        let _ = session.config.save_to_file(&session.config_path);
                    }
                    let is_right =
                        session.config.appearance.sidebar_position == SidebarPosition::Right;
                    let hb = Self::shell_handles().hover_box;
                    let hh = Self::shell_handles().hover_hbox;
                    let es = Self::shell_handles().edge_sensor;
                    let rev = Self::shell_handles().revealer;
                    let mh = Self::shell_handles().main_hbox;
                    let dr = Self::shell_handles().dock_revealer;
                    unsafe {
                        if !hb.is_null() {
                            (session.gtk.gtk_widget_set_halign)(hb, if is_right { 2 } else { 1 });
                        }
                        if !hh.is_null() && !es.is_null() && !rev.is_null() {
                            if is_right {
                                (session.gtk.gtk_box_reorder_child)(hh, rev, 0);
                                (session.gtk.gtk_box_reorder_child)(hh, es, 1);
                            } else {
                                (session.gtk.gtk_box_reorder_child)(hh, es, 0);
                                (session.gtk.gtk_box_reorder_child)(hh, rev, 1);
                            }
                        }
                        if !mh.is_null() && !dr.is_null() {
                            (session.gtk.gtk_box_reorder_child)(
                                mh,
                                dr,
                                if is_right { 1 } else { 0 },
                            );
                        }
                        if !rev.is_null() {
                            (session.gtk.gtk_revealer_set_transition_type)(
                                rev,
                                if is_right { 3 } else { 2 },
                            );
                        }
                        if !dr.is_null() {
                            (session.gtk.gtk_revealer_set_transition_type)(
                                dr,
                                if is_right { 3 } else { 2 },
                            );
                        }
                    }
                    session.config.clone()
                };
                if key == "appearance.compact_mode" {
                    let mode = if updated_cfg.appearance.compact_mode {
                        SidebarMode::AutoHide
                    } else {
                        SidebarMode::Pinned
                    };
                    SIDEBAR_MODE.store(mode as u8, Ordering::SeqCst);
                    Self::sync_sidebar_mode_ui();
                }
                let target = if ret == "welcome" {
                    "panda://welcome".to_string()
                } else {
                    format!("panda://settings?tab={}", tab)
                };
                if key.starts_with("appearance.") {
                    Self::apply_theme_css(&updated_cfg, &target);
                }
                if key == "appearance.tab_layout" {
                    Self::sync_tab_layout_ui();
                    Self::rebuild_tabs_ui();
                }
                if key == "privacy.security_profile"
                    || key == "privacy.webrtc_protection"
                    || key == "privacy.block_third_party_cookies"
                {
                    let handles = Self::shell_handles();
                    let guard = lock_session();
                    if let Some(session) = guard.as_ref() {
                        if let Some(ref webkit) = session.webkit {
                            if key == "privacy.block_third_party_cookies" {
                                if let Some(ctx) =
                                    handles.current_context.or_else(|| webkit.default_context())
                                {
                                    webkit.set_cookie_accept_policy(
                                        ctx,
                                        session.config.privacy.block_third_party_cookies,
                                    );
                                }
                            }
                            if let Some(webview) = handles.webview {
                                let lockdown = session.config.privacy.security_profile
                                    == WebSecurityProfile::Lockdown;
                                webkit.apply_security_profile(lockdown);
                                let ua = if session.config.privacy.normalize_user_agent {
                                    Some(
                                        MustAntiFingerprintEngine::NORMALIZED_USER_AGENT
                                            .to_string(),
                                    )
                                } else {
                                    None
                                };
                                webkit.apply_view_settings_hardened(
                                    webview,
                                    ua,
                                    session.config.appearance.page_zoom_percent,
                                    lockdown,
                                    session.config.privacy.webrtc_ip_leak_protection,
                                );
                            }
                        }
                    }
                }
                if !silent {
                    Self::load_url_into_active_viewport(&target, None);
                }
            }
            "install-store" => {
                let mut url_arg = String::new();
                let mut chrome_id = String::new();
                let mut ff_slug = String::new();
                for (k, v) in parsed.query_pairs() {
                    match k.as_ref() {
                        "url" => url_arg = v.into_owned(),
                        "id" => chrome_id = v.into_owned(),
                        "slug" => ff_slug = v.into_owned(),
                        _ => {}
                    }
                }
                let input = if !url_arg.is_empty() {
                    url_arg
                } else if !chrome_id.is_empty() {
                    format!("chrome:{}", chrome_id)
                } else {
                    format!("firefox:{}", ff_slug)
                };
                let confirmed = unsafe {
                    Self::confirm_dialog(
                        "Installa Estensione",
                        &format!("Installare l'estensione da:\n{}?", input),
                    )
                };
                if confirmed {
                    if let Ok(tmp_pkg) = Self::download_store_extension_to_temp(&input) {
                        let mut guard = lock_session();
                        if let Some(session) = guard.as_mut() {
                            if let Err(e) = session.ext_mgr.install_from_path(&tmp_pkg) {
                                eprintln!("⚠️ Errore installazione estensione da Store: {}", e);
                            } else {
                                Self::invalidate_all_injections(session);
                            }
                        }
                        let _ = std::fs::remove_file(&tmp_pkg);
                    } else {
                        eprintln!(
                            "⚠️ Download estensione dallo Store non riuscito per: {}",
                            input
                        );
                    }
                }
                Self::load_url_into_active_viewport("panda://extensions", None);
            }
            "install-extension" => {
                let (gtk, win) = {
                    let guard = lock_session();
                    match guard.as_ref() {
                        Some(s) => (s.gtk, Self::shell_handles().window),
                        None => return,
                    }
                };
                unsafe {
                    let title = safe_cstr("Installa estensione Chrome (.crx) o Firefox (.xpi)");
                    let cancel = safe_cstr("Annulla");
                    let open = safe_cstr("Installa");
                    let dialog = (gtk.gtk_file_chooser_dialog_new)(
                        title.as_ptr(),
                        win,
                        0,
                        cancel.as_ptr(),
                        -6,
                        open.as_ptr(),
                        -3,
                        ptr::null(),
                    );
                    let filter = (gtk.gtk_file_filter_new)();
                    let f_name = safe_cstr("Estensioni Chrome & Firefox (*.crx, *.xpi)");
                    (gtk.gtk_file_filter_set_name)(filter, f_name.as_ptr());
                    (gtk.gtk_file_filter_add_pattern)(filter, b"*.crx\0".as_ptr() as *const c_char);
                    (gtk.gtk_file_filter_add_pattern)(filter, b"*.xpi\0".as_ptr() as *const c_char);
                    (gtk.gtk_file_chooser_add_filter)(dialog, filter);

                    let resp = (gtk.gtk_dialog_run)(dialog);
                    let mut chosen: Option<PathBuf> = None;
                    if resp == -3 {
                        let fname_ptr = (gtk.gtk_file_chooser_get_filename)(dialog);
                        if !fname_ptr.is_null() {
                            let s = CStr::from_ptr(fname_ptr).to_string_lossy().to_string();
                            chosen = Some(PathBuf::from(s));
                            (gtk.g_free)(fname_ptr as *mut c_void);
                        }
                    }
                    (gtk.gtk_widget_destroy)(dialog);

                    if let Some(path) = chosen {
                        let mut guard = lock_session();
                        if let Some(session) = guard.as_mut() {
                            if let Err(e) = session.ext_mgr.install_from_path(&path) {
                                eprintln!("⚠️ Errore installazione estensione: {}", e);
                            } else {
                                Self::invalidate_all_injections(session);
                            }
                        }
                    }
                }
                Self::load_url_into_active_viewport("panda://extensions", None);
            }
            "toggle-extension" => {
                let mut id = String::new();
                let mut enabled = true;
                for (k, v) in parsed.query_pairs() {
                    if k == "id" {
                        id = v.into_owned();
                    } else if k == "enabled" {
                        enabled = v == "true";
                    }
                }
                {
                    let mut guard = lock_session();
                    if let Some(session) = guard.as_mut() {
                        let _ = session.ext_mgr.set_enabled(&id, enabled);
                        Self::invalidate_all_injections(session);
                    }
                }
                Self::load_url_into_active_viewport("panda://extensions", None);
            }
            "remove-extension" => {
                let mut id = String::new();
                for (k, v) in parsed.query_pairs() {
                    if k == "id" {
                        id = v.into_owned();
                    }
                }
                {
                    let mut guard = lock_session();
                    if let Some(session) = guard.as_mut() {
                        let _ = session.ext_mgr.uninstall(&id);
                        Self::invalidate_all_injections(session);
                    }
                }
                Self::load_url_into_active_viewport("panda://extensions", None);
            }
            "profile-select-start" => {
                let mut id = String::new();
                let mut is_temp = false;
                for (k, v) in parsed.query_pairs() {
                    if k == "id" {
                        id = v.into_owned();
                    } else if k == "temp" {
                        is_temp = v == "1" || v == "true";
                    }
                }
                if is_temp {
                    Self::create_and_activate_profile_with_target(
                        "Ospite",
                        true,
                        "panda://newtab",
                        true,
                    );
                } else if !id.is_empty() {
                    Self::activate_profile_by_id_with_target(&id, "panda://newtab", true);
                }
            }
            "profile-create" => {
                let mut name = String::new();
                let mut is_temp = false;
                let mut from_start = false;
                for (k, v) in parsed.query_pairs() {
                    if k == "name" {
                        name = v.into_owned();
                    } else if k == "temp" {
                        is_temp = v == "1" || v == "true";
                    } else if k == "start" {
                        from_start = v == "1" || v == "true";
                    }
                }
                let next_url = if from_start {
                    "panda://newtab"
                } else {
                    "panda://profiles"
                };
                Self::create_and_activate_profile_with_target(&name, is_temp, next_url, from_start);
            }
            "profile-switch" => {
                let mut id = String::new();
                for (k, v) in parsed.query_pairs() {
                    if k == "id" {
                        id = v.into_owned();
                    }
                }
                Self::activate_profile_by_id_with_target(&id, "panda://profiles", false);
            }
            "profile-delete" => {
                let mut id = String::new();
                for (k, v) in parsed.query_pairs() {
                    if k == "id" {
                        id = v.into_owned();
                    }
                }
                let (next_prof, remaining_empty, persistent_cnt) = {
                    let mut guard = lock_session();
                    match guard.as_mut() {
                        Some(session) => {
                            if Self::is_safe_profile_dir_id(&id)
                                && session.workspace.delete_profile(&id)
                            {
                                let profs_root = session.data_dir.join("profiles");
                                let prof_dir = profs_root.join(&id);
                                if let (Ok(rc), Ok(pc)) = (
                                    std::fs::canonicalize(&profs_root),
                                    std::fs::canonicalize(&prof_dir),
                                ) {
                                    if pc.starts_with(&rc) && pc != rc {
                                        let _ = std::fs::remove_dir_all(&pc);
                                    }
                                }
                                session.active_space = session
                                    .workspace
                                    .active_profile()
                                    .map(|p| p.active_workspace_id.clone())
                                    .unwrap_or_default();
                                let _ = session.workspace.save_to_file(&session.workspace_path);
                            }
                            let act = session
                                .workspace
                                .active_profile()
                                .map(|p| (p.id.clone(), p.is_temporary));
                            (
                                act,
                                session.workspace.profiles.is_empty(),
                                session.workspace.persistent_profile_count(),
                            )
                        }
                        None => return,
                    }
                };
                if let Some((pid, is_t)) = next_prof {
                    Self::switch_profile_backend_isolation(&pid, is_t);
                }
                if remaining_empty || persistent_cnt == 0 {
                    Self::set_browser_chrome_visible(false);
                    Self::load_url_into_active_viewport("panda://onboarding", None);
                } else if !CHROME_VISIBLE.load(Ordering::SeqCst) {
                    Self::set_browser_chrome_visible(false);
                    Self::load_url_into_active_viewport("panda://welcome", None);
                } else {
                    Self::rebuild_tabs_ui();
                    Self::rebuild_sidebar_workspace_ui();
                    Self::load_url_into_active_viewport("panda://profiles", None);
                }
            }
            "onboarding-complete" => {
                let mut name = String::new();
                let mut theme = String::new();
                let mut layout = String::new();
                let mut search = String::new();
                for (k, v) in parsed.query_pairs() {
                    match k.as_ref() {
                        "name" => name = v.into_owned(),
                        "theme" => theme = v.into_owned(),
                        "layout" => layout = v.into_owned(),
                        "search" => search = v.into_owned(),
                        _ => {}
                    }
                }
                if name.trim().is_empty() {
                    name = "Personale".to_string();
                }
                {
                    let mut guard = lock_session();
                    if let Some(session) = guard.as_mut() {
                        match theme.as_str() {
                            "must_slate" => {
                                session.config.appearance.theme_mode = ThemeMode::MustSlate
                            }
                            "must_coral" => {
                                session.config.appearance.theme_mode = ThemeMode::MustCoral
                            }
                            "bamboo" => {
                                session.config.appearance.theme_mode = ThemeMode::StaticBambooGreen
                            }
                            "oled" => {
                                session.config.appearance.theme_mode =
                                    ThemeMode::StaticPureBlackOled
                            }
                            _ => session.config.appearance.theme_mode = ThemeMode::Adaptive,
                        }
                        match layout.as_str() {
                            "horizontal" => {
                                session.config.appearance.tab_layout = TabLayout::Horizontal;
                                session.config.appearance.compact_mode = false;
                            }
                            _ => {
                                session.config.appearance.tab_layout = TabLayout::Vertical;
                                session.config.appearance.compact_mode = false;
                            }
                        }
                        if !search.is_empty() {
                            let se = SearchEngine::from_key(&search);
                            session.config.privacy.default_search_engine =
                                se.display_name().to_string();
                            session.config.search.default_engine = se;
                        }
                        let _ = session.config.save_to_file(&session.config_path);
                        // Always start unpinned (AutoHide) after initial setup per user preference
                        SIDEBAR_MODE.store(SidebarMode::AutoHide as u8, Ordering::SeqCst);
                    }
                }
                Self::create_and_activate_profile_with_target(&name, false, "panda://newtab", true);
                Self::sync_tab_layout_ui();
                Self::rebuild_tabs_ui();
            }
            "webapp-install" => {
                let mut url_str = String::new();
                let mut name_str = String::new();
                let mut isolated = true;
                for (k, v) in parsed.query_pairs() {
                    match k.as_ref() {
                        "url" => url_str = v.into_owned(),
                        "name" => name_str = v.into_owned(),
                        "isolated" => isolated = v != "0" && v != "false",
                        _ => {}
                    }
                }
                let normalized = MustEngine::normalize_and_route_url(url_str.trim());
                if normalized.starts_with("http://") || normalized.starts_with("https://") {
                    let ok = unsafe {
                        Self::confirm_dialog(
                            "Installa WebApp Desktop",
                            &format!("Creare lanciatore desktop isolato per:\n{}?", normalized),
                        )
                    };
                    if ok {
                        let iso = if isolated {
                            let cid = format!(
                                "wa-{}",
                                normalized
                                    .trim_start_matches("https://")
                                    .trim_start_matches("http://")
                                    .split('/')
                                    .next()
                                    .unwrap_or("app")
                                    .replace('.', "_")
                            );
                            WebAppIsolationMode::IsolatedMicroContainer { container_id: cid }
                        } else {
                            WebAppIsolationMode::SharedWithProfile
                        };
                        let title_opt = (!name_str.trim().is_empty()).then_some(name_str.trim());
                        if let Ok(manifest) = WebAppManager::create_synthetic_manifest(
                            &normalized,
                            title_opt,
                            None,
                            iso,
                        ) {
                            let guard = lock_session();
                            if let Some(session) = guard.as_ref() {
                                let _ = session.webapp_mgr.install_webapp(&manifest);
                            }
                        }
                    }
                }
                Self::load_url_into_active_viewport("panda://webapps", None);
            }
            "webapp-uninstall" => {
                let id = parsed
                    .query_pairs()
                    .find(|(k, _)| k == "id")
                    .map(|(_, v)| v.into_owned())
                    .unwrap_or_default();
                if !id.is_empty() {
                    let guard = lock_session();
                    if let Some(session) = guard.as_ref() {
                        let _ = session.webapp_mgr.uninstall_webapp(&id);
                    }
                }
                Self::load_url_into_active_viewport("panda://webapps", None);
            }
            "webapp-launch" => {
                let id = parsed
                    .query_pairs()
                    .find(|(k, _)| k == "id")
                    .map(|(_, v)| v.into_owned())
                    .unwrap_or_default();
                let app_opt = {
                    let guard = lock_session();
                    guard.as_ref().and_then(|s| {
                        s.webapp_mgr
                            .list_installed_webapps()
                            .into_iter()
                            .find(|w| w.id == id)
                    })
                };
                if let Some(app) = app_opt {
                    Self::spawn_webapp_window(&app.start_url, &app.name);
                }
            }
            "shortcut-add" => {
                let mut title = String::new();
                let mut sc_url = String::new();
                for (k, v) in parsed.query_pairs() {
                    if k == "title" {
                        title = v.into_owned();
                    } else if k == "url" {
                        sc_url = v.into_owned();
                    }
                }
                {
                    let mut guard = lock_session();
                    if let Some(session) = guard.as_mut() {
                        session.workspace.add_shortcut(&title, &sc_url);
                        if !session
                            .workspace
                            .active_profile()
                            .map(|p| p.is_temporary)
                            .unwrap_or(true)
                        {
                            let _ = session.workspace.save_to_file(&session.workspace_path);
                        }
                    }
                }
                Self::load_url_into_active_viewport("panda://newtab", None);
            }
            "shortcut-remove" => {
                let id = parsed
                    .query_pairs()
                    .find(|(k, _)| k == "id")
                    .map(|(_, v)| v.into_owned())
                    .unwrap_or_default();
                {
                    let mut guard = lock_session();
                    if let Some(session) = guard.as_mut() {
                        if session.workspace.remove_shortcut(&id)
                            && !session
                                .workspace
                                .active_profile()
                                .map(|p| p.is_temporary)
                                .unwrap_or(true)
                        {
                            let _ = session.workspace.save_to_file(&session.workspace_path);
                        }
                    }
                }
                Self::load_url_into_active_viewport("panda://newtab", None);
            }
            "compact-ram" => {
                Self::compact_ram_internal();
            }
            "perm" => {
                let mut subject = String::new();
                let mut perm_key = String::new();
                let mut state_key = String::new();
                for (k, v) in parsed.query_pairs() {
                    match k.as_ref() {
                        "subject" => subject = v.into_owned(),
                        "perm" => perm_key = v.into_owned(),
                        "state" => state_key = v.into_owned(),
                        _ => {}
                    }
                }
                if let Some(ptype) = PermissionType::from_key(&perm_key) {
                    let pstate = PermissionState::from_key(&state_key);
                    let mut guard = lock_session();
                    if let Some(session) = guard.as_mut() {
                        session
                            .permissions_map
                            .entry(subject)
                            .or_default()
                            .insert(ptype, pstate);
                        if let Some(prof) = session
                            .workspace
                            .active_profile()
                            .filter(|p| !p.is_temporary)
                        {
                            let _ = PermissionInterceptor::save_disk_sync(
                                &session
                                    .data_dir
                                    .join("profiles")
                                    .join(&prof.id)
                                    .join("permissions.json"),
                                &session.permissions_map,
                            );
                        }
                    }
                }
                Self::load_url_into_active_viewport("panda://permissions", None);
            }
            "vault-setup" => {
                let mut mode = String::new();
                let mut password = String::new();
                for (k, v) in parsed.query_pairs() {
                    match k.as_ref() {
                        "mode" => mode = v.into_owned(),
                        "password" => password = v.into_owned(),
                        _ => {}
                    }
                }
                {
                    let mut guard = lock_session();
                    if let Some(session) = guard.as_mut() {
                        Self::vault_setup_locked(session, &mode, &password);
                    }
                }
                Self::load_url_into_active_viewport("panda://vault", None);
            }
            "vault-unlock" => {
                let mut password = String::new();
                for (k, v) in parsed.query_pairs() {
                    if k == "password" {
                        password = v.into_owned();
                    }
                }
                {
                    let mut guard = lock_session();
                    if let Some(session) = guard.as_mut() {
                        Self::vault_unlock_locked(session, &password);
                    }
                }
                Self::load_url_into_active_viewport("panda://vault", None);
            }
            "vault-lock" => {
                let mut guard = lock_session();
                if let Some(session) = guard.as_mut() {
                    session.vault_key = None;
                    session.vault_entries.clear();
                    session.vault_error = None;
                }
                drop(guard);
                Self::load_url_into_active_viewport("panda://vault", None);
            }
            "vault-add" => {
                let mut domain = String::new();
                let mut user = String::new();
                let mut pass = String::new();
                for (k, v) in parsed.query_pairs() {
                    match k.as_ref() {
                        "domain" => domain = v.into_owned(),
                        "user" => user = v.into_owned(),
                        "pass" => pass = v.into_owned(),
                        _ => {}
                    }
                }
                {
                    let mut guard = lock_session();
                    if let Some(session) = guard.as_mut() {
                        if session.vault_key.is_some() {
                            session.last_vault_activity = Instant::now();
                            let next_num = session.vault_entries.len() + 1;
                            session.vault_entries.push(VaultEntryView {
                                id: format!("v-{}-{}", Self::chrono_fallback_id(), next_num),
                                domain,
                                username: user,
                                password: pass,
                            });
                            Self::save_vault_to_disk(session);
                            session.vault_error = None;
                        }
                    }
                }
                Self::load_url_into_active_viewport("panda://vault", None);
            }
            "vault-remove" => {
                let id = parsed
                    .query_pairs()
                    .find(|(k, _)| k == "id")
                    .map(|(_, v)| v.into_owned())
                    .unwrap_or_default();
                {
                    let mut guard = lock_session();
                    if let Some(session) = guard.as_mut() {
                        if session.vault_key.is_some() && !id.is_empty() {
                            session.vault_entries.retain(|e| e.id != id);
                            Self::save_vault_to_disk(session);
                        }
                    }
                }
                Self::load_url_into_active_viewport("panda://vault", None);
            }
            "vault-reset" => {
                let confirmed = unsafe {
                    Self::confirm_dialog(
                        "Elimina e Azzera Cassaforte",
                        "Vuoi davvero eliminare tutte le password salvate e azzerare la Cassaforte?",
                    )
                };
                if confirmed {
                    let mut guard = lock_session();
                    if let Some(session) = guard.as_mut() {
                        if let Some(prof) = session
                            .workspace
                            .active_profile()
                            .filter(|p| !p.is_temporary)
                        {
                            let vp = session
                                .data_dir
                                .join("profiles")
                                .join(&prof.id)
                                .join("vault.enc");
                            let _ = std::fs::remove_file(vp);
                        }
                        session.vault_key = None;
                        session.vault_entries.clear();
                        session.vault_error = None;
                        session.config.vault.configured = false;
                        session.config.vault.master_password_salt_hex = None;
                        session.config.vault.master_password_verifier_hex = None;
                        let _ = session.config.save_to_file(&session.config_path);
                    }
                }
                Self::load_url_into_active_viewport("panda://vault", None);
            }
            "gdpr-export" => {
                let guard = lock_session();
                if let Some(session) = guard.as_ref() {
                    let dl_dir = PathBuf::from(&session.config.general.download_dir);
                    let export_dir = dl_dir.join(format!(
                        "IlPanda-GDPR-Export-{}",
                        Self::chrono_fallback_id()
                    ));
                    let prof = session.workspace.active_profile();
                    let bookmarks = prof
                        .map(|p| {
                            p.folders
                                .iter()
                                .flat_map(|f| f.bookmarks.iter())
                                .map(|b| BookmarkItem {
                                    title: b.title.clone(),
                                    url: b.url.clone(),
                                    date_added: "2026".to_string(),
                                })
                                .collect()
                        })
                        .unwrap_or_default();
                    let history = prof
                        .map(|p| {
                            p.visited_sites
                                .iter()
                                .map(|s| HistoryItem {
                                    title: s.origin.clone(),
                                    url: s.origin.clone(),
                                    last_visit: format!("{}", s.last_visited_unix),
                                    visit_count: s.visit_count.min(u32::MAX as u64) as u32,
                                })
                                .collect()
                        })
                        .unwrap_or_default();
                    let udata = ExportableUserData {
                        profile_id: prof
                            .map(|p| p.id.clone())
                            .unwrap_or_else(|| "default".into()),
                        exported_at_utc: format!("{}", Self::chrono_fallback_id()),
                        bookmarks,
                        history,
                        preferences: serde_json::to_value(&session.config)
                            .unwrap_or_else(|_| serde_json::json!({})),
                    };
                    if let Err(e) = export_profile_gdpr(&udata, &export_dir) {
                        eprintln!("⚠️ Errore export GDPR: {}", e);
                    } else {
                        println!("✅ Dati GDPR esportati in {:?}", export_dir);
                    }
                }
                Self::load_url_into_active_viewport("panda://settings?tab=privacy", None);
            }
            "download-start" => {
                let mut src = String::new();
                let mut conns: usize = 4;
                for (k, v) in parsed.query_pairs() {
                    match k.as_ref() {
                        "url" | "src" => src = v.into_owned(),
                        "conns" => conns = v.parse().unwrap_or(4),
                        _ => {}
                    }
                }
                let trimmed_src = src.trim().to_string();
                if !trimmed_src.is_empty() {
                    let (mgr, dl_cfg, req_p2p) = {
                        let guard = lock_session();
                        match guard.as_ref() {
                            Some(s) => (
                                s.downloads.clone(),
                                s.config.downloads.clone(),
                                s.config.downloads.require_manual_approval_p2p,
                            ),
                            None => return,
                        }
                    };
                    let is_p2p = trimmed_src.starts_with("magnet:")
                        || trimmed_src
                            .split(['?', '#'])
                            .next()
                            .unwrap_or("")
                            .ends_with(".torrent");
                    if is_p2p {
                        if req_p2p {
                            let dl_dir = PathBuf::from(&dl_cfg.default_dir);
                            let _ = mgr.enqueue_p2p_pending(&trimmed_src, &dl_dir);
                        } else {
                            let dl_dir = PathBuf::from(&dl_cfg.default_dir);
                            let _ = mgr.start_magnet_or_torrent(&trimmed_src, &dl_dir);
                        }
                    } else {
                        let file_guess = trimmed_src
                            .split(['?', '#'])
                            .next()
                            .unwrap_or(&trimmed_src)
                            .rsplit('/')
                            .next()
                            .unwrap_or("download.bin");
                        let cat = DownloadCategory::classify(file_guess, None);
                        let suggested_dir = cat.resolve_dir(&dl_cfg);
                        let final_dir = if dl_cfg.always_ask_location {
                            unsafe {
                                Self::choose_download_dir_dialog(&suggested_dir)
                                    .unwrap_or(suggested_dir)
                            }
                        } else {
                            suggested_dir
                        };
                        match mgr.start_http_download_checked(
                            &trimmed_src,
                            &final_dir,
                            conns.clamp(2, 16) as u8,
                            false,
                        ) {
                            DownloadStartOutcome::DuplicateCompleted { path, .. } => {
                                let force = unsafe {
                                    Self::confirm_dialog(
                                        "File già scaricato",
                                        &format!("Il file è già presente:\n{}\nVuoi scaricarne una nuova copia?", path),
                                    )
                                };
                                if force {
                                    let _ = mgr.start_http_download_checked(
                                        &trimmed_src,
                                        &final_dir,
                                        conns.clamp(2, 16) as u8,
                                        true,
                                    );
                                }
                            }
                            DownloadStartOutcome::DuplicateActive(_)
                            | DownloadStartOutcome::Started(_)
                            | DownloadStartOutcome::PendingApproval(_) => {}
                        }
                    }
                }
                Self::load_url_into_active_viewport("panda://downloads", None);
            }
            "download-approve" => {
                let id = parsed
                    .query_pairs()
                    .find(|(k, _)| k == "id")
                    .map(|(_, v)| v.into_owned())
                    .unwrap_or_default();
                let mgr = {
                    let guard = lock_session();
                    guard.as_ref().map(|s| s.downloads.clone())
                };
                if let Some(m) = mgr {
                    if !id.is_empty() {
                        let _ = m.approve_p2p_download(&id);
                    }
                }
                Self::load_url_into_active_viewport("panda://downloads", None);
            }
            "download-resume" => {
                let id = parsed
                    .query_pairs()
                    .find(|(k, _)| k == "id")
                    .map(|(_, v)| v.into_owned())
                    .unwrap_or_default();
                let mgr = {
                    let guard = lock_session();
                    guard.as_ref().map(|s| s.downloads.clone())
                };
                if let Some(m) = mgr {
                    if !id.is_empty() {
                        let _ = m.resume_download(&id);
                    }
                }
                Self::load_url_into_active_viewport("panda://downloads", None);
            }
            "onboarding-skip" => {
                {
                    let mut guard = lock_session();
                    if let Some(session) = guard.as_mut() {
                        session.config.onboarding.completed = true;
                        let _ = session.config.save_to_file(&session.config_path);
                    }
                }
                Self::create_and_activate_profile_with_target(
                    "Personale",
                    false,
                    "panda://newtab",
                    true,
                );
            }
            "ctx-remove-origin" => {
                let origin = parsed
                    .query_pairs()
                    .find(|(k, _)| k == "origin")
                    .map(|(_, v)| v.into_owned())
                    .unwrap_or_default();
                {
                    let mut guard = lock_session();
                    if let Some(session) = guard.as_mut() {
                        session
                            .config
                            .context_menu
                            .allowed_origins
                            .retain(|o| o != &origin);
                        session.session_unlocked_ctx_origins.remove(&origin);
                        Self::invalidate_all_injections(session);
                        let _ = session.config.save_to_file(&session.config_path);
                    }
                }
                Self::load_url_into_active_viewport("panda://settings?tab=generale", None);
            }
            "import-browser" => {
                let key = parsed
                    .query_pairs()
                    .find(|(k, _)| k == "browser")
                    .map(|(_, v)| v.into_owned())
                    .unwrap_or_default();
                let mut total_bm = 0usize;
                let mut total_h = 0usize;
                let mut total_sc = 0usize;
                let mut matched_profiles = 0usize;
                let mut browser_label = key.clone();
                if let Some(target_browser) = SupportedBrowser::from_key(&key) {
                    browser_label = target_browser.display_name().to_string();
                    let profiles: Vec<_> = detect_installed_browsers()
                        .into_iter()
                        .filter(|p| p.browser == target_browser)
                        .collect();
                    matched_profiles = profiles.len();
                    for prof in profiles {
                        let data = import_from_profile(
                            &prof,
                            ImportSelection {
                                bookmarks: true,
                                history: true,
                                top_sites: true,
                            },
                        );
                        let mut guard = lock_session();
                        if let Some(session) = guard.as_mut() {
                            let folder = if prof.profile_name == "Default" {
                                format!("Importati da {}", data.browser_label)
                            } else {
                                format!(
                                    "Importati da {} ({})",
                                    data.browser_label, prof.profile_name
                                )
                            };
                            total_bm += session
                                .workspace
                                .import_bookmarks_dedup(&folder, &data.bookmarks);
                            total_h += session.workspace.import_history_dedup(&data.history);
                            total_sc += session.workspace.fill_empty_shortcuts(&data.top_sites, 24);
                            let _ = session.workspace.save_to_file(&session.workspace_path);
                        }
                    }
                }
                let summary_msg = if matched_profiles == 0 {
                    format!(
                        "Nessun profilo {} trovato o accessibile in sandbox.\n\nUsa \"Importa da file (HTML / JSON)\" per importare direttamente i segnalibri esportati.",
                        browser_label
                    )
                } else {
                    format!(
                        "Importazione da {} completata ({} profili):\n• {} segnalibri\n• {} voci cronologia\n• {} scorciatoie",
                        browser_label, matched_profiles, total_bm, total_h, total_sc
                    )
                };
                println!("📥 {}", summary_msg.replace('\n', " | "));
                Self::show_themed_notice("Importazione browser", &summary_msg);
                Self::rebuild_sidebar_workspace_ui();
                Self::load_url_into_active_viewport("panda://bookmarks", None);
            }
            "import-bookmarks-file" => {
                let (gtk, win) = {
                    let guard = lock_session();
                    match guard.as_ref() {
                        Some(s) => (s.gtk, Self::shell_handles().window),
                        None => return,
                    }
                };
                let chosen: Option<String> = unsafe {
                    let title = safe_cstr("Importa segnalibri (HTML / JSON / Plist)");
                    let cancel = safe_cstr("Annulla");
                    let open = safe_cstr("Importa");
                    let dialog = (gtk.gtk_file_chooser_dialog_new)(
                        title.as_ptr(),
                        win,
                        0,
                        cancel.as_ptr(),
                        -6,
                        open.as_ptr(),
                        -3,
                        ptr::null(),
                    );
                    let filter = (gtk.gtk_file_filter_new)();
                    let f_name =
                        safe_cstr("Segnalibri (*.html, *.htm, *.json, *.plist, Bookmarks)");
                    (gtk.gtk_file_filter_set_name)(filter, f_name.as_ptr());
                    for pat in [
                        b"*.html\0".as_ptr(),
                        b"*.htm\0".as_ptr(),
                        b"*.json\0".as_ptr(),
                        b"*.plist\0".as_ptr(),
                        b"Bookmarks\0".as_ptr(),
                    ] {
                        (gtk.gtk_file_filter_add_pattern)(filter, pat as *const c_char);
                    }
                    (gtk.gtk_file_chooser_add_filter)(dialog, filter);
                    let resp = (gtk.gtk_dialog_run)(dialog);
                    let mut path_out = None;
                    if resp == -3 {
                        let fname_ptr = (gtk.gtk_file_chooser_get_filename)(dialog);
                        if !fname_ptr.is_null() {
                            path_out =
                                Some(CStr::from_ptr(fname_ptr).to_string_lossy().to_string());
                            (gtk.g_free)(fname_ptr as *mut c_void);
                        }
                    }
                    (gtk.gtk_widget_destroy)(dialog);
                    path_out
                };
                if let Some(p_str) = chosen {
                    match ilpanda_core::importer::import_bookmarks_from_file(std::path::Path::new(
                        &p_str,
                    )) {
                        Ok(bms) => {
                            let imported = {
                                let mut guard = lock_session();
                                if let Some(session) = guard.as_mut() {
                                    let n = session
                                        .workspace
                                        .import_bookmarks_dedup("Importati da file", &bms);
                                    let _ = session.workspace.save_to_file(&session.workspace_path);
                                    n
                                } else {
                                    0
                                }
                            };
                            Self::show_themed_notice(
                                "Importazione segnalibri",
                                &format!("Importati {} segnalibri da file.", imported),
                            );
                            Self::rebuild_sidebar_workspace_ui();
                            Self::load_url_into_active_viewport("panda://bookmarks", None);
                        }
                        Err(err) => {
                            Self::show_themed_notice("Errore importazione", &err);
                        }
                    }
                }
            }
            "download-torrent-file" => {
                let (gtk, win, mgr, dl_dir) = {
                    let guard = lock_session();
                    match guard.as_ref() {
                        Some(s) => (
                            s.gtk,
                            Self::shell_handles().window,
                            s.downloads.clone(),
                            PathBuf::from(&s.config.general.download_dir),
                        ),
                        None => return,
                    }
                };
                unsafe {
                    let title = safe_cstr("Apri file Torrent (.torrent)");
                    let cancel = safe_cstr("Annulla");
                    let open = safe_cstr("Avvia download");
                    let dialog = (gtk.gtk_file_chooser_dialog_new)(
                        title.as_ptr(),
                        win,
                        0,
                        cancel.as_ptr(),
                        -6,
                        open.as_ptr(),
                        -3,
                        ptr::null(),
                    );
                    let filter = (gtk.gtk_file_filter_new)();
                    let f_name = safe_cstr("File BitTorrent (*.torrent)");
                    (gtk.gtk_file_filter_set_name)(filter, f_name.as_ptr());
                    (gtk.gtk_file_filter_add_pattern)(
                        filter,
                        b"*.torrent\0".as_ptr() as *const c_char,
                    );
                    (gtk.gtk_file_chooser_add_filter)(dialog, filter);
                    let resp = (gtk.gtk_dialog_run)(dialog);
                    let mut chosen: Option<String> = None;
                    if resp == -3 {
                        let fname_ptr = (gtk.gtk_file_chooser_get_filename)(dialog);
                        if !fname_ptr.is_null() {
                            chosen = Some(CStr::from_ptr(fname_ptr).to_string_lossy().to_string());
                            (gtk.g_free)(fname_ptr as *mut c_void);
                        }
                    }
                    (gtk.gtk_widget_destroy)(dialog);
                    if let Some(path_str) = chosen {
                        if let Err(e) = mgr.start_magnet_or_torrent(&path_str, &dl_dir) {
                            eprintln!("⚠️ Torrent local file error: {}", e);
                        }
                    }
                }
                Self::load_url_into_active_viewport("panda://downloads", None);
            }
            "download-remove" => {
                let id = parsed
                    .query_pairs()
                    .find(|(k, _)| k == "id")
                    .map(|(_, v)| v.into_owned())
                    .unwrap_or_default();
                let mgr = {
                    let guard = lock_session();
                    guard.as_ref().map(|s| s.downloads.clone())
                };
                if let Some(m) = mgr {
                    if !id.is_empty() {
                        m.remove_download(&id);
                    }
                }
                Self::load_url_into_active_viewport("panda://downloads", None);
            }
            "download-clear" => {
                let mgr = {
                    let guard = lock_session();
                    guard.as_ref().map(|s| s.downloads.clone())
                };
                if let Some(m) = mgr {
                    m.clear_completed();
                }
                Self::load_url_into_active_viewport("panda://downloads", None);
            }
            "download-open-folder" => {
                let id = parsed
                    .query_pairs()
                    .find(|(k, _)| k == "id")
                    .map(|(_, v)| v.into_owned())
                    .unwrap_or_default();
                let target_dir = {
                    let guard = lock_session();
                    guard.as_ref().and_then(|s| {
                        let fallback = PathBuf::from(&s.config.general.download_dir);
                        let found = s
                            .downloads
                            .list_downloads()
                            .into_iter()
                            .find(|d| d.id == id);
                        found
                            .and_then(|d| {
                                let p = PathBuf::from(&d.dest_path);
                                p.parent().map(|par| par.to_path_buf())
                            })
                            .or(Some(fallback))
                    })
                };
                if let Some(dir) = target_dir {
                    #[cfg(target_os = "linux")]
                    let _ = std::process::Command::new("xdg-open").arg(&dir).spawn();
                    #[cfg(target_os = "macos")]
                    let _ = std::process::Command::new("open").arg(&dir).spawn();
                    #[cfg(target_os = "windows")]
                    let _ = std::process::Command::new("explorer").arg(&dir).spawn();
                }
            }
            "news-category" => {
                let cat = parsed
                    .query_pairs()
                    .find(|(k, _)| k == "cat")
                    .map(|(_, v)| v.into_owned())
                    .unwrap_or_default()
                    .trim()
                    .to_lowercase();
                {
                    let mut guard = lock_session();
                    if let Some(session) = guard.as_mut() {
                        if cat == "off" || cat.is_empty() {
                            session.config.general.news_enabled = false;
                            session.news_items.clear();
                        } else {
                            session.config.general.news_enabled = true;
                            session.config.apply_setting("general.news_category", &cat);
                            if let Some(prof) = session.workspace.active_profile_mut() {
                                let entry =
                                    prof.news_interest_scores.entry(cat.clone()).or_insert(0);
                                *entry = entry.saturating_add(1).min(500);
                                let _ = session.workspace.save_to_file(&session.workspace_path);
                            }
                            session.news_items = fetch_news_cached(
                                &session.config.general.news_category,
                                &session.config.general.news_language,
                                60,
                                false,
                            );
                        }
                        let _ = session.config.save_to_file(&session.config_path);
                    }
                }
                Self::load_url_into_active_viewport("panda://newtab", None);
            }
            "news-lang" => {
                let lang = parsed
                    .query_pairs()
                    .find(|(k, _)| k == "lang")
                    .map(|(_, v)| v.into_owned())
                    .unwrap_or_default();
                {
                    let mut guard = lock_session();
                    if let Some(session) = guard.as_mut() {
                        session.config.apply_setting("general.news_language", &lang);
                        if session.config.general.news_enabled {
                            session.news_items = fetch_news_cached(
                                &session.config.general.news_category,
                                &session.config.general.news_language,
                                60,
                                false,
                            );
                        }
                        let _ = session.config.save_to_file(&session.config_path);
                    }
                }
                Self::load_url_into_active_viewport("panda://newtab", None);
            }
            "news-activate" => {
                {
                    let mut guard = lock_session();
                    if let Some(session) = guard.as_mut() {
                        session.config.general.news_enabled = true;
                        session.news_items = fetch_news_cached(
                            &session.config.general.news_category,
                            &session.config.general.news_language,
                            60,
                            false,
                        );
                        let _ = session.config.save_to_file(&session.config_path);
                    }
                }
                Self::load_url_into_active_viewport("panda://newtab", None);
            }
            "news-refresh" => {
                {
                    let mut guard = lock_session();
                    if let Some(session) = guard.as_mut() {
                        if session.config.general.news_enabled {
                            session.news_items = fetch_news_cached(
                                &session.config.general.news_category,
                                &session.config.general.news_language,
                                60,
                                true,
                            );
                        }
                    }
                }
                Self::load_url_into_active_viewport("panda://newtab", None);
            }
            "langpack-install" => {
                let lang = parsed
                    .query_pairs()
                    .find(|(k, _)| k == "lang")
                    .map(|(_, v)| v.into_owned())
                    .unwrap_or_default();
                {
                    let guard = lock_session();
                    if let Some(session) = guard.as_ref() {
                        let _ = session.translator_mgr.install_pack(&lang);
                    }
                }
                Self::load_url_into_active_viewport("panda://settings?tab=generale", None);
            }
            "check-updates" => {
                let cur_ver = ilpanda_core::version().to_string();
                std::thread::spawn(move || {
                    let updater = PandaUpdater::new(&cur_ver);
                    let (status, release_opt) = updater.check_latest_update();
                    match status {
                        UpdateStatus::UpdateAvailable {
                            latest_version,
                            release_url,
                            is_flatpak,
                            instruction_message,
                            ..
                        } => {
                            let target_url = release_opt
                                .as_ref()
                                .and_then(PandaUpdater::pick_platform_asset)
                                .map(|a| a.browser_download_url.clone())
                                .unwrap_or(release_url);
                            if let Ok(mut slot) = PENDING_UPDATE_INFO.lock() {
                                *slot = Some((
                                    latest_version,
                                    target_url,
                                    instruction_message,
                                    is_flatpak,
                                    release_opt,
                                ));
                            }
                        }
                        UpdateStatus::UpToDate => {
                            if let Ok(mut fb) = PENDING_UPDATE_FEEDBACK.lock() {
                                *fb = Some(UpdateFeedback {
                                    message: format!(
                                        "✅ IlPanda v{} è già aggiornato all'ultima versione disponibile.",
                                        cur_ver
                                    ),
                                    show_action_button: false,
                                    open_fallback_url: None,
                                });
                            }
                        }
                        UpdateStatus::CheckFailed(err) => {
                            if let Ok(mut fb) = PENDING_UPDATE_FEEDBACK.lock() {
                                *fb = Some(UpdateFeedback {
                                    message: format!(
                                        "⚠️ Controllo aggiornamenti non riuscito: {}",
                                        err
                                    ),
                                    show_action_button: false,
                                    open_fallback_url: None,
                                });
                            }
                        }
                    }
                });
                Self::load_url_into_active_viewport("panda://about", None);
            }
            "langpack-remove" => {
                let lang = parsed
                    .query_pairs()
                    .find(|(k, _)| k == "lang")
                    .map(|(_, v)| v.into_owned())
                    .unwrap_or_default();
                {
                    let guard = lock_session();
                    if let Some(session) = guard.as_ref() {
                        let _ = session.translator_mgr.uninstall_pack(&lang);
                    }
                }
                Self::load_url_into_active_viewport("panda://settings?tab=generale", None);
            }
            _ => {}
        }
    }

    fn run_automatic_memory_sweep(session: &mut BrowserSession) -> (usize, Vec<WebViewHandle>) {
        let timeout_secs = (session
            .config
            .performance
            .tab_suspension_timeout_minutes
            .max(1) as u64)
            * 60;
        let max_ram_mb = (session.config.performance.max_ram_mb_per_tab as usize).max(64)
            * session.tabs.len().max(2);
        let max_active_tabs = session.config.performance.max_active_tabs as usize;
        let mgr = MustMemoryManager::with_limits(
            std::time::Duration::from_secs(timeout_secs),
            max_ram_mb,
            max_active_tabs,
        );
        let suspended = mgr.process_tab_suspensions(&mut session.tabs);

        // H-12: Reclaim WebViews owned by suspended tabs (caller destroys GTK widgets unlocked)
        let active_id = session
            .tabs
            .get(session.active_tab_idx)
            .map(|t| t.id.clone());
        let mut to_destroy = Vec::new();
        for tab in &session.tabs {
            if matches!(tab.state, TabState::Suspended { .. })
                && active_id.as_deref() != Some(tab.id.as_str())
            {
                if let Some(wv) = session.tab_webviews.remove(&tab.id) {
                    session.injected_tab_cache.remove(&tab.id);
                    session.filter_applied_views.remove(&(wv.as_raw() as usize));
                    to_destroy.push(wv);
                }
            }
        }

        if let Some(ref webkit) = session.webkit {
            if let Some(ctx) = Self::shell_handles()
                .current_context
                .or_else(|| webkit.default_context())
            {
                webkit.set_context_cache_model(ctx, 0);
                if suspended > 0 {
                    webkit.clear_context_cache(ctx);
                }
            }
        }

        MustMemoryManager::compact_host_heap();
        (suspended, to_destroy)
    }

    unsafe extern "C" fn on_auto_optimize_tick(_data: *mut c_void) -> c_int {
        let (suspended, to_destroy, gtk) = {
            let mut guard = lock_session();
            match guard.as_mut() {
                Some(session) => {
                    let lock_secs = (session.config.vault.auto_lock_minutes.max(1) as u64) * 60;
                    if session.vault_key.is_some()
                        && session.last_vault_activity.elapsed()
                            >= std::time::Duration::from_secs(lock_secs)
                    {
                        session.vault_key = None;
                        session.vault_salt = [0u8; 16];
                        session.vault_iters = PBKDF2_DEFAULT_ITERATIONS;
                        session.vault_entries.clear();
                    }
                    let (susp, views) = Self::run_automatic_memory_sweep(session);
                    (susp, views, session.gtk)
                }
                None => return 1,
            }
        };
        Self::destroy_tab_webviews(gtk, Self::shell_handles().card_box, to_destroy);
        if suspended > 0 {
            Self::rebuild_tabs_ui();
        }
        1
    }

    fn compact_ram_internal() {
        let (to_destroy, gtk_opt) = {
            let mut guard = lock_session();
            match guard.as_mut() {
                Some(session) => {
                    let active = session.active_tab_idx;
                    for (idx, t) in session.tabs.iter_mut().enumerate() {
                        if idx != active {
                            t.state = TabState::Inactive {
                                last_interaction: Instant::now()
                                    - std::time::Duration::from_secs(3600),
                            };
                        }
                    }
                    let (_, views) = Self::run_automatic_memory_sweep(session);
                    (views, Some(session.gtk))
                }
                None => (Vec::new(), None),
            }
        };
        if let Some(gtk) = gtk_opt {
            Self::destroy_tab_webviews(gtk, Self::shell_handles().card_box, to_destroy);
        }
    }

    unsafe extern "C" fn on_permission_request(
        webview: *mut c_void,
        request: *mut c_void,
        _user_data: *mut c_void,
    ) -> c_int {
        let Some(req_handle) = PermissionRequestHandle::from_raw(request) else {
            return 0;
        };
        let Some(wv_handle) = WebViewHandle::from_raw(webview) else {
            return 0;
        };
        let (webkit, current_uri, origin, kind, policy_decision, prompt_label) = {
            let mut guard = lock_session();
            let Some(session) = guard.as_mut() else {
                return 0;
            };
            let Some(wk) = session.webkit.clone() else {
                return 0;
            };
            let cur = wk.current_uri(wv_handle).unwrap_or_default();
            let origin = Self::origin_key_from_url(&cur);
            let kind = wk.classify_permission_request(req_handle);
            // Block device enumeration silently to curb fingerprinting
            if matches!(kind, WebKitPermissionKind::DeviceInfo) {
                wk.permission_deny(req_handle);
                return 1;
            }
            let mapped = match kind {
                WebKitPermissionKind::Geolocation => {
                    Some((PermissionType::Geolocation, "Posizione geografica (GPS)"))
                }
                WebKitPermissionKind::Notifications => {
                    Some((PermissionType::Notifications, "Notifiche desktop"))
                }
                WebKitPermissionKind::Microphone => Some((PermissionType::Microphone, "Microfono")),
                WebKitPermissionKind::Camera => Some((PermissionType::Camera, "Fotocamera")),
                WebKitPermissionKind::CameraAndMicrophone => {
                    Some((PermissionType::CameraMicrophone, "Fotocamera e Microfono"))
                }
                WebKitPermissionKind::Clipboard => {
                    Some((PermissionType::Clipboard, "Appunti (Clipboard)"))
                }
                WebKitPermissionKind::DisplayCapture => {
                    return {
                        drop(guard);
                        Self::prompt_and_respond_special_perm(
                            &wk,
                            req_handle,
                            &cur,
                            &origin,
                            "Condivisione schermo",
                        )
                    };
                }
                WebKitPermissionKind::PointerLock => {
                    return {
                        drop(guard);
                        Self::prompt_and_respond_special_perm(
                            &wk,
                            req_handle,
                            &cur,
                            &origin,
                            "Blocco del puntatore",
                        )
                    };
                }
                WebKitPermissionKind::WebsiteDataAccess => {
                    return {
                        drop(guard);
                        Self::prompt_and_respond_special_perm(
                            &wk,
                            req_handle,
                            &cur,
                            &origin,
                            "Accesso ai dati/cookie cross-site",
                        )
                    };
                }
                WebKitPermissionKind::DeviceInfo | WebKitPermissionKind::Unknown => None,
            };

            let Some((ptype, label)) = mapped else {
                // Unknown permission kinds fail closed (H-01)
                wk.permission_deny(req_handle);
                return 1;
            };

            let effective_state = if let Some(map) = session.permissions_map.get_mut(&origin) {
                let st = if ptype == PermissionType::CameraMicrophone {
                    let cam = map.get(&PermissionType::Camera).cloned();
                    let mic = map.get(&PermissionType::Microphone).cloned();
                    let both = map.get(&PermissionType::CameraMicrophone).cloned();
                    if matches!(both, Some(PermissionState::AlwaysDeny))
                        || matches!(cam, Some(PermissionState::AlwaysDeny))
                        || matches!(mic, Some(PermissionState::AlwaysDeny))
                    {
                        Some(PermissionState::AlwaysDeny)
                    } else if matches!(
                        both,
                        Some(PermissionState::AlwaysAllow | PermissionState::AllowOnce)
                    ) {
                        both
                    } else if matches!(
                        cam,
                        Some(PermissionState::AlwaysAllow | PermissionState::AllowOnce)
                    ) && matches!(
                        mic,
                        Some(PermissionState::AlwaysAllow | PermissionState::AllowOnce)
                    ) {
                        if cam == Some(PermissionState::AllowOnce)
                            || mic == Some(PermissionState::AllowOnce)
                        {
                            Some(PermissionState::AllowOnce)
                        } else {
                            Some(PermissionState::AlwaysAllow)
                        }
                    } else {
                        Some(PermissionState::AskEveryTime)
                    }
                } else {
                    map.get(&ptype).cloned()
                };
                if st == Some(PermissionState::AllowOnce) {
                    // Consume one-time grant immediately (H-01)
                    map.insert(ptype, PermissionState::AskEveryTime);
                    if ptype == PermissionType::CameraMicrophone {
                        if map.get(&PermissionType::Camera) == Some(&PermissionState::AllowOnce) {
                            map.insert(PermissionType::Camera, PermissionState::AskEveryTime);
                        }
                        if map.get(&PermissionType::Microphone) == Some(&PermissionState::AllowOnce)
                        {
                            map.insert(PermissionType::Microphone, PermissionState::AskEveryTime);
                        }
                    }
                    if let Some(prof) = session
                        .workspace
                        .active_profile()
                        .filter(|p| !p.is_temporary)
                    {
                        let p_path = session
                            .data_dir
                            .join("profiles")
                            .join(&prof.id)
                            .join("permissions.json");
                        let _ = PermissionInterceptor::save_disk_sync(
                            &p_path,
                            &session.permissions_map,
                        );
                    }
                }
                st
            } else {
                None
            };

            let dec = match effective_state {
                Some(PermissionState::AlwaysAllow | PermissionState::AllowOnce) => 1i8,
                Some(PermissionState::AlwaysDeny | PermissionState::SimulatedFake) => -1i8,
                _ => 0i8,
            };
            (wk, cur, origin, kind, dec, label)
        };
        let _ = kind;

        match policy_decision {
            1 => webkit.permission_allow(req_handle),
            -1 => webkit.permission_deny(req_handle),
            _ if current_uri.starts_with("http://") || current_uri.starts_with("https://") => {
                if !Self::allow_permission_prompt(&origin) {
                    webkit.permission_deny(req_handle);
                    return 1;
                }
                let ok = Self::confirm_dialog(
                    "Richiesta Permesso Sito",
                    &format!(
                        "Il sito\n{}\nchiede: {}.\nConsentire?",
                        origin, prompt_label
                    ),
                );
                if ok {
                    webkit.permission_allow(req_handle);
                } else {
                    webkit.permission_deny(req_handle);
                }
            }
            _ => webkit.permission_deny(req_handle),
        }
        1
    }

    fn allow_permission_prompt(origin: &str) -> bool {
        let now = Instant::now();
        let mut last = LAST_PERM_PROMPT.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((ref prev_origin, prev_ts)) = *last {
            if prev_origin == origin && now.duration_since(prev_ts).as_secs() < 5 {
                return false;
            }
        }
        *last = Some((origin.to_string(), now));
        true
    }

    unsafe fn prompt_and_respond_special_perm(
        webkit: &WebKitAdapter,
        req_handle: PermissionRequestHandle,
        current_uri: &str,
        origin: &str,
        label: &str,
    ) -> c_int {
        if !(current_uri.starts_with("http://") || current_uri.starts_with("https://"))
            || !Self::allow_permission_prompt(origin)
        {
            webkit.permission_deny(req_handle);
            return 1;
        }
        let ok = Self::confirm_dialog(
            "Richiesta Permesso Sensibile",
            &format!("Il sito\n{}\nchiede: {}.\nConsentire?", origin, label),
        );
        if ok {
            webkit.permission_allow(req_handle);
        } else {
            webkit.permission_deny(req_handle);
        }
        1
    }

    unsafe extern "C" fn on_decide_policy(
        webview: *mut c_void,
        decision: *mut c_void,
        decision_type: c_int,
        _user_data: *mut c_void,
    ) -> c_int {
        let Some(decision_handle) = PolicyDecisionHandle::from_raw(decision) else {
            return 0;
        };
        let webkit = {
            let guard = lock_session();
            match guard.as_ref().and_then(|s| s.webkit.clone()) {
                Some(w) => w,
                None => return 0,
            }
        };

        if decision_type == 2 {
            if let Some((resp_uri, mime)) = webkit.response_decision_uri_and_mime(decision_handle) {
                let mime_l = mime.to_ascii_lowercase();
                let dangerous_mime = matches!(
                    mime_l.as_str(),
                    "application/x-msdownload"
                        | "application/x-msdos-program"
                        | "application/x-executable"
                        | "application/x-sh"
                        | "application/x-shellscript"
                        | "application/x-desktop"
                        | "application/x-apple-diskimage"
                );
                if (resp_uri.starts_with("http://") || resp_uri.starts_with("https://"))
                    && (is_dangerous_download_url(&resp_uri) || dangerous_mime)
                {
                    webkit.decision_ignore(decision_handle);
                    eprintln!(
                        "🛡️ Anti-Drive-By Download (RESPONSE): bloccato {} ({})",
                        resp_uri, mime_l
                    );
                    // Stay on the current page instead of hijacking the tab to panda://downloads
                    return 1;
                }
            }
            return 0;
        }

        if decision_type != 0 && decision_type != 1 {
            return 0;
        }

        let nav_info = webkit.navigation_decision_info(decision_handle);
        let uri = match nav_info.uri {
            Some(u) => u,
            None => return 0,
        };

        let scheme_clean: String = uri
            .chars()
            .filter(|c| !c.is_control() && !c.is_whitespace())
            .collect::<String>()
            .to_ascii_lowercase();
        if scheme_clean.starts_with("javascript:")
            || scheme_clean.starts_with("vbscript:")
            || scheme_clean.starts_with("data:text/html")
            || scheme_clean.starts_with("data:image/svg+xml")
        {
            webkit.decision_ignore(decision_handle);
            eprintln!("🛡️ Security Block: Schema eseguibile bloccato in navigazione");
            return 1;
        }

        // M-21: Never let subframes navigate to internal/action/external schemes or hijack main frame
        if !nav_info.is_main_frame {
            if !(scheme_clean.starts_with("http://")
                || scheme_clean.starts_with("https://")
                || scheme_clean.starts_with("blob:")
                || scheme_clean == "about:blank")
            {
                webkit.decision_ignore(decision_handle);
                return 1;
            }
            if scheme_clean.starts_with("http://") || scheme_clean.starts_with("https://") {
                let blocked_sub = {
                    let mut guard = lock_session();
                    guard
                        .as_mut()
                        .map(|s| {
                            let shield_on = s.config.privacy.must_shield_enabled
                                && s.config.privacy.adblock_enabled;
                            let ext_blk = s.ext_mgr.should_block_url_by_extensions(&uri);
                            let sh_blk = shield_on && s.must_engine.shield.should_block(&uri);
                            if ext_blk || sh_blk {
                                s.workspace.record_shield_savings(1, 24_576, 1);
                                true
                            } else {
                                false
                            }
                        })
                        .unwrap_or(false)
                };
                if blocked_sub {
                    webkit.decision_ignore(decision_handle);
                    return 1;
                }
            }
            return 0;
        }

        // M-22: Block unsolicited popup windows and route user-initiated popups through privacy filters
        if decision_type == 1 && !nav_info.is_user_gesture {
            webkit.decision_ignore(decision_handle);
            return 1;
        }

        let current_wv_uri = WebViewHandle::from_raw(webview)
            .and_then(|wv| webkit.current_uri(wv))
            .unwrap_or_default();

        // Block web origins from navigating directly to file://
        if scheme_clean.starts_with("file://")
            && (current_wv_uri.starts_with("http://") || current_wv_uri.starts_with("https://"))
        {
            webkit.decision_ignore(decision_handle);
            return 1;
        }

        if uri.starts_with("panda://action/") {
            webkit.decision_ignore(decision_handle);
            if Self::is_internal_webview_uri(&current_wv_uri) {
                Self::navigate_to(&uri);
                return 1;
            }
            let is_official_store = url::Url::parse(&current_wv_uri)
                .ok()
                .map(|u| {
                    u.scheme() == "https"
                        && match u.host_str().unwrap_or("") {
                            "chromewebstore.google.com" => true,
                            "addons.mozilla.org" => true,
                            "chrome.google.com" => u.path().starts_with("/webstore"),
                            _ => false,
                        }
                })
                .unwrap_or(false);
            if is_official_store && uri.starts_with("panda://action/install-store?") {
                let encoded: String =
                    url::form_urlencoded::byte_serialize(current_wv_uri.as_bytes()).collect();
                Self::navigate_to(&Self::trusted_action_url(&format!(
                    "panda://action/install-store?url={}",
                    encoded
                )));
                return 1;
            }
            eprintln!(
                "🛡️ Security Block: Sito esterno '{}' ha tentato di invocare '{}'",
                current_wv_uri, uri
            );
            return 1;
        }

        // Allow internal base URI emitted asynchronously by load_html
        if uri == "panda://internal/" || uri == "about:blank" {
            webkit.decision_use(decision_handle);
            return 0;
        }
        if uri.starts_with("panda://") {
            webkit.decision_ignore(decision_handle);
            Self::navigate_to(&uri);
            return 1;
        }
        if uri.starts_with("magnet:") {
            webkit.decision_ignore(decision_handle);
            let (mgr, dl_dir) = {
                let guard = lock_session();
                match guard.as_ref() {
                    Some(s) => (
                        s.downloads.clone(),
                        PathBuf::from(&s.config.downloads.default_dir),
                    ),
                    None => return 1,
                }
            };
            let _ = mgr.enqueue_p2p_pending(&uri, &dl_dir);
            Self::navigate_to("panda://downloads");
            return 1;
        }
        let path_part = uri.split(['?', '#']).next().unwrap_or("");
        if path_part.ends_with(".torrent") {
            webkit.decision_ignore(decision_handle);
            let (mgr, dl_dir) = {
                let guard = lock_session();
                match guard.as_ref() {
                    Some(s) => (
                        s.downloads.clone(),
                        PathBuf::from(&s.config.downloads.default_dir),
                    ),
                    None => return 1,
                }
            };
            let _ = mgr.enqueue_p2p_pending(&uri, &dl_dir);
            Self::navigate_to("panda://downloads");
            return 1;
        }
        if path_part.ends_with(".crx") || path_part.ends_with(".xpi") {
            webkit.decision_ignore(decision_handle);
            let ok = Self::confirm_dialog(
                "Installa Estensione",
                &format!("Installare il pacchetto estensione:\n{}?", uri),
            );
            if ok {
                if uri.starts_with("file://") {
                    if let Ok(parsed_file) = url::Url::parse(&uri) {
                        if let Ok(local_path) = parsed_file.to_file_path() {
                            Self::install_dropped_extension_path(&local_path);
                            return 1;
                        }
                    }
                }
                let encoded: String =
                    url::form_urlencoded::byte_serialize(uri.as_bytes()).collect();
                Self::navigate_to(&Self::trusted_action_url(&format!(
                    "panda://action/install-store?url={}",
                    encoded
                )));
            }
            return 1;
        }
        if Self::is_exact_localhost_url(&uri) {
            webkit.decision_use(decision_handle);
            return 0;
        }
        if (uri.starts_with("http://") || uri.starts_with("https://"))
            && is_dangerous_download_url(&uri)
        {
            webkit.decision_ignore(decision_handle);
            eprintln!(
                "🛡️ Anti-Drive-By Download: bloccato eseguibile/script automatico ({})",
                uri
            );
            // Block silently without replacing the active page
            return 1;
        }
        if uri.starts_with("http://") || uri.starts_with("https://") {
            let mut redirect_to: Option<String> = None;
            let blocked = {
                let mut guard = lock_session();
                match guard.as_mut() {
                    Some(s) => {
                        let https_only = s.config.privacy.https_only_mode;
                        let strip_track = s.config.search.strip_tracking_params;
                        let shield_on = s.config.privacy.must_shield_enabled
                            && s.config.privacy.adblock_enabled;
                        // H-11: Use top-level aware extension blocking for main-frame navigations
                        let ext_blk = s.ext_mgr.should_block_top_level_by_extensions(&uri);
                        if ext_blk {
                            s.workspace.record_shield_savings(1, 24_576, 1);
                            true
                        } else {
                            let upgraded = MustEngine::upgrade_https_if_needed(&uri, https_only);
                            let cleaned = if strip_track {
                                MustEngine::strip_tracking_parameters(&upgraded)
                            } else {
                                upgraded
                            };
                            if shield_on && s.must_engine.shield.should_block_top_level(&cleaned) {
                                s.workspace.record_shield_savings(1, 32_768, 1);
                                true
                            } else {
                                if cleaned != uri || decision_type == 1 {
                                    redirect_to = Some(cleaned);
                                }
                                false
                            }
                        }
                    }
                    None => false,
                }
            };
            if blocked {
                webkit.decision_ignore(decision_handle);
                return 1;
            }
            if let Some(target_clean) = redirect_to {
                webkit.decision_ignore(decision_handle);
                if decision_type == 1 {
                    Self::open_url_in_new_tab(&target_clean);
                } else if let Some(wv_handle) = WebViewHandle::from_raw(webview) {
                    webkit.load_uri(wv_handle, &target_clean);
                }
                return 1;
            }
            return 0;
        }
        // M-07: Strict scheme allowlist fallback
        if scheme_clean.starts_with("blob:")
            || scheme_clean == "about:blank"
            || scheme_clean.starts_with("file://")
        {
            return 0;
        }
        webkit.decision_ignore(decision_handle);
        1
    }

    fn download_store_extension_to_temp(raw: &str) -> Result<PathBuf, String> {
        let trimmed = raw.trim();
        let is_valid_chrome_id =
            |s: &str| s.len() == 32 && s.bytes().all(|b| (b'a'..=b'p').contains(&b));
        let is_valid_slug = |s: &str| {
            !s.is_empty()
                && s.len() <= 120
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        };

        let download_url: String;
        let mut ext_suffix = "crx";

        if let Some(cid) = trimmed.strip_prefix("chrome:") {
            if !is_valid_chrome_id(cid) {
                return Err("ID Chrome non valido".into());
            }
            download_url = format!(
                "https://clients2.google.com/service/update2/crx?response=redirect&prodversion=131.0.6778.204&acceptformat=crx2,crx3&x=id%3D{}%26uc",
                cid
            );
        } else if let Some(slug) = trimmed.strip_prefix("firefox:") {
            if !is_valid_slug(slug) {
                return Err("Slug Firefox non valido".into());
            }
            let api_url = format!("https://addons.mozilla.org/api/v5/addons/addon/{}/", slug);
            let out = std::process::Command::new("curl")
                .args([
                    "-fsSL",
                    "--proto",
                    "=https",
                    "--proto-redir",
                    "=https",
                    "--max-redirs",
                    "3",
                    "--max-time",
                    "20",
                    "--max-filesize",
                    "2097152",
                    "--",
                    &api_url,
                ])
                .output()
                .map_err(|e| e.to_string())?;
            if !out.status.success() {
                return Err("Errore API Firefox Add-ons".into());
            }
            let v: serde_json::Value =
                serde_json::from_slice(&out.stdout).map_err(|e| e.to_string())?;
            let xpi_url = v["current_version"]["file"]["url"]
                .as_str()
                .filter(|u| u.starts_with("https://"))
                .ok_or_else(|| "URL .xpi mancante nella risposta AMO".to_string())?;
            download_url = xpi_url.to_string();
            ext_suffix = "xpi";
        } else if let Ok(parsed) = url::Url::parse(trimmed) {
            if parsed.scheme() != "https" {
                return Err("Solo HTTPS è consentito per scaricare estensioni".into());
            }
            let host = parsed.host_str().unwrap_or("");
            let path = parsed.path();
            if host == "chromewebstore.google.com"
                || (host == "chrome.google.com" && path.starts_with("/webstore"))
            {
                let cid = path
                    .split('/')
                    .rfind(|seg| is_valid_chrome_id(seg))
                    .ok_or_else(|| "ID estensione Chrome non trovato nell'URL".to_string())?;
                download_url = format!(
                    "https://clients2.google.com/service/update2/crx?response=redirect&prodversion=131.0.6778.204&acceptformat=crx2,crx3&x=id%3D{}%26uc",
                    cid
                );
            } else if host == "addons.mozilla.org" && path.contains("/addon/") {
                let after = path.split("/addon/").nth(1).unwrap_or("");
                let slug = after.split('/').next().unwrap_or("");
                if !is_valid_slug(slug) {
                    return Err("Slug addon Firefox non trovato".into());
                }
                return Self::download_store_extension_to_temp(&format!("firefox:{}", slug));
            } else if path.ends_with(".crx") || path.ends_with(".xpi") {
                ext_suffix = if path.ends_with(".xpi") { "xpi" } else { "crx" };
                download_url = parsed.to_string();
            } else {
                return Err("URL Store non riconosciuto".into());
            }
        } else if is_valid_chrome_id(trimmed) {
            return Self::download_store_extension_to_temp(&format!("chrome:{}", trimmed));
        } else {
            return Err("Formato URL o ID non valido".into());
        }

        let tmp_dir = {
            let guard = lock_session();
            guard
                .as_ref()
                .map(|s| s.data_dir.join("tmp"))
                .ok_or_else(|| "Sessione non attiva".to_string())?
        };
        let _ = std::fs::create_dir_all(&tmp_dir);
        let tmp_path = tmp_dir.join(format!(
            "ilpanda_store_{}.{}",
            std::process::id(),
            ext_suffix
        ));
        let tmp_str = tmp_path.to_string_lossy().to_string();
        let status = std::process::Command::new("curl")
            .args([
                "-fsSL",
                "--proto",
                "=https",
                "--proto-redir",
                "=https",
                "--max-redirs",
                "3",
                "--max-time",
                "25",
                "--max-filesize",
                "52428800",
                "-o",
                &tmp_str,
                "--",
                &download_url,
            ])
            .status()
            .map_err(|e| e.to_string())?;
        if !status.success() || !tmp_path.exists() {
            let _ = std::fs::remove_file(&tmp_path);
            return Err("Download pacchetto dallo store fallito".into());
        }
        Ok(tmp_path)
    }

    fn popdown_menu() {
        let handles = Self::shell_handles();
        let guard = lock_session();
        if let Some(session) = guard.as_ref() {
            if !handles.popover.is_null() {
                unsafe { (session.gtk.gtk_popover_popdown)(handles.popover) };
            }
            if !handles.site_popover.is_null() {
                unsafe { (session.gtk.gtk_popover_popdown)(handles.site_popover) };
            }
            if !handles.profile_popover.is_null() {
                unsafe { (session.gtk.gtk_popover_popdown)(handles.profile_popover) };
            }
            if !handles.shield_popover.is_null() {
                unsafe { (session.gtk.gtk_popover_popdown)(handles.shield_popover) };
            }
        }
    }

    fn save_vault_to_disk(session: &BrowserSession) {
        let Some(ref key) = session.vault_key else {
            return;
        };
        let Some(prof) = session
            .workspace
            .active_profile()
            .filter(|p| !p.is_temporary)
        else {
            return;
        };
        let Ok(json) = serde_json::to_vec(&session.vault_entries) else {
            return;
        };
        let iters = session.vault_iters.max(PBKDF2_DEFAULT_ITERATIONS);
        let Ok(blob) = seal_vault_v2_with_key(key, &prof.id, &session.vault_salt, iters, &json)
        else {
            return;
        };
        let vp = session
            .data_dir
            .join("profiles")
            .join(&prof.id)
            .join("vault.enc");
        if let Some(parent) = vp.parent() {
            let _ = std::fs::create_dir_all(parent);
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
            }
        }
        let tmp_vp = vp.with_extension(format!("enc.tmp.{}", std::process::id()));
        let write_ok = {
            #[cfg(unix)]
            {
                use std::io::Write;
                use std::os::unix::fs::OpenOptionsExt;
                std::fs::OpenOptions::new()
                    .write(true)
                    .create(true)
                    .truncate(true)
                    .mode(0o600)
                    .open(&tmp_vp)
                    .and_then(|mut f| f.write_all(&blob))
                    .is_ok()
            }
            #[cfg(not(unix))]
            {
                std::fs::write(&tmp_vp, &blob).is_ok()
            }
        };
        if write_ok {
            let _ = std::fs::rename(&tmp_vp, &vp);
        } else {
            let _ = std::fs::remove_file(&tmp_vp);
        }
    }

    fn chrono_fallback_id() -> u128 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or(1)
    }

    fn create_and_activate_profile_with_target(
        name: &str,
        is_temporary: bool,
        target_url: &str,
        reveal_chrome: bool,
    ) {
        let (prof_id, cfg_snapshot) = {
            let mut guard = lock_session();
            let session = match guard.as_mut() {
                Some(s) => s,
                None => return,
            };
            let new_id = session.workspace.create_profile(name, is_temporary);
            let ws_id = session
                .workspace
                .active_profile()
                .map(|p| p.active_workspace_id.clone())
                .unwrap_or_default();
            session.active_space = ws_id.clone();
            session.tabs.retain(|t| t.space_id == ws_id);
            if session.tabs.is_empty() {
                session.tab_counter += 1;
                let tid = format!("tab-{}", session.tab_counter);
                session.tabs.push(MustTab::new(
                    tid,
                    Self::tab_title_for_url(target_url),
                    target_url,
                    ws_id,
                ));
            } else {
                session.tabs[0].current_url = target_url.to_string();
                session.tabs[0].title = Self::tab_title_for_url(target_url);
            }
            session.active_tab_idx = 0;
            if !is_temporary {
                let _ = session.workspace.save_to_file(&session.workspace_path);
            }
            (new_id, session.config.clone())
        };
        Self::switch_profile_backend_isolation(&prof_id, is_temporary);
        if reveal_chrome {
            Self::set_browser_chrome_visible(true);
        }
        Self::apply_theme_css(&cfg_snapshot, target_url);
        Self::rebuild_tabs_ui();
        Self::rebuild_sidebar_workspace_ui();
        Self::load_url_into_active_viewport(target_url, None);
    }

    fn activate_profile_by_id_with_target(id: &str, target_url: &str, reveal_chrome: bool) {
        let (is_temp, cfg_snapshot) = {
            let mut guard = lock_session();
            let session = match guard.as_mut() {
                Some(s) => s,
                None => return,
            };
            if !session.workspace.switch_profile(id) {
                return;
            }
            let (ws_id, is_temp) = session
                .workspace
                .active_profile()
                .map(|p| (p.active_workspace_id.clone(), p.is_temporary))
                .unwrap_or_default();
            session.active_space = ws_id.clone();
            if !session.tabs.iter().any(|t| t.space_id == ws_id) {
                session.tab_counter += 1;
                let tid = format!("tab-{}", session.tab_counter);
                session.tabs.push(MustTab::new(
                    tid,
                    Self::tab_title_for_url(target_url),
                    target_url,
                    ws_id,
                ));
                session.active_tab_idx = session.tabs.len() - 1;
            } else if let Some(pos) = session
                .tabs
                .iter()
                .position(|t| t.space_id == session.active_space)
            {
                session.active_tab_idx = pos;
                session.tabs[pos].current_url = target_url.to_string();
                session.tabs[pos].title = Self::tab_title_for_url(target_url);
            }
            if !is_temp {
                let _ = session.workspace.save_to_file(&session.workspace_path);
            }
            (is_temp, session.config.clone())
        };
        Self::switch_profile_backend_isolation(id, is_temp);
        if reveal_chrome {
            Self::set_browser_chrome_visible(true);
        }
        Self::apply_theme_css(&cfg_snapshot, target_url);
        Self::rebuild_tabs_ui();
        Self::rebuild_sidebar_workspace_ui();
        Self::load_url_into_active_viewport(target_url, None);
    }

    // Smooth auto-hide revealer callbacks
    unsafe extern "C" fn on_sidebar_enter(
        _w: *mut c_void,
        _event: *mut c_void,
        _d: *mut c_void,
    ) -> c_int {
        if Self::current_sidebar_mode() == SidebarMode::Hidden {
            return 0;
        }
        let rev = Self::shell_handles().revealer;
        let sensor = Self::shell_handles().edge_sensor;
        let gtk = {
            let guard = lock_session();
            match guard.as_ref() {
                Some(s) => s.gtk,
                None => return 0,
            }
        };
        if !sensor.is_null() {
            (gtk.gtk_widget_set_visible)(sensor, 0);
        }
        if !rev.is_null() {
            (gtk.gtk_revealer_set_reveal_child)(rev, 1);
        }
        0
    }

    unsafe extern "C" fn on_sidebar_leave(
        _w: *mut c_void,
        event: *mut c_void,
        _d: *mut c_void,
    ) -> c_int {
        if !event.is_null() {
            let ev = &*(event as *const GdkEventCrossingHeader);
            if ev.detail == GDK_NOTIFY_INFERIOR {
                return 0;
            }
        }
        if Self::current_sidebar_mode() != SidebarMode::AutoHide
            || ENTRY_FOCUSED.load(Ordering::SeqCst)
        {
            return 0;
        }
        let rev = Self::shell_handles().revealer;
        let sensor = Self::shell_handles().edge_sensor;
        let gtk = {
            let guard = lock_session();
            match guard.as_ref() {
                Some(s) => s.gtk,
                None => return 0,
            }
        };
        if !rev.is_null() {
            (gtk.gtk_revealer_set_reveal_child)(rev, 0);
        }
        if !sensor.is_null() {
            (gtk.gtk_widget_set_visible)(sensor, 1);
        }
        0
    }

    unsafe extern "C" fn on_entry_focus_in(
        _w: *mut c_void,
        _ev: *mut c_void,
        _d: *mut c_void,
    ) -> c_int {
        ENTRY_FOCUSED.store(true, Ordering::SeqCst);
        0
    }

    unsafe extern "C" fn on_entry_focus_out(
        _w: *mut c_void,
        _ev: *mut c_void,
        _d: *mut c_void,
    ) -> c_int {
        ENTRY_FOCUSED.store(false, Ordering::SeqCst);
        0
    }

    unsafe extern "C" fn on_sidebar_pin_clicked(_w: *mut c_void, _d: *mut c_void) {
        let next = if Self::current_sidebar_mode() == SidebarMode::Pinned {
            SidebarMode::AutoHide
        } else {
            SidebarMode::Pinned
        };
        SIDEBAR_MODE.store(next as u8, Ordering::SeqCst);
        Self::sync_sidebar_mode_ui();
    }

    unsafe extern "C" fn on_menu_btn_clicked(_w: *mut c_void, _d: *mut c_void) {
        let pop = Self::shell_handles().popover;
        if pop.is_null() {
            return;
        }
        let gtk = {
            let guard = lock_session();
            match guard.as_ref() {
                Some(s) => s.gtk,
                None => return,
            }
        };
        (gtk.gtk_popover_popup)(pop);
    }

    unsafe extern "C" fn on_sidebar_mode_pinned(_w: *mut c_void, _d: *mut c_void) {
        SIDEBAR_MODE.store(SidebarMode::Pinned as u8, Ordering::SeqCst);
        Self::sync_sidebar_mode_ui();
        Self::popdown_menu();
    }

    unsafe extern "C" fn on_sidebar_mode_auto(_w: *mut c_void, _d: *mut c_void) {
        SIDEBAR_MODE.store(SidebarMode::AutoHide as u8, Ordering::SeqCst);
        Self::sync_sidebar_mode_ui();
        Self::popdown_menu();
    }

    unsafe extern "C" fn on_sidebar_mode_hidden(_w: *mut c_void, _d: *mut c_void) {
        SIDEBAR_MODE.store(SidebarMode::Hidden as u8, Ordering::SeqCst);
        Self::sync_sidebar_mode_ui();
        Self::popdown_menu();
    }

    unsafe extern "C" fn on_zoom_in_clicked(_w: *mut c_void, _d: *mut c_void) {
        Self::adjust_zoom(10);
    }

    unsafe extern "C" fn on_zoom_out_clicked(_w: *mut c_void, _d: *mut c_void) {
        Self::adjust_zoom(-10);
    }

    unsafe fn adjust_zoom(delta: i32) {
        let mut guard = lock_session();
        let session = match guard.as_mut() {
            Some(s) => s,
            None => return,
        };
        let cur = session.config.appearance.page_zoom_percent as i32;
        let next = (cur + delta).clamp(50, 200) as u16;
        session.config.appearance.page_zoom_percent = next;
        let _ = session.config.save_to_file(&session.config_path);

        let handles = Self::shell_handles();
        if let (Some(webview), Some(webkit)) = (handles.webview, session.webkit.as_ref()) {
            webkit.set_zoom_percent(webview, next);
        }
        let z_lbl = handles.zoom_label;
        if !z_lbl.is_null() {
            if let Ok(c_z) = CString::new(format!("{}%", next)) {
                (session.gtk.gtk_label_set_text)(z_lbl, c_z.as_ptr());
            }
        }
    }

    unsafe extern "C" fn on_create_workspace_clicked(_w: *mut c_void, _d: *mut c_void) {
        if let Some(name) =
            Self::prompt_text_dialog("Nuova Sezione di Lavoro", "Es. Studio, Gaming, Dev...")
        {
            {
                let mut guard = lock_session();
                if let Some(session) = guard.as_mut() {
                    let ws_id = session.workspace.create_workspace(&name);
                    session.active_space = ws_id.clone();
                    session.tab_counter += 1;
                    let tid = format!("tab-{}", session.tab_counter);
                    session
                        .tabs
                        .push(MustTab::new(tid, "Nuova scheda", "panda://newtab", ws_id));
                    session.active_tab_idx = session.tabs.len() - 1;
                    let _ = session.workspace.save_to_file(&session.workspace_path);
                }
            };
            Self::rebuild_tabs_ui();
            Self::rebuild_sidebar_workspace_ui();
            Self::load_url_into_active_viewport("panda://newtab", None);
        }
    }

    unsafe extern "C" fn on_select_workspace_clicked(_w: *mut c_void, data: *mut c_void) {
        let idx = data as usize;
        let (url_opt, has_live_wv) = {
            let mut guard = lock_session();
            let session = match guard.as_mut() {
                Some(s) => s,
                None => return,
            };
            let ws_id = match session
                .workspace
                .active_profile()
                .and_then(|p| p.workspaces.get(idx))
            {
                Some(w) => w.id.clone(),
                None => return,
            };
            session.workspace.switch_workspace(&ws_id);
            session.active_space = ws_id.clone();
            if !session.tabs.iter().any(|t| t.space_id == ws_id) {
                session.tab_counter += 1;
                let tid = format!("tab-{}", session.tab_counter);
                session
                    .tabs
                    .push(MustTab::new(tid, "Nuova scheda", "panda://newtab", ws_id));
            }
            if let Some(pos) = session
                .tabs
                .iter()
                .position(|t| t.space_id == session.active_space)
            {
                session.active_tab_idx = pos;
            }
            let tab = session.tabs.get(session.active_tab_idx);
            let live = tab
                .map(|t| session.tab_webviews.contains_key(&t.id))
                .unwrap_or(false);
            (tab.map(|t| t.current_url.clone()), live)
        };
        Self::rebuild_tabs_ui();
        Self::rebuild_sidebar_workspace_ui();
        if let Some(u) = url_opt {
            if has_live_wv {
                let (_, created) = Self::ensure_active_tab_webview();
                if created {
                    Self::load_url_into_active_viewport(&u, None);
                } else {
                    Self::sync_active_tab_chrome_without_reload(&u);
                }
            } else {
                Self::load_url_into_active_viewport(&u, None);
            }
        }
    }

    unsafe extern "C" fn on_create_folder_clicked(_w: *mut c_void, _d: *mut c_void) {
        if let Some(name) =
            Self::prompt_text_dialog("Nuova Cartella Segnalibri", "Es. Risorse, Ricerca, News...")
        {
            {
                let mut guard = lock_session();
                if let Some(session) = guard.as_mut() {
                    session.workspace.create_folder(&name);
                    let _ = session.workspace.save_to_file(&session.workspace_path);
                }
            }
            Self::rebuild_sidebar_workspace_ui();
        }
    }

    unsafe extern "C" fn on_toggle_folder_clicked(_w: *mut c_void, data: *mut c_void) {
        let f_idx = data as usize;
        {
            let mut guard = lock_session();
            if let Some(session) = guard.as_mut() {
                if let Some(fid) = session
                    .workspace
                    .active_profile()
                    .and_then(|p| p.folders.get(f_idx))
                    .map(|f| f.id.clone())
                {
                    session.workspace.toggle_folder_collapsed(&fid);
                    let _ = session.workspace.save_to_file(&session.workspace_path);
                }
            }
        }
        Self::rebuild_sidebar_workspace_ui();
    }

    unsafe extern "C" fn on_bookmark_current_page_clicked(_w: *mut c_void, _d: *mut c_void) {
        let (cur_title, cur_url) = {
            let guard = lock_session();
            match guard.as_ref().and_then(|s| s.tabs.get(s.active_tab_idx)) {
                Some(t) => (t.title.clone(), t.current_url.clone()),
                None => return,
            }
        };
        if let Some((title_input, url_input)) =
            Self::prompt_bookmark_dialog("Salva nei Segnalibri", &cur_title, &cur_url)
        {
            {
                let mut guard = lock_session();
                if let Some(session) = guard.as_mut() {
                    session
                        .workspace
                        .add_bookmark(None, &title_input, &url_input);
                    let _ = session.workspace.save_to_file(&session.workspace_path);
                }
            }
            Self::rebuild_sidebar_workspace_ui();
        }
    }

    unsafe extern "C" fn on_edit_bookmark_clicked(_w: *mut c_void, data: *mut c_void) {
        let packed = data as usize;
        let f_idx = packed >> 16;
        let b_idx = packed & 0xFFFF;
        let info = {
            let guard = lock_session();
            guard.as_ref().and_then(|s| {
                s.workspace
                    .active_profile()
                    .and_then(|p| p.folders.get(f_idx))
                    .and_then(|f| {
                        f.bookmarks
                            .get(b_idx)
                            .map(|b| (f.id.clone(), b.id.clone(), b.title.clone(), b.url.clone()))
                    })
            })
        };
        let Some((fid, bid, old_title, old_url)) = info else {
            return;
        };
        if let Some((new_title, new_url)) =
            Self::prompt_bookmark_dialog("Modifica Segnalibro", &old_title, &old_url)
        {
            {
                let mut guard = lock_session();
                if let Some(session) = guard.as_mut() {
                    session
                        .workspace
                        .update_bookmark(&fid, &bid, &new_title, &new_url);
                    let _ = session.workspace.save_to_file(&session.workspace_path);
                }
            }
            Self::rebuild_sidebar_workspace_ui();
        }
    }

    unsafe extern "C" fn on_open_bookmark_clicked(_w: *mut c_void, data: *mut c_void) {
        let packed = data as usize;
        let f_idx = packed >> 16;
        let b_idx = packed & 0xFFFF;
        let url_opt = {
            let guard = lock_session();
            guard.as_ref().and_then(|s| {
                s.workspace
                    .active_profile()
                    .and_then(|p| p.folders.get(f_idx))
                    .and_then(|f| f.bookmarks.get(b_idx))
                    .map(|b| b.url.clone())
            })
        };
        if let Some(u) = url_opt {
            Self::navigate_to(&u);
        }
    }

    unsafe extern "C" fn on_remove_bookmark_clicked(_w: *mut c_void, data: *mut c_void) {
        let packed = data as usize;
        let f_idx = packed >> 16;
        let b_idx = packed & 0xFFFF;
        {
            let mut guard = lock_session();
            if let Some(session) = guard.as_mut() {
                let ids = session
                    .workspace
                    .active_profile()
                    .and_then(|p| p.folders.get(f_idx))
                    .and_then(|f| f.bookmarks.get(b_idx).map(|b| (f.id.clone(), b.id.clone())));
                if let Some((fid, bid)) = ids {
                    session.workspace.remove_bookmark(&fid, &bid);
                    let _ = session.workspace.save_to_file(&session.workspace_path);
                }
            }
        }
        Self::rebuild_sidebar_workspace_ui();
    }

    unsafe extern "C" fn on_create_temp_profile_clicked(_w: *mut c_void, _d: *mut c_void) {
        Self::popdown_menu();
        if let Ok(exe) = std::env::current_exe() {
            let _ = std::process::Command::new(exe).arg("--private").spawn();
        }
    }

    unsafe extern "C" fn on_menu_new_tab_clicked(w: *mut c_void, d: *mut c_void) {
        Self::popdown_menu();
        Self::on_new_tab_clicked(w, d);
    }

    fn open_url_in_new_tab(target_url: &str) {
        let (to_destroy, gtk, cfg) = {
            let mut guard = lock_session();
            let Some(session) = guard.as_mut() else {
                return;
            };
            if let Some(prev) = session.tabs.get_mut(session.active_tab_idx) {
                prev.state = TabState::Inactive {
                    last_interaction: Instant::now(),
                };
            }
            session.tab_counter += 1;
            let id = format!("tab-{}", session.tab_counter);
            let space = session.active_space.clone();
            session.tabs.push(MustTab::new(
                id,
                Self::tab_title_for_url(target_url),
                target_url,
                space,
            ));
            session.active_tab_idx = session.tabs.len() - 1;
            let (_, views) = Self::run_automatic_memory_sweep(session);
            (views, session.gtk, session.config.clone())
        };
        Self::destroy_tab_webviews(gtk, Self::shell_handles().card_box, to_destroy);
        Self::apply_theme_css(&cfg, target_url);
        Self::rebuild_tabs_ui();
        Self::load_url_into_active_viewport(target_url, None);
    }

    unsafe fn choose_download_dir_dialog(_suggested: &std::path::Path) -> Option<PathBuf> {
        let (gtk, win) = {
            let guard = lock_session();
            let s = guard.as_ref()?;
            (s.gtk, Self::shell_handles().window)
        };
        let title = CString::new("Scegli cartella di destinazione").ok()?;
        let cancel = CString::new("Annulla").ok()?;
        let save = CString::new("Salva qui").ok()?;
        // GTK_FILE_CHOOSER_ACTION_SELECT_FOLDER = 2
        let dialog = (gtk.gtk_file_chooser_dialog_new)(
            title.as_ptr(),
            win,
            2,
            cancel.as_ptr(),
            -6,
            save.as_ptr(),
            -3,
            ptr::null(),
        );
        if dialog.is_null() {
            return None;
        }
        let resp = (gtk.gtk_dialog_run)(dialog);
        let mut chosen = None;
        if resp == -3 {
            let fname_ptr = (gtk.gtk_file_chooser_get_filename)(dialog);
            if !fname_ptr.is_null() {
                let s = CStr::from_ptr(fname_ptr).to_string_lossy().to_string();
                chosen = Some(PathBuf::from(s));
                (gtk.g_free)(fname_ptr as *mut c_void);
            }
        }
        (gtk.gtk_widget_destroy)(dialog);
        chosen
    }

    unsafe extern "C" fn on_new_tab_clicked(_w: *mut c_void, _d: *mut c_void) {
        Self::play_ui_sound();
        let (url, to_destroy, gtk) = {
            let mut guard = lock_session();
            let session = match guard.as_mut() {
                Some(s) => s,
                None => return,
            };
            if let Some(prev) = session.tabs.get_mut(session.active_tab_idx) {
                prev.state = TabState::Inactive {
                    last_interaction: Instant::now(),
                };
            }
            session.tab_counter += 1;
            let id = format!("tab-{}", session.tab_counter);
            let space = session.active_space.clone();
            let home = session.config.general.homepage_url.clone();
            session.tabs.push(MustTab::new(
                id,
                Self::tab_title_for_url(&home),
                &home,
                space,
            ));
            session.active_tab_idx = session.tabs.len() - 1;
            let (_, views) = Self::run_automatic_memory_sweep(session);
            (home, views, session.gtk)
        };
        Self::destroy_tab_webviews(gtk, Self::shell_handles().card_box, to_destroy);
        Self::rebuild_tabs_ui();
        Self::load_url_into_active_viewport(&url, None);
    }

    unsafe extern "C" fn on_select_tab_clicked(_w: *mut c_void, data: *mut c_void) {
        Self::play_ui_sound();
        let idx = data as usize;
        let (url, cfg, has_live_wv, to_destroy, gtk) = {
            let mut guard = lock_session();
            let session = match guard.as_mut() {
                Some(s) => s,
                None => return,
            };
            if idx >= session.tabs.len() {
                return;
            }
            if let Some(prev) = session.tabs.get_mut(session.active_tab_idx) {
                prev.state = TabState::Inactive {
                    last_interaction: Instant::now(),
                };
                if let Some(g) = session.ctx_guards.get_mut(&prev.id) {
                    g.reset();
                }
            }
            session.active_tab_idx = idx;
            MustMemoryManager::unsuspend_tab(&mut session.tabs[idx]);
            session.tabs[idx].state = TabState::Active;
            let tab_id = session.tabs[idx].id.clone();
            let live = session.tab_webviews.contains_key(&tab_id);
            let (_, views) = Self::run_automatic_memory_sweep(session);
            (
                session.tabs[idx].current_url.clone(),
                session.config.clone(),
                live,
                views,
                session.gtk,
            )
        };
        Self::destroy_tab_webviews(gtk, Self::shell_handles().card_box, to_destroy);
        Self::apply_theme_css(&cfg, &url);
        Self::rebuild_tabs_ui();
        if has_live_wv {
            // Preserve live tab DOM/scroll/video state without reloading (H-12)
            let (_, created) = Self::ensure_active_tab_webview();
            if created {
                Self::load_url_into_active_viewport(&url, None);
            } else {
                Self::sync_active_tab_chrome_without_reload(&url);
            }
        } else {
            Self::load_url_into_active_viewport(&url, None);
        }
    }

    unsafe extern "C" fn on_close_tab_clicked(_w: *mut c_void, data: *mut c_void) {
        let idx = data as usize;
        let (url, cfg, to_destroy, gtk) = {
            let mut guard = lock_session();
            let session = match guard.as_mut() {
                Some(s) => s,
                None => return,
            };
            if idx >= session.tabs.len() {
                return;
            }
            let closing_tab = session.tabs.remove(idx);
            if !closing_tab.current_url.is_empty() && closing_tab.current_url != "panda://newtab" {
                session.closed_tabs.push(closing_tab.current_url);
                if session.closed_tabs.len() > 20 {
                    session.closed_tabs.remove(0);
                }
            }
            let mut views = Vec::new();
            session.injected_tab_cache.remove(&closing_tab.id);
            if let Some(wv) = session.tab_webviews.remove(&closing_tab.id) {
                session.filter_applied_views.remove(&(wv.as_raw() as usize));
                views.push(wv);
            }
            if session.tabs.is_empty() {
                session.tab_counter += 1;
                let id = format!("tab-{}", session.tab_counter);
                let space = session.active_space.clone();
                session
                    .tabs
                    .push(MustTab::new(id, "Nuova scheda", "panda://newtab", space));
                session.active_tab_idx = 0;
            } else if session.active_tab_idx >= session.tabs.len() {
                session.active_tab_idx = session.tabs.len() - 1;
            }
            let (_, more_views) = Self::run_automatic_memory_sweep(session);
            views.extend(more_views);
            (
                session.tabs[session.active_tab_idx].current_url.clone(),
                session.config.clone(),
                views,
                session.gtk,
            )
        };
        Self::destroy_tab_webviews(gtk, Self::shell_handles().card_box, to_destroy);
        Self::apply_theme_css(&cfg, &url);
        Self::rebuild_tabs_ui();
        let (_, created) = Self::ensure_active_tab_webview();
        if created {
            Self::load_url_into_active_viewport(&url, None);
        } else {
            Self::sync_active_tab_chrome_without_reload(&url);
        }
    }

    unsafe extern "C" fn on_entry_activate(_w: *mut c_void, _d: *mut c_void) {
        let entry = Self::shell_handles().entry;
        if entry.is_null() {
            return;
        }
        let text = {
            let guard = lock_session();
            guard.as_ref().and_then(|s| {
                let p = (s.gtk.gtk_entry_get_text)(entry);
                if p.is_null() {
                    None
                } else {
                    Some(CStr::from_ptr(p).to_string_lossy().trim().to_string())
                }
            })
        };
        if let Some(s) = text {
            if !s.is_empty() {
                Self::navigate_to(&s);
            }
        }
    }

    unsafe extern "C" fn on_back_clicked(_w: *mut c_void, _d: *mut c_void) {
        Self::set_top_chrome_revealed(true);
        let webview_opt = Self::shell_handles().webview;
        let (fallback_url, wk_adapter_opt) = {
            let mut guard = lock_session();
            let session = match guard.as_mut() {
                Some(s) => s,
                None => return,
            };
            let prev_is_internal = session.history_idx > 0
                && session
                    .history
                    .get(session.history_idx - 1)
                    .map(|u| u.starts_with("panda://"))
                    .unwrap_or(false);
            if prev_is_internal {
                session.history_idx -= 1;
                (Some(session.history[session.history_idx].clone()), None)
            } else {
                let wk_can = match (webview_opt, session.webkit.as_ref()) {
                    (Some(wv), Some(wk)) => {
                        let is_local = wk
                            .current_uri(wv)
                            .map(|u| {
                                Self::is_internal_webview_uri(&u)
                                    || Self::is_exact_localhost_url(&u)
                            })
                            .unwrap_or(false);
                        !is_local && wk.can_go_back(wv)
                    }
                    _ => false,
                };
                if wk_can {
                    if session.history_idx > 0 {
                        session.history_idx -= 1;
                    }
                    (None, session.webkit.clone())
                } else if session.history_idx > 0 {
                    session.history_idx -= 1;
                    (Some(session.history[session.history_idx].clone()), None)
                } else {
                    (None, None)
                }
            }
        };

        if let (Some(webview), Some(wk)) = (webview_opt, wk_adapter_opt) {
            wk.go_back(webview);
        } else if let Some(url) = fallback_url {
            let cfg = {
                let mut guard = lock_session();
                let Some(s) = guard.as_mut() else {
                    return;
                };
                if let Some(tab) = s.tabs.get_mut(s.active_tab_idx) {
                    tab.current_url = url.clone();
                    tab.title = Self::tab_title_for_url(&url);
                }
                s.config.clone()
            };
            Self::apply_theme_css(&cfg, &url);
            Self::rebuild_tabs_ui();
            Self::load_url_into_active_viewport(&url, None);
        }
    }

    unsafe extern "C" fn on_forward_clicked(_w: *mut c_void, _d: *mut c_void) {
        Self::set_top_chrome_revealed(true);
        let webview_opt = Self::shell_handles().webview;
        let (fallback_url, wk_adapter_opt) = {
            let mut guard = lock_session();
            let session = match guard.as_mut() {
                Some(s) => s,
                None => return,
            };
            let next_is_internal = session
                .history
                .get(session.history_idx + 1)
                .map(|u| u.starts_with("panda://"))
                .unwrap_or(false);
            if next_is_internal {
                session.history_idx += 1;
                (Some(session.history[session.history_idx].clone()), None)
            } else {
                let wk_can = match (webview_opt, session.webkit.as_ref()) {
                    (Some(wv), Some(wk)) => {
                        let is_local = wk
                            .current_uri(wv)
                            .map(|u| {
                                Self::is_internal_webview_uri(&u)
                                    || Self::is_exact_localhost_url(&u)
                            })
                            .unwrap_or(false);
                        !is_local && wk.can_go_forward(wv)
                    }
                    _ => false,
                };
                if wk_can {
                    if session.history_idx + 1 < session.history.len() {
                        session.history_idx += 1;
                    }
                    (None, session.webkit.clone())
                } else if session.history_idx + 1 < session.history.len() {
                    session.history_idx += 1;
                    (Some(session.history[session.history_idx].clone()), None)
                } else {
                    (None, None)
                }
            }
        };

        if let (Some(webview), Some(wk)) = (webview_opt, wk_adapter_opt) {
            wk.go_forward(webview);
        } else if let Some(url) = fallback_url {
            let cfg = {
                let mut guard = lock_session();
                let Some(s) = guard.as_mut() else {
                    return;
                };
                if let Some(tab) = s.tabs.get_mut(s.active_tab_idx) {
                    tab.current_url = url.clone();
                    tab.title = Self::tab_title_for_url(&url);
                }
                s.config.clone()
            };
            Self::apply_theme_css(&cfg, &url);
            Self::rebuild_tabs_ui();
            Self::load_url_into_active_viewport(&url, None);
        }
    }

    fn sync_webview_uri_to_bar(record_visit: bool) {
        // CR-03: Never re-enter while internal HTML is being loaded
        if INTERNAL_PAGE_LOADING.load(Ordering::Acquire) {
            return;
        }
        let handles = Self::shell_handles();
        let Some(webview) = handles.webview else {
            return;
        };
        // Non-blocking try_lock guarantees zero re-entrant deadlock from WebKit signals
        let (uri_opt, gtk, cfg_opt, injection_plan) = {
            let Ok(mut guard) = SESSION.try_lock() else {
                return;
            };
            let Some(session) = guard.as_mut() else {
                return;
            };
            let uri_opt = session
                .webkit
                .as_ref()
                .and_then(|wk| wk.current_uri(webview));
            let Some(uri) = uri_opt else {
                return;
            };
            if uri.is_empty() || uri == "about:blank" || uri.starts_with("panda://") {
                return;
            }
            let changed = session.last_loaded_url != uri;
            session.last_loaded_url = uri.clone();
            if changed && (uri.starts_with("http://") || uri.starts_with("https://")) {
                let already_at_cur = session
                    .history
                    .get(session.history_idx)
                    .map(|h| h == &uri)
                    .unwrap_or(false);
                if !already_at_cur {
                    if session.history_idx + 1 < session.history.len() {
                        session.history.truncate(session.history_idx + 1);
                    }
                    session.history.push(uri.clone());
                    session.history_idx = session.history.len() - 1;
                }
            }
            if let Some(tab) = session.tabs.get_mut(session.active_tab_idx) {
                if tab.current_url != uri {
                    tab.current_url = uri.clone();
                    tab.title = Self::tab_title_for_url(&uri);
                }
            }
            if record_visit && (uri.starts_with("http://") || uri.starts_with("https://")) {
                session.workspace.record_site_visit(&uri);
                if !session
                    .workspace
                    .active_profile()
                    .map(|p| p.is_temporary)
                    .unwrap_or(true)
                {
                    let _ = session.workspace.save_to_file(&session.workspace_path);
                }
            }
            let plan = Self::prepare_injection_plan(session, webview, &uri);
            (
                Some(uri),
                session.gtk,
                if changed {
                    Some(session.config.clone())
                } else {
                    None
                },
                plan,
            )
        };

        if let Some(plan) = injection_plan {
            Self::apply_injection_plan(plan);
        }

        if let Some(uri) = uri_opt {
            if !handles.entry.is_null() && !ENTRY_FOCUSED.load(Ordering::SeqCst) {
                if let Ok(c_u) = CString::new(uri.as_str()) {
                    unsafe { (gtk.gtk_entry_set_text)(handles.entry, c_u.as_ptr()) };
                }
            }
            Self::update_lock_icon(gtk, &uri);
            let show_web_actions =
                !handles.webapp_mode && (uri.starts_with("http://") || uri.starts_with("https://"));
            unsafe {
                if !handles.webapp_install_btn.is_null() {
                    (gtk.gtk_widget_set_visible)(
                        handles.webapp_install_btn,
                        if show_web_actions { 1 } else { 0 },
                    );
                }
                if !handles.translate_btn.is_null() {
                    (gtk.gtk_widget_set_visible)(
                        handles.translate_btn,
                        if show_web_actions { 1 } else { 0 },
                    );
                }
            }
            if let Some(cfg) = cfg_opt {
                Self::apply_theme_css(&cfg, &uri);
                Self::rebuild_tabs_ui();
            }
        }
    }

    unsafe extern "C" fn on_webview_uri_changed(
        webview: *mut c_void,
        _pspec: *mut c_void,
        _user_data: *mut c_void,
    ) {
        if Some(webview) != Self::shell_handles().webview.map(|w| w.as_raw()) {
            return;
        }
        Self::sync_webview_uri_to_bar(false);
    }

    unsafe extern "C" fn on_webview_load_changed(
        webview: *mut c_void,
        load_event: c_int,
        _user_data: *mut c_void,
    ) {
        if Some(webview) != Self::shell_handles().webview.map(|w| w.as_raw()) {
            return;
        }
        // WEBKIT_LOAD_COMMITTED = 2, WEBKIT_LOAD_FINISHED = 3
        if load_event == 2 || load_event == 3 {
            INTERNAL_PAGE_LOADING.store(false, Ordering::Release);
        }
        if load_event == 3 {
            Self::sync_webview_uri_to_bar(true);
        }
    }

    unsafe extern "C" fn on_mouse_button_press(
        _widget: *mut c_void,
        event: *mut c_void,
        _user_data: *mut c_void,
    ) -> c_int {
        if event.is_null() {
            return 0;
        }
        let btn = (*(event as *const GdkEventButtonHeader)).button;
        match btn {
            8 => {
                Self::on_back_clicked(ptr::null_mut(), ptr::null_mut());
                1
            }
            9 => {
                Self::on_forward_clicked(ptr::null_mut(), ptr::null_mut());
                1
            }
            _ => 0,
        }
    }

    unsafe extern "C" fn on_reload_clicked(_w: *mut c_void, _d: *mut c_void) {
        let webview_opt = Self::shell_handles().webview;
        let url_opt = {
            let guard = lock_session();
            guard
                .as_ref()
                .and_then(|s| s.tabs.get(s.active_tab_idx))
                .map(|t| t.current_url.clone())
        };
        if let Some(url) = url_opt {
            if url.starts_with("panda://") {
                Self::load_url_into_active_viewport(&url, None);
                return;
            }
        }
        if let Some(webview) = webview_opt {
            let guard = lock_session();
            if let Some(webkit) = guard.as_ref().and_then(|s| s.webkit.as_ref()) {
                webkit.reload(webview);
            }
        }
    }

    unsafe extern "C" fn on_home_clicked(_w: *mut c_void, _d: *mut c_void) {
        let home = {
            let guard = lock_session();
            guard
                .as_ref()
                .map(|s| s.config.general.homepage_url.clone())
                .unwrap_or_else(|| "panda://newtab".to_string())
        };
        Self::navigate_to(&home);
    }

    unsafe extern "C" fn on_tab_settings_clicked(_w: *mut c_void, _d: *mut c_void) {
        Self::popdown_menu();
        Self::navigate_to("panda://settings");
    }

    unsafe extern "C" fn on_menu_new_window_clicked(_w: *mut c_void, _d: *mut c_void) {
        Self::popdown_menu();
        if let Ok(exe) = std::env::current_exe() {
            let _ = std::process::Command::new(exe).spawn();
        }
    }

    unsafe extern "C" fn on_history_clicked(_w: *mut c_void, _d: *mut c_void) {
        Self::popdown_menu();
        Self::navigate_to("panda://history");
    }

    unsafe extern "C" fn on_bookmarks_clicked(_w: *mut c_void, _d: *mut c_void) {
        Self::popdown_menu();
        Self::navigate_to("panda://bookmarks");
    }

    unsafe extern "C" fn on_clear_browsing_data_clicked(_w: *mut c_void, _d: *mut c_void) {
        Self::popdown_menu();
        let handles = Self::shell_handles();
        let wk_opt = {
            let mut guard = lock_session();
            if let Some(session) = guard.as_mut() {
                if let Some(prof) = session.workspace.active_profile_mut() {
                    prof.visited_sites.clear();
                }
                if !session.is_private {
                    let _ = session.workspace.save_to_file(&session.workspace_path);
                }
                session.webkit.clone()
            } else {
                None
            }
        };
        if let Some(webkit) = wk_opt {
            if let Some(ctx) = handles.current_context.or_else(|| webkit.default_context()) {
                webkit.clear_context_site_data(ctx);
            }
        }
        MustMemoryManager::compact_host_heap();
        Self::navigate_to("panda://newtab");
    }

    unsafe extern "C" fn on_menu_fullscreen_clicked(_w: *mut c_void, _d: *mut c_void) {
        Self::popdown_menu();
        Self::toggle_fullscreen();
    }

    unsafe extern "C" fn on_menu_print_clicked(_w: *mut c_void, _d: *mut c_void) {
        Self::popdown_menu();
        Self::run_javascript_on_webview("window.print();");
    }

    unsafe extern "C" fn on_menu_find_clicked(_w: *mut c_void, _d: *mut c_void) {
        Self::popdown_menu();
        if let Some(query) = Self::prompt_text_dialog("Trova nella pagina", "Testo da cercare...") {
            let json_q = serde_json::to_string(&query).unwrap_or_else(|_| "\"\"".to_string());
            Self::run_javascript_on_webview(&format!("window.find({});", json_q));
        }
    }

    unsafe extern "C" fn on_guide_clicked(_w: *mut c_void, _d: *mut c_void) {
        Self::popdown_menu();
        Self::navigate_to("panda://about");
    }

    unsafe fn make_site_nav_row(
        gtk: GtkSymbols,
        icon_name: &str,
        title: &str,
        trailing: &str,
    ) -> *mut c_void {
        Self::make_menu_row(&gtk, icon_name, title, trailing)
    }

    fn site_perm_for_index(idx: usize) -> PermissionType {
        match idx {
            0 => PermissionType::Geolocation,
            1 => PermissionType::Notifications,
            2 => PermissionType::Camera,
            _ => PermissionType::Microphone,
        }
    }

    unsafe fn rebuild_site_popover_views() {
        let handles = Self::shell_handles();
        if handles.site_main_box.is_null() || handles.site_sec_box.is_null() {
            return;
        }
        let (gtk, cur_url, origin, host_label, perms_snapshot, is_lockdown, sandbox_label) = {
            let guard = lock_session();
            let Some(session) = guard.as_ref() else {
                return;
            };
            let url = session
                .tabs
                .get(session.active_tab_idx)
                .map(|t| t.current_url.clone())
                .unwrap_or_else(|| "panda://newtab".to_string());
            let (origin, host) = if let Ok(p) = url::Url::parse(&url) {
                if p.scheme() == "https" || p.scheme() == "http" {
                    let h = p.host_str().unwrap_or("Sito web").to_string();
                    (
                        Self::origin_key_from_url(&url),
                        h.trim_start_matches("www.").to_string(),
                    )
                } else {
                    (url.clone(), "IlPanda (Interno)".to_string())
                }
            } else {
                (url.clone(), "IlPanda".to_string())
            };
            let pmap = session
                .permissions_map
                .get(&origin)
                .cloned()
                .unwrap_or_default();
            (
                session.gtk,
                url,
                origin,
                host,
                pmap,
                session.config.privacy.security_profile == WebSecurityProfile::Lockdown,
                session.sandbox_report.status_label.clone(),
            )
        };

        Self::clear_container(gtk, handles.site_main_box);
        Self::clear_container(gtk, handles.site_sec_box);

        let is_https = cur_url.starts_with("https://");
        let is_http = cur_url.starts_with("http://");

        // Header Row (Domain + Close X)
        let hdr = (gtk.gtk_box_new)(0, 6);
        let c_host = CString::new(host_label.as_str()).unwrap_or_else(|_| safe_cstr("Sito"));
        let title_lbl = (gtk.gtk_label_new)(c_host.as_ptr());
        (gtk.gtk_label_set_xalign)(title_lbl, 0.0);
        let t_ctx = (gtk.gtk_widget_get_style_context)(title_lbl);
        if !t_ctx.is_null() {
            (gtk.gtk_style_context_add_class)(
                t_ctx,
                b"must-site-title\0".as_ptr() as *const c_char,
            );
        }
        let close_btn = Self::make_sym_btn(&gtk, "window-close-symbolic", "Chiudi");
        (gtk.gtk_box_pack_start)(hdr, title_lbl, 1, 1, 4);
        (gtk.gtk_box_pack_end)(hdr, close_btn, 0, 0, 0);
        (gtk.gtk_box_pack_start)(handles.site_main_box, hdr, 0, 0, 2);
        (gtk.g_signal_connect_data)(
            close_btn,
            b"clicked\0".as_ptr() as *const c_char,
            Self::on_site_close_clicked,
            ptr::null_mut(),
            ptr::null_mut(),
            0,
        );

        let (sec_icon, sec_label) = if is_http {
            ("channel-insecure-symbolic", "Connessione non sicura (HTTP)")
        } else if is_https {
            ("channel-secure-symbolic", "La connessione \u{00E8} sicura")
        } else {
            (
                "channel-secure-symbolic",
                "Pagina interna protetta (Zero-Egress)",
            )
        };
        let sec_row = Self::make_site_nav_row(gtk, sec_icon, sec_label, "\u{203A}");
        (gtk.gtk_box_pack_start)(handles.site_main_box, sec_row, 0, 0, 0);
        (gtk.g_signal_connect_data)(
            sec_row,
            b"clicked\0".as_ptr() as *const c_char,
            Self::on_site_sec_open_clicked,
            ptr::null_mut(),
            ptr::null_mut(),
            0,
        );
        Self::add_menu_sep(&gtk, handles.site_main_box);

        // Permission switches (Image 1)
        let perm_items: &[(usize, &str, &str)] = &[
            (0, "mark-location-symbolic", "Posizione"),
            (1, "preferences-system-notifications-symbolic", "Notifiche"),
            (2, "camera-web-symbolic", "Fotocamera"),
            (3, "audio-input-microphone-symbolic", "Microfono"),
        ];
        SITE_PERMS_UPDATING.store(true, Ordering::SeqCst);
        for &(idx, ico, lbl_txt) in perm_items {
            let ptype = Self::site_perm_for_index(idx);
            let cur_state = perms_snapshot
                .get(&ptype)
                .cloned()
                .unwrap_or(PermissionState::SimulatedFake);
            let is_allowed = matches!(
                cur_state,
                PermissionState::AlwaysAllow | PermissionState::AllowOnce
            );
            let sub_txt = match cur_state {
                PermissionState::AlwaysAllow => "Autorizzazione consentita",
                PermissionState::AllowOnce => "Consentita per questa visita",
                PermissionState::TemporarySession
                | PermissionState::TemporaryOneHour
                | PermissionState::TemporaryActiveTabOnly(_) => "Consentita temporaneamente",
                PermissionState::AskEveryTime => "Chiedi ogni volta",
                PermissionState::AlwaysDeny => "Autorizzazione negata",
                PermissionState::SimulatedFake => "Autorizzazione negata (Simula dati falsi)",
            };

            let prow = (gtk.gtk_box_new)(0, 8);
            let p_ico = (gtk.gtk_image_new_from_icon_name)(safe_cstr(ico).as_ptr(), 1);
            let txt_col = (gtk.gtk_box_new)(1, 1);
            let l1 = (gtk.gtk_label_new)(safe_cstr(lbl_txt).as_ptr());
            (gtk.gtk_label_set_xalign)(l1, 0.0);
            let l2 = (gtk.gtk_label_new)(safe_cstr(sub_txt).as_ptr());
            (gtk.gtk_label_set_xalign)(l2, 0.0);
            let l2_ctx = (gtk.gtk_widget_get_style_context)(l2);
            if !l2_ctx.is_null() {
                (gtk.gtk_style_context_add_class)(
                    l2_ctx,
                    b"must-site-sub\0".as_ptr() as *const c_char,
                );
            }
            (gtk.gtk_box_pack_start)(txt_col, l1, 0, 0, 0);
            (gtk.gtk_box_pack_start)(txt_col, l2, 0, 0, 0);
            (gtk.gtk_box_pack_start)(prow, p_ico, 0, 0, 4);
            (gtk.gtk_box_pack_start)(prow, txt_col, 1, 1, 2);

            if let (Some(sw_new), Some(sw_set)) = (gtk.gtk_switch_new, gtk.gtk_switch_set_active) {
                let sw = sw_new();
                sw_set(sw, if is_allowed { 1 } else { 0 });
                (gtk.gtk_widget_set_valign)(sw, 3);
                (gtk.gtk_box_pack_end)(prow, sw, 0, 0, 2);
                (gtk.g_signal_connect_data)(
                    sw,
                    b"notify::active\0".as_ptr() as *const c_char,
                    std::mem::transmute::<
                        unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void),
                        unsafe extern "C" fn(*mut c_void, *mut c_void),
                    >(Self::on_site_perm_switch_toggled),
                    idx as *mut c_void,
                    ptr::null_mut(),
                    0,
                );
            }
            (gtk.gtk_box_pack_start)(handles.site_main_box, prow, 0, 0, 3);
        }
        SITE_PERMS_UPDATING.store(false, Ordering::SeqCst);

        let reset_btn = (gtk.gtk_button_new_with_label)(
            b"Reimposta le autorizzazioni\0".as_ptr() as *const c_char
        );
        let rb_ctx = (gtk.gtk_widget_get_style_context)(reset_btn);
        if !rb_ctx.is_null() {
            (gtk.gtk_style_context_add_class)(
                rb_ctx,
                b"must-site-pill-btn\0".as_ptr() as *const c_char,
            );
        }
        (gtk.gtk_box_pack_start)(handles.site_main_box, reset_btn, 0, 0, 4);
        (gtk.g_signal_connect_data)(
            reset_btn,
            b"clicked\0".as_ptr() as *const c_char,
            Self::on_site_perms_reset_clicked,
            ptr::null_mut(),
            ptr::null_mut(),
            0,
        );

        Self::add_menu_sep(&gtk, handles.site_main_box);
        let cookies_row = Self::make_site_nav_row(
            gtk,
            "drive-harddisk-symbolic",
            "Cookie e dati dei siti",
            "\u{203A}",
        );
        let site_set_row = Self::make_site_nav_row(
            gtk,
            "emblem-system-symbolic",
            "Impostazioni sito",
            "\u{2197}",
        );
        (gtk.gtk_box_pack_start)(handles.site_main_box, cookies_row, 0, 0, 0);
        (gtk.gtk_box_pack_start)(handles.site_main_box, site_set_row, 0, 0, 0);
        (gtk.g_signal_connect_data)(
            cookies_row,
            b"clicked\0".as_ptr() as *const c_char,
            Self::on_site_cookies_clicked,
            ptr::null_mut(),
            ptr::null_mut(),
            0,
        );
        (gtk.g_signal_connect_data)(
            site_set_row,
            b"clicked\0".as_ptr() as *const c_char,
            Self::on_site_settings_open_clicked,
            ptr::null_mut(),
            ptr::null_mut(),
            0,
        );

        // Security Sub-View (Image 2)
        let shdr = (gtk.gtk_box_new)(0, 6);
        let back_btn = Self::make_sym_btn(&gtk, "go-previous-symbolic", "Indietro");
        let st_col = (gtk.gtk_box_new)(1, 1);
        let s_title = (gtk.gtk_label_new)(b"Sicurezza\0".as_ptr() as *const c_char);
        (gtk.gtk_label_set_xalign)(s_title, 0.0);
        let s_ctx = (gtk.gtk_widget_get_style_context)(s_title);
        if !s_ctx.is_null() {
            (gtk.gtk_style_context_add_class)(
                s_ctx,
                b"must-site-title\0".as_ptr() as *const c_char,
            );
        }
        let s_dom = (gtk.gtk_label_new)(c_host.as_ptr());
        (gtk.gtk_label_set_xalign)(s_dom, 0.0);
        let sd_ctx = (gtk.gtk_widget_get_style_context)(s_dom);
        if !sd_ctx.is_null() {
            (gtk.gtk_style_context_add_class)(sd_ctx, b"must-site-sub\0".as_ptr() as *const c_char);
        }
        (gtk.gtk_box_pack_start)(st_col, s_title, 0, 0, 0);
        (gtk.gtk_box_pack_start)(st_col, s_dom, 0, 0, 0);
        let s_close = Self::make_sym_btn(&gtk, "window-close-symbolic", "Chiudi");
        (gtk.gtk_box_pack_start)(shdr, back_btn, 0, 0, 0);
        (gtk.gtk_box_pack_start)(shdr, st_col, 1, 1, 2);
        (gtk.gtk_box_pack_end)(shdr, s_close, 0, 0, 0);
        (gtk.gtk_box_pack_start)(handles.site_sec_box, shdr, 0, 0, 2);
        (gtk.g_signal_connect_data)(
            back_btn,
            b"clicked\0".as_ptr() as *const c_char,
            Self::on_site_sec_back_clicked,
            ptr::null_mut(),
            ptr::null_mut(),
            0,
        );
        (gtk.g_signal_connect_data)(
            s_close,
            b"clicked\0".as_ptr() as *const c_char,
            Self::on_site_close_clicked,
            ptr::null_mut(),
            ptr::null_mut(),
            0,
        );
        Self::add_menu_sep(&gtk, handles.site_sec_box);

        let desc_msg = if is_http {
            "Connessione in chiaro HTTP: i dati inviati su questa pagina non sono cifrati."
        } else if is_https {
            "Le tue informazioni (ad esempio password o numeri di carta di credito) restano private quando vengono inviate a questo sito."
        } else {
            "Pagina interna generata localmente da IlPanda (Zero-Egress)."
        };
        let sec_body = (gtk.gtk_box_new)(0, 8);
        let lock_big = (gtk.gtk_image_new_from_icon_name)(safe_cstr(sec_icon).as_ptr(), 1);
        let sec_txt_col = (gtk.gtk_box_new)(1, 4);
        let st_head = (gtk.gtk_label_new)(safe_cstr(sec_label).as_ptr());
        (gtk.gtk_label_set_xalign)(st_head, 0.0);
        let st_desc = (gtk.gtk_label_new)(safe_cstr(desc_msg).as_ptr());
        (gtk.gtk_label_set_xalign)(st_desc, 0.0);
        let td_ctx = (gtk.gtk_widget_get_style_context)(st_desc);
        if !td_ctx.is_null() {
            (gtk.gtk_style_context_add_class)(td_ctx, b"must-site-sub\0".as_ptr() as *const c_char);
        }
        (gtk.gtk_box_pack_start)(sec_txt_col, st_head, 0, 0, 0);
        (gtk.gtk_box_pack_start)(sec_txt_col, st_desc, 0, 0, 0);
        (gtk.gtk_box_pack_start)(sec_body, lock_big, 0, 0, 4);
        (gtk.gtk_box_pack_start)(sec_body, sec_txt_col, 1, 1, 2);
        (gtk.gtk_box_pack_start)(handles.site_sec_box, sec_body, 0, 0, 4);

        Self::add_menu_sep(&gtk, handles.site_sec_box);
        let cert_detail = format!(
            "Origine: {} | TLS Strict: FAIL | Motore: {} | Sandbox: {}",
            origin,
            if is_lockdown {
                "Must Lockdown No-JIT"
            } else {
                "WebKit Hardened"
            },
            sandbox_label
        );
        let cert_lbl = (gtk.gtk_label_new)(
            CString::new(cert_detail)
                .unwrap_or_else(|_| safe_cstr("TLS attivo"))
                .as_ptr(),
        );
        (gtk.gtk_label_set_xalign)(cert_lbl, 0.0);
        let cl_ctx = (gtk.gtk_widget_get_style_context)(cert_lbl);
        if !cl_ctx.is_null() {
            (gtk.gtk_style_context_add_class)(cl_ctx, b"must-site-sub\0".as_ptr() as *const c_char);
        }
        let cert_row = Self::make_site_nav_row(
            gtk,
            "application-certificate-symbolic",
            "Dettagli certificato",
            "\u{2197}",
        );
        (gtk.gtk_box_pack_start)(handles.site_sec_box, cert_row, 0, 0, 0);
        (gtk.gtk_box_pack_start)(handles.site_sec_box, cert_lbl, 0, 0, 2);
        (gtk.g_signal_connect_data)(
            cert_row,
            b"clicked\0".as_ptr() as *const c_char,
            Self::on_site_settings_open_clicked,
            ptr::null_mut(),
            ptr::null_mut(),
            0,
        );

        (gtk.gtk_widget_show_all)(handles.site_main_box);
        (gtk.gtk_widget_show_all)(handles.site_sec_box);
        (gtk.gtk_widget_set_visible)(handles.site_main_box, 1);
        (gtk.gtk_widget_set_visible)(handles.site_sec_box, 0);
    }

    unsafe extern "C" fn on_site_info_clicked(_w: *mut c_void, _d: *mut c_void) {
        Self::rebuild_site_popover_views();
        let pop = Self::shell_handles().site_popover;
        if pop.is_null() {
            Self::navigate_to("panda://permissions");
            return;
        }
        let gtk = {
            let guard = lock_session();
            match guard.as_ref() {
                Some(s) => s.gtk,
                None => return,
            }
        };
        (gtk.gtk_popover_popup)(pop);
    }

    unsafe extern "C" fn on_site_sec_open_clicked(_w: *mut c_void, _d: *mut c_void) {
        let handles = Self::shell_handles();
        let gtk = {
            let guard = lock_session();
            match guard.as_ref() {
                Some(s) => s.gtk,
                None => return,
            }
        };
        if !handles.site_main_box.is_null() {
            (gtk.gtk_widget_set_visible)(handles.site_main_box, 0);
        }
        if !handles.site_sec_box.is_null() {
            (gtk.gtk_widget_set_visible)(handles.site_sec_box, 1);
        }
    }

    unsafe extern "C" fn on_site_sec_back_clicked(_w: *mut c_void, _d: *mut c_void) {
        let handles = Self::shell_handles();
        let gtk = {
            let guard = lock_session();
            match guard.as_ref() {
                Some(s) => s.gtk,
                None => return,
            }
        };
        if !handles.site_sec_box.is_null() {
            (gtk.gtk_widget_set_visible)(handles.site_sec_box, 0);
        }
        if !handles.site_main_box.is_null() {
            (gtk.gtk_widget_set_visible)(handles.site_main_box, 1);
        }
    }

    unsafe extern "C" fn on_site_perm_switch_toggled(
        sw: *mut c_void,
        _pspec: *mut c_void,
        data: *mut c_void,
    ) {
        if SITE_PERMS_UPDATING.load(Ordering::SeqCst) {
            return;
        }
        let idx = data as usize;
        let ptype = Self::site_perm_for_index(idx);
        let active = {
            let mut guard = lock_session();
            let Some(session) = guard.as_mut() else {
                return;
            };
            let is_on = session
                .gtk
                .gtk_switch_get_active
                .map(|f| f(sw) != 0)
                .unwrap_or(false);
            let url = session
                .tabs
                .get(session.active_tab_idx)
                .map(|t| t.current_url.clone())
                .unwrap_or_default();
            let origin = Self::origin_key_from_url(&url);
            let new_state = if is_on {
                PermissionState::AlwaysAllow
            } else {
                PermissionState::AlwaysDeny
            };
            session
                .permissions_map
                .entry(origin)
                .or_default()
                .insert(ptype, new_state);
            if let Some(prof) = session
                .workspace
                .active_profile()
                .filter(|p| !p.is_temporary)
            {
                let p_path = session
                    .data_dir
                    .join("profiles")
                    .join(&prof.id)
                    .join("permissions.json");
                let _ = PermissionInterceptor::save_disk_sync(&p_path, &session.permissions_map);
            }
            is_on
        };
        let _ = active;
    }

    unsafe extern "C" fn on_site_perms_reset_clicked(_w: *mut c_void, _d: *mut c_void) {
        {
            let mut guard = lock_session();
            if let Some(session) = guard.as_mut() {
                let url = session
                    .tabs
                    .get(session.active_tab_idx)
                    .map(|t| t.current_url.clone())
                    .unwrap_or_default();
                let origin = Self::origin_key_from_url(&url);
                session.permissions_map.remove(&origin);
                if let Some(prof) = session
                    .workspace
                    .active_profile()
                    .filter(|p| !p.is_temporary)
                {
                    let p_path = session
                        .data_dir
                        .join("profiles")
                        .join(&prof.id)
                        .join("permissions.json");
                    let _ =
                        PermissionInterceptor::save_disk_sync(&p_path, &session.permissions_map);
                }
            }
        }
        Self::rebuild_site_popover_views();
    }

    unsafe extern "C" fn on_site_cookies_clicked(_w: *mut c_void, _d: *mut c_void) {
        Self::popdown_menu();
        let handles = Self::shell_handles();
        let wk_opt = {
            let guard = lock_session();
            guard.as_ref().and_then(|s| s.webkit.clone())
        };
        if let Some(webkit) = wk_opt {
            if let Some(ctx) = handles.current_context.or_else(|| webkit.default_context()) {
                webkit.clear_context_cache(ctx);
            }
        }
        Self::navigate_to("panda://permissions");
    }

    unsafe extern "C" fn on_site_settings_open_clicked(w: *mut c_void, d: *mut c_void) {
        Self::on_permissions_clicked(w, d);
    }

    unsafe extern "C" fn on_site_close_clicked(_w: *mut c_void, _d: *mut c_void) {
        Self::popdown_menu();
    }

    unsafe extern "C" fn on_permissions_clicked(_w: *mut c_void, _d: *mut c_void) {
        Self::popdown_menu();
        Self::navigate_to("panda://permissions");
    }

    unsafe extern "C" fn on_vault_clicked(_w: *mut c_void, _d: *mut c_void) {
        Self::popdown_menu();
        Self::navigate_to("panda://vault");
    }

    unsafe extern "C" fn on_profiles_clicked(_w: *mut c_void, _d: *mut c_void) {
        Self::popdown_menu();
        let handles = Self::shell_handles();
        if handles.profile_top_btn.is_null() {
            Self::navigate_to("panda://profiles");
            return;
        }
        let (gtk, active_name, active_id, all_profiles) = {
            let guard = lock_session();
            let Some(session) = guard.as_ref() else {
                return;
            };
            let active = session.workspace.active_profile();
            let name = active
                .map(|p| p.name.clone())
                .unwrap_or_else(|| "Profilo".to_string());
            let id = active.map(|p| p.id.clone()).unwrap_or_default();
            let list: Vec<(usize, String, String, bool)> = session
                .workspace
                .profiles
                .iter()
                .enumerate()
                .map(|(idx, p)| (idx, p.id.clone(), p.name.clone(), p.is_temporary))
                .collect();
            (session.gtk, name, id, list)
        };

        let pop = if handles.profile_popover.is_null() {
            let p = (gtk.gtk_popover_new)(handles.profile_top_btn);
            (gtk.gtk_popover_set_position)(p, 3); // GTK_POS_BOTTOM
            let p_ctx = (gtk.gtk_widget_get_style_context)(p);
            if !p_ctx.is_null() {
                (gtk.gtk_style_context_add_class)(
                    p_ctx,
                    b"must-profile-popover\0".as_ptr() as *const c_char,
                );
            }
            Self::set_shell_handle(|h| h.profile_popover = p);
            p
        } else {
            handles.profile_popover
        };

        Self::clear_container(gtk, pop);

        let root = (gtk.gtk_box_new)(1, 2); // vertical
        (gtk.gtk_widget_set_size_request)(root, 268, -1);

        // Hero card: large circular avatar + profile name
        let hero = (gtk.gtk_box_new)(1, 4);
        let hero_ctx = (gtk.gtk_widget_get_style_context)(hero);
        if !hero_ctx.is_null() {
            (gtk.gtk_style_context_add_class)(
                hero_ctx,
                b"must-profile-hero-card\0".as_ptr() as *const c_char,
            );
        }
        let init_char = active_name
            .chars()
            .next()
            .map(|c| c.to_uppercase().to_string())
            .unwrap_or_else(|| "P".to_string());
        let c_init = safe_cstr(&init_char);
        let avatar_lg = (gtk.gtk_label_new)(c_init.as_ptr());
        (gtk.gtk_widget_set_halign)(avatar_lg, 3); // GTK_ALIGN_CENTER
        (gtk.gtk_widget_set_size_request)(avatar_lg, 64, 64);
        let av_ctx = (gtk.gtk_widget_get_style_context)(avatar_lg);
        if !av_ctx.is_null() {
            (gtk.gtk_style_context_add_class)(
                av_ctx,
                b"must-profile-avatar-lg\0".as_ptr() as *const c_char,
            );
        }
        let c_aname = safe_cstr(&active_name);
        let name_lbl = (gtk.gtk_label_new)(c_aname.as_ptr());
        (gtk.gtk_widget_set_halign)(name_lbl, 3);
        let nl_ctx = (gtk.gtk_widget_get_style_context)(name_lbl);
        if !nl_ctx.is_null() {
            (gtk.gtk_style_context_add_class)(
                nl_ctx,
                b"must-profile-hero-name\0".as_ptr() as *const c_char,
            );
        }
        (gtk.gtk_box_pack_start)(hero, avatar_lg, 0, 0, 0);
        (gtk.gtk_box_pack_start)(hero, name_lbl, 0, 0, 0);
        (gtk.gtk_box_pack_start)(root, hero, 0, 0, 0);

        // Other profiles list
        let others: Vec<_> = all_profiles
            .into_iter()
            .filter(|(_, pid, _, _)| pid != &active_id)
            .collect();
        if !others.is_empty() {
            let sep1 = (gtk.gtk_separator_new)(0);
            let s1_ctx = (gtk.gtk_widget_get_style_context)(sep1);
            if !s1_ctx.is_null() {
                (gtk.gtk_style_context_add_class)(
                    s1_ctx,
                    b"must-profile-sep\0".as_ptr() as *const c_char,
                );
            }
            (gtk.gtk_box_pack_start)(root, sep1, 0, 0, 0);

            let c_hdr = safe_cstr("Altri profili IlPanda");
            let hdr_lbl = (gtk.gtk_label_new)(c_hdr.as_ptr());
            (gtk.gtk_widget_set_halign)(hdr_lbl, 1); // GTK_ALIGN_START
            let h_ctx = (gtk.gtk_widget_get_style_context)(hdr_lbl);
            if !h_ctx.is_null() {
                (gtk.gtk_style_context_add_class)(
                    h_ctx,
                    b"must-profile-section-lbl\0".as_ptr() as *const c_char,
                );
            }
            (gtk.gtk_box_pack_start)(root, hdr_lbl, 0, 0, 0);

            for (idx, _pid, pname, is_temp) in others {
                let row_btn = (gtk.gtk_button_new)();
                let rb_ctx = (gtk.gtk_widget_get_style_context)(row_btn);
                if !rb_ctx.is_null() {
                    (gtk.gtk_style_context_add_class)(
                        rb_ctx,
                        b"must-profile-row\0".as_ptr() as *const c_char,
                    );
                }
                let hbox = (gtk.gtk_box_new)(0, 10);
                let pi = pname
                    .chars()
                    .next()
                    .map(|c| c.to_uppercase().to_string())
                    .unwrap_or_else(|| "G".to_string());
                let c_pi = safe_cstr(&pi);
                let av_sm = (gtk.gtk_label_new)(c_pi.as_ptr());
                (gtk.gtk_widget_set_size_request)(av_sm, 24, 24);
                let as_ctx = (gtk.gtk_widget_get_style_context)(av_sm);
                if !as_ctx.is_null() {
                    (gtk.gtk_style_context_add_class)(
                        as_ctx,
                        b"must-profile-avatar-sm\0".as_ptr() as *const c_char,
                    );
                }
                let display = if is_temp {
                    format!("{} (Ospite)", pname)
                } else {
                    pname
                };
                let c_dn = safe_cstr(&display);
                let lbl = (gtk.gtk_label_new)(c_dn.as_ptr());
                (gtk.gtk_widget_set_halign)(lbl, 1);
                (gtk.gtk_box_pack_start)(hbox, av_sm, 0, 0, 0);
                (gtk.gtk_box_pack_start)(hbox, lbl, 1, 1, 0);
                (gtk.gtk_container_add)(row_btn, hbox);
                (gtk.g_signal_connect_data)(
                    row_btn,
                    b"clicked\0".as_ptr() as *const c_char,
                    Self::on_profile_popover_switch,
                    idx as *mut c_void,
                    ptr::null_mut(),
                    0,
                );
                (gtk.gtk_box_pack_start)(root, row_btn, 0, 0, 0);
            }
        }

        let sep2 = (gtk.gtk_separator_new)(0);
        let s2_ctx = (gtk.gtk_widget_get_style_context)(sep2);
        if !s2_ctx.is_null() {
            (gtk.gtk_style_context_add_class)(
                s2_ctx,
                b"must-profile-sep\0".as_ptr() as *const c_char,
            );
        }
        (gtk.gtk_box_pack_start)(root, sep2, 0, 0, 0);

        let make_action_row =
            |label: &str, icon_name: &str, cb: unsafe extern "C" fn(*mut c_void, *mut c_void)| {
                let b =
                    Self::make_icon_label_btn(&gtk, icon_name, label, "must-profile-row", label);
                (gtk.g_signal_connect_data)(
                    b,
                    b"clicked\0".as_ptr() as *const c_char,
                    cb,
                    ptr::null_mut(),
                    ptr::null_mut(),
                    0,
                );
                (gtk.gtk_box_pack_start)(root, b, 0, 0, 0);
            };
        make_action_row(
            "Aggiungi profilo IlPanda",
            "list-add-symbolic",
            Self::on_profile_popover_add,
        );
        make_action_row(
            "Apri profilo ospite",
            "avatar-default-symbolic",
            Self::on_profile_popover_guest,
        );
        make_action_row(
            "Gestisci i profili IlPanda",
            "emblem-system-symbolic",
            Self::on_profile_popover_manage,
        );

        (gtk.gtk_container_add)(pop, root);
        (gtk.gtk_widget_show_all)(pop);
        (gtk.gtk_popover_popup)(pop);
    }

    unsafe extern "C" fn on_profile_popover_switch(_w: *mut c_void, data: *mut c_void) {
        Self::popdown_menu();
        let idx = data as usize;
        let target_id = {
            let guard = lock_session();
            guard
                .as_ref()
                .and_then(|s| s.workspace.profiles.get(idx).map(|p| p.id.clone()))
        };
        if let Some(id) = target_id {
            Self::activate_profile_by_id_with_target(&id, "panda://newtab", false);
        }
    }

    unsafe extern "C" fn on_profile_popover_add(_w: *mut c_void, _d: *mut c_void) {
        Self::popdown_menu();
        Self::navigate_to("panda://profiles");
    }

    unsafe extern "C" fn on_profile_popover_guest(_w: *mut c_void, _d: *mut c_void) {
        Self::popdown_menu();
        Self::create_and_activate_profile_with_target("Ospite", true, "panda://newtab", false);
    }

    unsafe extern "C" fn on_profile_popover_manage(_w: *mut c_void, _d: *mut c_void) {
        Self::popdown_menu();
        Self::navigate_to("panda://profiles");
    }

    unsafe extern "C" fn on_shield_clicked(_w: *mut c_void, _d: *mut c_void) {
        Self::popdown_menu();
        let handles = Self::shell_handles();
        if handles.shield_btn.is_null() {
            Self::navigate_to("panda://adblock");
            return;
        }
        let (gtk, domain, blocked_total, adblock_on) = {
            let guard = lock_session();
            let Some(session) = guard.as_ref() else {
                return;
            };
            let dom = url::Url::parse(&session.last_loaded_url)
                .ok()
                .and_then(|u| u.host_str().map(|s| s.to_string()))
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "IlPanda".to_string());
            let total = session
                .workspace
                .active_profile()
                .map(|p| p.stats.ads_trackers_blocked)
                .unwrap_or(0);
            (
                session.gtk,
                dom,
                total,
                session.config.privacy.adblock_enabled,
            )
        };
        let level_idx = SHIELD_LEVEL.load(Ordering::SeqCst);
        let pop_on = SHIELD_POPUP_BLOCK.load(Ordering::SeqCst);
        let trackers_n = blocked_total.saturating_mul(2) / 3;
        let ads_n = blocked_total.saturating_sub(trackers_n);

        let pop = if handles.shield_popover.is_null() {
            let p = (gtk.gtk_popover_new)(handles.shield_btn);
            (gtk.gtk_popover_set_position)(p, 3);
            let p_ctx = (gtk.gtk_widget_get_style_context)(p);
            if !p_ctx.is_null() {
                (gtk.gtk_style_context_add_class)(
                    p_ctx,
                    b"must-shield-popover\0".as_ptr() as *const c_char,
                );
            }
            Self::set_shell_handle(|h| h.shield_popover = p);
            p
        } else {
            handles.shield_popover
        };
        Self::clear_container(gtk, pop);

        let root = (gtk.gtk_box_new)(1, 10);
        (gtk.gtk_widget_set_size_request)(root, 290, -1);

        // Header: domain icon + domain name + status pill toggle
        let hdr = (gtk.gtk_box_new)(0, 10);
        let init_c = domain
            .chars()
            .next()
            .map(|c| c.to_uppercase().to_string())
            .unwrap_or_else(|| "S".to_string());
        let c_init = safe_cstr(&init_c);
        let av = (gtk.gtk_label_new)(c_init.as_ptr());
        (gtk.gtk_widget_set_size_request)(av, 28, 28);
        let av_ctx = (gtk.gtk_widget_get_style_context)(av);
        if !av_ctx.is_null() {
            (gtk.gtk_style_context_add_class)(
                av_ctx,
                b"must-profile-avatar-sm\0".as_ptr() as *const c_char,
            );
        }
        let c_dom = safe_cstr(&domain);
        let d_lbl = (gtk.gtk_label_new)(c_dom.as_ptr());
        (gtk.gtk_widget_set_halign)(d_lbl, 1);
        let dl_ctx = (gtk.gtk_widget_get_style_context)(d_lbl);
        if !dl_ctx.is_null() {
            (gtk.gtk_style_context_add_class)(
                dl_ctx,
                b"must-shield-domain\0".as_ptr() as *const c_char,
            );
        }
        let toggle_txt = if adblock_on { "ATTIVO" } else { "OFF" };
        let c_tt = safe_cstr(toggle_txt);
        let btn_toggle = (gtk.gtk_button_new_with_label)(c_tt.as_ptr());
        let bt_ctx = (gtk.gtk_widget_get_style_context)(btn_toggle);
        if !bt_ctx.is_null() {
            (gtk.gtk_style_context_add_class)(
                bt_ctx,
                if adblock_on {
                    b"must-shield-seg-active\0".as_ptr() as *const c_char
                } else {
                    b"must-shield-seg-btn\0".as_ptr() as *const c_char
                },
            );
        }
        (gtk.g_signal_connect_data)(
            btn_toggle,
            b"clicked\0".as_ptr() as *const c_char,
            Self::on_shield_toggle_global,
            ptr::null_mut(),
            ptr::null_mut(),
            0,
        );
        (gtk.gtk_box_pack_start)(hdr, av, 0, 0, 0);
        (gtk.gtk_box_pack_start)(hdr, d_lbl, 1, 1, 0);
        (gtk.gtk_box_pack_end)(hdr, btn_toggle, 0, 0, 0);
        (gtk.gtk_box_pack_start)(root, hdr, 0, 0, 0);

        // Filter mode 3-way segmented bar
        let c_ml = safe_cstr("Modalità di filtraggio");
        let mode_lbl = (gtk.gtk_label_new)(c_ml.as_ptr());
        (gtk.gtk_widget_set_halign)(mode_lbl, 1);
        let ml_ctx = (gtk.gtk_widget_get_style_context)(mode_lbl);
        if !ml_ctx.is_null() {
            (gtk.gtk_style_context_add_class)(
                ml_ctx,
                b"must-section-label\0".as_ptr() as *const c_char,
            );
        }
        (gtk.gtk_box_pack_start)(root, mode_lbl, 0, 0, 0);

        let seg = (gtk.gtk_box_new)(0, 2);
        let seg_ctx = (gtk.gtk_widget_get_style_context)(seg);
        if !seg_ctx.is_null() {
            (gtk.gtk_style_context_add_class)(
                seg_ctx,
                b"must-shield-seg\0".as_ptr() as *const c_char,
            );
        }
        for (i, lbl) in [(0usize, "Minima"), (1, "Ottimale"), (2, "Aggressiva")] {
            let c_l = safe_cstr(lbl);
            let b = (gtk.gtk_button_new_with_label)(c_l.as_ptr());
            let bc = (gtk.gtk_widget_get_style_context)(b);
            if !bc.is_null() {
                (gtk.gtk_style_context_add_class)(
                    bc,
                    b"must-shield-seg-btn\0".as_ptr() as *const c_char,
                );
                if level_idx as usize == i {
                    (gtk.gtk_style_context_add_class)(
                        bc,
                        b"must-shield-seg-active\0".as_ptr() as *const c_char,
                    );
                }
            }
            (gtk.g_signal_connect_data)(
                b,
                b"clicked\0".as_ptr() as *const c_char,
                Self::on_shield_level_clicked,
                i as *mut c_void,
                ptr::null_mut(),
                0,
            );
            (gtk.gtk_box_pack_start)(seg, b, 1, 1, 0);
        }
        (gtk.gtk_box_pack_start)(root, seg, 0, 0, 0);

        // Blocked elements summary card
        let c_bl = safe_cstr("Elementi bloccati");
        let blk_lbl = (gtk.gtk_label_new)(c_bl.as_ptr());
        (gtk.gtk_widget_set_halign)(blk_lbl, 1);
        let bl_ctx = (gtk.gtk_widget_get_style_context)(blk_lbl);
        if !bl_ctx.is_null() {
            (gtk.gtk_style_context_add_class)(
                bl_ctx,
                b"must-section-label\0".as_ptr() as *const c_char,
            );
        }
        (gtk.gtk_box_pack_start)(root, blk_lbl, 0, 0, 0);

        let card = (gtk.gtk_box_new)(1, 6);
        let cc = (gtk.gtk_widget_get_style_context)(card);
        if !cc.is_null() {
            (gtk.gtk_style_context_add_class)(cc, b"must-shield-card\0".as_ptr() as *const c_char);
        }
        for (label, count) in [
            ("Tracker cross-site", trackers_n),
            ("Annunci e pubblicità", ads_n),
            ("Script e fingerprinting", 0),
        ] {
            let row = (gtk.gtk_box_new)(0, 8);
            let cl = safe_cstr(label);
            let rl = (gtk.gtk_label_new)(cl.as_ptr());
            (gtk.gtk_widget_set_halign)(rl, 1);
            let cn = safe_cstr(&count.to_string());
            let badge = (gtk.gtk_label_new)(cn.as_ptr());
            let bgc = (gtk.gtk_widget_get_style_context)(badge);
            if !bgc.is_null() {
                (gtk.gtk_style_context_add_class)(
                    bgc,
                    b"must-shield-badge\0".as_ptr() as *const c_char,
                );
                if count == 0 {
                    (gtk.gtk_style_context_add_class)(
                        bgc,
                        b"must-shield-badge-zero\0".as_ptr() as *const c_char,
                    );
                }
            }
            (gtk.gtk_box_pack_start)(row, rl, 1, 1, 0);
            (gtk.gtk_box_pack_end)(row, badge, 0, 0, 0);
            (gtk.gtk_box_pack_start)(card, row, 0, 0, 0);
        }
        (gtk.gtk_box_pack_start)(root, card, 0, 0, 0);

        // Popup block toggle + Element Picker + Dashboard link
        let pop_row = Self::make_icon_label_btn(
            &gtk,
            "dialog-warning-symbolic",
            if pop_on {
                "Blocco totale popup: ATTIVO"
            } else {
                "Blocco totale popup: OFF"
            },
            "must-shield-row-btn",
            "Attiva o disattiva il blocco popup",
        );
        (gtk.g_signal_connect_data)(
            pop_row,
            b"clicked\0".as_ptr() as *const c_char,
            Self::on_shield_popup_toggle,
            ptr::null_mut(),
            ptr::null_mut(),
            0,
        );
        (gtk.gtk_box_pack_start)(root, pop_row, 0, 0, 0);

        let pick_row = Self::make_icon_label_btn(
            &gtk,
            "edit-select-all-symbolic",
            "Rimuovi elemento",
            "must-shield-row-btn",
            "Seleziona e nascondi un elemento dalla pagina",
        );
        (gtk.g_signal_connect_data)(
            pick_row,
            b"clicked\0".as_ptr() as *const c_char,
            Self::on_shield_element_picker,
            ptr::null_mut(),
            ptr::null_mut(),
            0,
        );
        (gtk.gtk_box_pack_start)(root, pick_row, 0, 0, 0);

        let dash_row = Self::make_icon_label_btn(
            &gtk,
            "security-high-symbolic",
            "Dashboard completa AdBlock",
            "must-shield-row-btn",
            "Apri pannello sicurezza e filtri",
        );
        (gtk.g_signal_connect_data)(
            dash_row,
            b"clicked\0".as_ptr() as *const c_char,
            Self::on_shield_open_dashboard,
            ptr::null_mut(),
            ptr::null_mut(),
            0,
        );
        (gtk.gtk_box_pack_start)(root, dash_row, 0, 0, 0);

        (gtk.gtk_container_add)(pop, root);
        (gtk.gtk_widget_show_all)(pop);
        (gtk.gtk_popover_popup)(pop);
    }

    unsafe extern "C" fn on_shield_toggle_global(_w: *mut c_void, _d: *mut c_void) {
        Self::popdown_menu();
        let next = {
            let mut guard = lock_session();
            if let Some(s) = guard.as_mut() {
                s.config.privacy.adblock_enabled = !s.config.privacy.adblock_enabled;
                let _ = s.config.save_to_file(&s.config_path);
                Self::invalidate_all_injections(s);
                Some(s.last_loaded_url.clone())
            } else {
                None
            }
        };
        if let Some(u) = next {
            if !u.starts_with("panda://") {
                Self::load_url_into_active_viewport(&u, None);
            }
        }
    }

    unsafe extern "C" fn on_shield_level_clicked(_w: *mut c_void, data: *mut c_void) {
        let idx = (data as usize).min(2) as u8;
        SHIELD_LEVEL.store(idx, Ordering::SeqCst);
        let lvl = match idx {
            0 => ilpanda_engine::ShieldFilterLevel::Minimal,
            2 => ilpanda_engine::ShieldFilterLevel::Aggressive,
            _ => ilpanda_engine::ShieldFilterLevel::Optimal,
        };
        let js = MustShieldEngine::generate_stealth_anti_detect_script(
            lvl,
            SHIELD_POPUP_BLOCK.load(Ordering::SeqCst),
        );
        Self::run_javascript_on_webview(&js);
        Self::popdown_menu();
    }

    unsafe extern "C" fn on_shield_popup_toggle(_w: *mut c_void, _d: *mut c_void) {
        let next = !SHIELD_POPUP_BLOCK.load(Ordering::SeqCst);
        SHIELD_POPUP_BLOCK.store(next, Ordering::SeqCst);
        let lvl = match SHIELD_LEVEL.load(Ordering::SeqCst) {
            0 => ilpanda_engine::ShieldFilterLevel::Minimal,
            2 => ilpanda_engine::ShieldFilterLevel::Aggressive,
            _ => ilpanda_engine::ShieldFilterLevel::Optimal,
        };
        let js = MustShieldEngine::generate_stealth_anti_detect_script(lvl, next);
        Self::run_javascript_on_webview(&js);
        Self::popdown_menu();
    }

    unsafe extern "C" fn on_shield_element_picker(_w: *mut c_void, _d: *mut c_void) {
        Self::popdown_menu();
        Self::run_javascript_on_webview(MustShieldEngine::generate_element_picker_script());
    }

    unsafe extern "C" fn on_shield_open_dashboard(_w: *mut c_void, _d: *mut c_void) {
        Self::popdown_menu();
        Self::navigate_to("panda://adblock");
    }

    fn set_top_chrome_revealed(reveal: bool) {
        let rev = Self::shell_handles().top_chrome_revealer;
        if rev.is_null() {
            return;
        }
        if !reveal && ENTRY_FOCUSED.load(Ordering::SeqCst) {
            return;
        }
        let gtk = {
            let guard = lock_session();
            match guard.as_ref() {
                Some(s) => s.gtk,
                None => return,
            }
        };
        unsafe { (gtk.gtk_revealer_set_reveal_child)(rev, if reveal { 1 } else { 0 }) };
    }

    unsafe extern "C" fn on_top_edge_enter(
        _w: *mut c_void,
        _event: *mut c_void,
        _d: *mut c_void,
    ) -> c_int {
        Self::set_top_chrome_revealed(true);
        0
    }

    unsafe extern "C" fn on_web_process_terminated(
        webview_raw: *mut c_void,
        reason: c_int,
        _user_data: *mut c_void,
    ) {
        if !is_webview_live(webview_raw) {
            return;
        }
        eprintln!(
            "⚠️ Render process terminated (reason={}), attempting safe recovery...",
            reason
        );
        let now_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        static LAST_RECOVER_SECS: std::sync::atomic::AtomicU64 =
            std::sync::atomic::AtomicU64::new(0);
        static RECOVER_COUNT: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);
        let prev = LAST_RECOVER_SECS.load(Ordering::SeqCst);
        if now_secs.saturating_sub(prev) > 10 {
            LAST_RECOVER_SECS.store(now_secs, Ordering::SeqCst);
            RECOVER_COUNT.store(1, Ordering::SeqCst);
        } else {
            let n = RECOVER_COUNT.fetch_add(1, Ordering::SeqCst);
            if n >= 2 {
                eprintln!("⚠️ Recovery throttle active — skipping automatic reload loop.");
                return;
            }
        }
        let target_url = {
            let guard = lock_session();
            guard
                .as_ref()
                .map(|s| s.last_loaded_url.clone())
                .filter(|u| !u.is_empty())
        };
        if let Some(url) = target_url {
            Self::load_url_into_active_viewport(&url, None);
        }
    }

    unsafe extern "C" fn on_chrome_script_message(
        _cm: *mut c_void,
        js_result: *mut c_void,
        user_data: *mut c_void,
    ) {
        if !is_webview_live(user_data) {
            return;
        }
        let (webkit, auto_hide, is_internal) = {
            let guard = lock_session();
            match guard.as_ref() {
                Some(s) => match s.webkit.clone() {
                    Some(wk) => (
                        wk,
                        s.config.appearance.auto_hide_chrome,
                        s.last_loaded_url.starts_with("panda://"),
                    ),
                    None => return,
                },
                None => return,
            }
        };
        if !auto_hide || is_internal {
            Self::set_top_chrome_revealed(true);
            return;
        }
        let Some(raw_json) = webkit.runtime().extract_js_result_string(js_result) else {
            return;
        };
        if let Ok(payload) = serde_json::from_str::<serde_json::Value>(&raw_json) {
            if let Some(vis) = payload.get("visible").and_then(|v| v.as_bool()) {
                Self::set_top_chrome_revealed(vis);
            }
        }
    }

    unsafe extern "C" fn on_reader_mode_clicked(_w: *mut c_void, _d: *mut c_void) {
        Self::play_ui_sound();
        Self::popdown_menu();
        Self::run_javascript_on_webview(MustEngine::generate_reader_mode_toggle_script());
    }

    unsafe extern "C" fn on_translate_page_clicked(_w: *mut c_void, _d: *mut c_void) {
        Self::popdown_menu();
        let script = {
            let guard = lock_session();
            let Some(session) = guard.as_ref() else {
                return;
            };
            let allow_online = session.config.general.translation_mode == TranslationMode::Auto;
            session
                .translator_mgr
                .generate_in_place_translator_js_with_mode(
                    &session.config.general.translation_target_lang,
                    session.config.general.translation_auto_detect,
                    allow_online,
                )
        };
        Self::run_javascript_on_webview(&script);
    }

    unsafe extern "C" fn on_theme_script_message(
        _cm: *mut c_void,
        js_result: *mut c_void,
        user_data: *mut c_void,
    ) {
        if !is_webview_live(user_data) {
            return;
        }
        let webkit = {
            let guard = lock_session();
            match guard.as_ref().and_then(|s| s.webkit.clone()) {
                Some(wk) => wk,
                None => return,
            }
        };
        let Some(raw_json) = webkit.runtime().extract_js_result_string(js_result) else {
            return;
        };
        let Ok(payload) = serde_json::from_str::<serde_json::Value>(&raw_json) else {
            return;
        };
        let Some(hex) = payload.get("color").and_then(|c| c.as_str()) else {
            return;
        };
        let Some(color) = RgbColor::from_hex(hex) else {
            return;
        };
        let (cfg, url) = {
            let mut guard = lock_session();
            let Some(s) = guard.as_mut() else {
                return;
            };
            s.live_site_color = Some(color);
            (s.config.clone(), s.last_loaded_url.clone())
        };
        if cfg.appearance.chrome_color_mode == ChromeColorMode::DynamicSite {
            Self::apply_theme_css(&cfg, &url);
        }
    }

    unsafe extern "C" fn on_translate_script_message(
        _cm: *mut c_void,
        js_result: *mut c_void,
        user_data: *mut c_void,
    ) {
        if !is_webview_live(user_data) {
            return;
        }
        let (webkit, allow_online) = {
            let guard = lock_session();
            match guard.as_ref() {
                Some(s) => match s.webkit.clone() {
                    Some(wk) => (
                        wk,
                        s.config.general.translation_mode == TranslationMode::Auto,
                    ),
                    None => return,
                },
                None => return,
            }
        };
        if !allow_online {
            return;
        }
        let Some(raw_json) = webkit.runtime().extract_js_result_string(js_result) else {
            return;
        };
        let Ok(payload) = serde_json::from_str::<serde_json::Value>(&raw_json) else {
            return;
        };
        let Some(req_id) = payload
            .get("id")
            .and_then(|v| v.as_str())
            .map(str::to_string)
        else {
            return;
        };
        let source = payload
            .get("source")
            .and_then(|v| v.as_str())
            .unwrap_or("autodetect")
            .to_string();
        let target = payload
            .get("target")
            .and_then(|v| v.as_str())
            .unwrap_or("it")
            .to_string();
        let texts: Vec<String> = payload
            .get("texts")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|x| x.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        if texts.is_empty() || texts.len() > 32 {
            return;
        }
        let wv_ptr = user_data as usize;
        std::thread::spawn(move || {
            let res = LocalTranslatorManager::translate_batch_online(&texts, &source, &target);
            let (arr_json, ok) = match res {
                Ok(out) => (
                    serde_json::to_string(&out).unwrap_or_else(|_| "[]".to_string()),
                    "true",
                ),
                Err(_) => ("[]".to_string(), "false"),
            };
            let id_json = serde_json::to_string(&req_id).unwrap_or_else(|_| "\"\"".to_string());
            let js = format!(
                "if(window.__ilpandaTxApply)window.__ilpandaTxApply({id_json},{arr_json},{ok});"
            );
            if let Ok(mut q) = PENDING_JS_QUEUE.lock() {
                if q.len() < 64 {
                    q.push((wv_ptr, js));
                }
            }
        });
    }

    unsafe extern "C" fn on_background_pump_tick(_data: *mut c_void) -> c_int {
        // 1. Drain queued JS results from background workers (e.g. online translator)
        let pending_js: Vec<(usize, String)> = {
            if let Ok(mut q) = PENDING_JS_QUEUE.lock() {
                std::mem::take(&mut *q)
            } else {
                Vec::new()
            }
        };
        if !pending_js.is_empty() {
            let wk_handle_opt = {
                let guard = lock_session();
                guard.as_ref().and_then(|s| s.webkit.clone())
            };
            if let Some(wk) = wk_handle_opt {
                for (wv_ptr, js) in pending_js {
                    let raw = wv_ptr as *mut c_void;
                    if is_webview_live(raw) {
                        if let Some(wv) = WebViewHandle::from_raw(raw) {
                            wk.run_javascript(wv, &js);
                        }
                    }
                }
            }
        }

        // 2. Display GitHub update banner if background check found a newer release
        let pending_upd = PENDING_UPDATE_INFO.lock().ok().and_then(|mut s| s.take());
        if let Some((latest_ver, target_url, _msg, is_flatpak, release_opt)) = pending_upd {
            let gtk_opt = {
                let mut guard = lock_session();
                if let Some(s) = guard.as_mut() {
                    s.pending_update_version = Some(latest_ver.clone());
                    s.pending_update_url = Some(target_url);
                    s.pending_update_release = release_opt;
                    Some(s.gtk)
                } else {
                    None
                }
            };
            if let Some(gtk) = gtk_opt {
                let handles = Self::shell_handles();
                if !handles.update_banner_lbl.is_null() {
                    let text = if is_flatpak {
                        format!(
                            "🐼 Nuova versione {} disponibile! Clicca Aggiorna ora per scaricare il pacchetto Flatpak verificato.",
                            latest_ver
                        )
                    } else {
                        format!(
                            "🐼 Nuova versione {} disponibile! Clicca Aggiorna ora per scaricarla e applicarla automaticamente.",
                            latest_ver
                        )
                    };
                    let c_txt = safe_cstr(&text);
                    (gtk.gtk_label_set_text)(handles.update_banner_lbl, c_txt.as_ptr());
                }
                if !handles.update_banner_btn_now.is_null() {
                    (gtk.gtk_widget_set_visible)(handles.update_banner_btn_now, 1);
                }
                if !handles.update_banner.is_null() {
                    (gtk.gtk_widget_set_visible)(handles.update_banner, 1);
                }
            }
        }

        // 3. Apply interactive update download/verification/apply feedback on the GTK main loop
        let pending_fb = PENDING_UPDATE_FEEDBACK
            .lock()
            .ok()
            .and_then(|mut s| s.take());
        if let Some(fb) = pending_fb {
            let gtk_opt = {
                let guard = lock_session();
                guard.as_ref().map(|s| s.gtk)
            };
            if let Some(gtk) = gtk_opt {
                let handles = Self::shell_handles();
                if !handles.update_banner_lbl.is_null() {
                    let c_txt = safe_cstr(&fb.message);
                    (gtk.gtk_label_set_text)(handles.update_banner_lbl, c_txt.as_ptr());
                }
                if !handles.update_banner_btn_now.is_null() {
                    (gtk.gtk_widget_set_visible)(
                        handles.update_banner_btn_now,
                        if fb.show_action_button { 1 } else { 0 },
                    );
                }
                if !handles.update_banner.is_null() {
                    (gtk.gtk_widget_set_visible)(handles.update_banner, 1);
                }
            }
            if let Some(url) = fb.open_fallback_url {
                Self::open_url_in_new_tab(&url);
            }
        }
        1
    }

    unsafe extern "C" fn on_update_now_clicked(_w: *mut c_void, _d: *mut c_void) {
        Self::play_ui_sound();
        if UPDATE_IN_PROGRESS.swap(true, Ordering::SeqCst) {
            return;
        }
        let (gtk, release_opt, url_opt, updates_dir_opt) = {
            let guard = lock_session();
            match guard.as_ref() {
                Some(s) => (
                    Some(s.gtk),
                    s.pending_update_release.clone(),
                    s.pending_update_url.clone(),
                    Some(s.data_dir.join("updates")),
                ),
                None => (None, None, None, None),
            }
        };

        let Some(updates_dir) = updates_dir_opt else {
            UPDATE_IN_PROGRESS.store(false, Ordering::SeqCst);
            return;
        };

        if let Some(gtk) = gtk {
            let handles = Self::shell_handles();
            if !handles.update_banner_lbl.is_null() {
                let c_txt = safe_cstr(
                    "⏳ Scaricamento, verifica SHA-256 e applicazione aggiornamento in corso...",
                );
                (gtk.gtk_label_set_text)(handles.update_banner_lbl, c_txt.as_ptr());
            }
            if !handles.update_banner_btn_now.is_null() {
                (gtk.gtk_widget_set_visible)(handles.update_banner_btn_now, 0);
            }
            if !handles.update_banner.is_null() {
                (gtk.gtk_widget_set_visible)(handles.update_banner, 1);
            }
        }

        let fallback_url = url_opt
            .unwrap_or_else(|| "https://github.com/d4ruerk/IlPanda/releases/latest".to_string());

        std::thread::spawn(move || {
            let release_res = match release_opt {
                Some(rel) => Ok(rel),
                None => PandaUpdater::fetch_latest_release(),
            };
            let feedback = match release_res.and_then(|rel| {
                PandaUpdater::download_verify_and_apply_update(&rel, &updates_dir)
            }) {
                Ok(AppliedUpdateOutcome::AppliedRestartRequired {
                    version,
                    sha256_verified,
                    ..
                }) => {
                    let v_tag = if sha256_verified {
                        " (SHA-256 verificato)"
                    } else {
                        ""
                    };
                    UpdateFeedback {
                        message: format!(
                            "✅ Aggiornamento {} scaricato{} e applicato! Riavvia IlPanda per completare l'aggiornamento.",
                            version, v_tag
                        ),
                        show_action_button: false,
                        open_fallback_url: None,
                    }
                }
                Ok(AppliedUpdateOutcome::StagedForFlatpak {
                    version,
                    bundle_path,
                    sha256_verified,
                    command_hint,
                }) => {
                    let v_tag = if sha256_verified {
                        " (SHA-256 verificato)"
                    } else {
                        ""
                    };
                    UpdateFeedback {
                        message: format!(
                            "📦 Pacchetto Flatpak {} scaricato{} in {}. Esegui: {}",
                            version,
                            v_tag,
                            bundle_path.display(),
                            command_hint
                        ),
                        show_action_button: false,
                        open_fallback_url: None,
                    }
                }
                Ok(AppliedUpdateOutcome::StagedManualInstall {
                    version,
                    artifact_path,
                    sha256_verified,
                    reason,
                }) => {
                    let v_tag = if sha256_verified {
                        " (SHA-256 verificato)"
                    } else {
                        ""
                    };
                    UpdateFeedback {
                        message: format!(
                            "📦 Aggiornamento {} scaricato{} in {} ({}).",
                            version,
                            v_tag,
                            artifact_path.display(),
                            reason
                        ),
                        show_action_button: false,
                        open_fallback_url: None,
                    }
                }
                Err(err) => UpdateFeedback {
                    message: format!(
                        "⚠️ Aggiornamento automatico non riuscito: {}. Aperta la pagina release di GitHub.",
                        err
                    ),
                    show_action_button: true,
                    open_fallback_url: Some(fallback_url),
                },
            };

            if let Ok(mut slot) = PENDING_UPDATE_FEEDBACK.lock() {
                *slot = Some(feedback);
            }
            UPDATE_IN_PROGRESS.store(false, Ordering::SeqCst);
        });
    }

    unsafe extern "C" fn on_update_later_clicked(_w: *mut c_void, _d: *mut c_void) {
        Self::play_ui_sound();
        let gtk = {
            let guard = lock_session();
            guard.as_ref().map(|s| s.gtk)
        };
        if let Some(gtk) = gtk {
            let b = Self::shell_handles().update_banner;
            if !b.is_null() {
                (gtk.gtk_widget_set_visible)(b, 0);
            }
        }
    }

    unsafe extern "C" fn on_update_skip_clicked(_w: *mut c_void, _d: *mut c_void) {
        Self::play_ui_sound();
        let gtk = {
            let mut guard = lock_session();
            if let Some(s) = guard.as_mut() {
                if let Some(ver) = s.pending_update_version.clone() {
                    s.config.general.dismissed_update_version = ver;
                    let _ = s.config.save_to_file(&s.config_path);
                }
                Some(s.gtk)
            } else {
                None
            }
        };
        if let Some(gtk) = gtk {
            let b = Self::shell_handles().update_banner;
            if !b.is_null() {
                (gtk.gtk_widget_set_visible)(b, 0);
            }
        }
    }

    unsafe extern "C" fn on_webapps_clicked(_w: *mut c_void, _d: *mut c_void) {
        Self::popdown_menu();
        Self::navigate_to("panda://webapps");
    }

    fn spawn_webapp_window(url: &str, name: &str) {
        if let Ok(exe) = std::env::current_exe() {
            let _ = std::process::Command::new(exe)
                .arg(format!("--app={}", url))
                .arg(format!("--app-name={}", name))
                .spawn();
        }
    }

    unsafe extern "C" fn on_webapp_install_clicked(_w: *mut c_void, _d: *mut c_void) {
        Self::popdown_menu();
        let installed = {
            let guard = lock_session();
            let Some(session) = guard.as_ref() else {
                return;
            };
            let Some(tab) = session.tabs.get(session.active_tab_idx) else {
                return;
            };
            if !(tab.current_url.starts_with("http://") || tab.current_url.starts_with("https://"))
            {
                None
            } else {
                let cid = format!(
                    "wa-{}",
                    url::Url::parse(&tab.current_url)
                        .ok()
                        .and_then(|u| u.host_str().map(str::to_string))
                        .unwrap_or_else(|| "app".to_string())
                        .replace('.', "_")
                );
                let iso = WebAppIsolationMode::IsolatedMicroContainer { container_id: cid };
                match WebAppManager::create_synthetic_manifest(
                    &tab.current_url,
                    Some(&tab.title),
                    None,
                    iso,
                ) {
                    Ok(manifest) => {
                        let _ = session.webapp_mgr.install_webapp(&manifest);
                        Some((manifest.start_url, manifest.name))
                    }
                    Err(_) => None,
                }
            }
        };
        if let Some((url, name)) = installed {
            Self::spawn_webapp_window(&url, &name);
        } else {
            Self::navigate_to("panda://webapps");
        }
    }

    unsafe extern "C" fn on_extensions_clicked(_w: *mut c_void, _d: *mut c_void) {
        Self::popdown_menu();
        Self::navigate_to("panda://extensions");
    }

    unsafe extern "C" fn on_downloads_clicked(_w: *mut c_void, _d: *mut c_void) {
        Self::popdown_menu();
        Self::navigate_to("panda://downloads");
    }

    #[allow(dead_code)]
    unsafe extern "C" fn on_pip_menu_clicked(_w: *mut c_void, _d: *mut c_void) {
        Self::popdown_menu();
        Self::trigger_pip();
    }

    fn run_javascript_on_webview(js: &str) {
        let Some(webview) = Self::shell_handles().webview else {
            return;
        };
        let guard = lock_session();
        if let Some(webkit) = guard.as_ref().and_then(|s| s.webkit.as_ref()) {
            webkit.run_javascript(webview, js);
        }
    }

    fn trigger_pip() {
        Self::run_javascript_on_webview(
            "(window.__mustTogglePiP && window.__mustTogglePiP()) || (window.__mustTogglePip && window.__mustTogglePip());",
        );
    }

    fn install_dropped_extension_path(path: &std::path::Path) {
        {
            let mut guard = lock_session();
            if let Some(session) = guard.as_mut() {
                if let Err(e) = session.ext_mgr.install_from_path(path) {
                    eprintln!("⚠️ Errore installazione estensione trascinata: {}", e);
                } else {
                    Self::invalidate_all_injections(session);
                }
            }
        }
        Self::navigate_to("panda://extensions");
    }

    fn handle_dropped_item(raw_item: &str) {
        let item = raw_item.trim();
        if item.is_empty() {
            return;
        }
        if item.starts_with("magnet:") {
            let (mgr, dl_dir) = {
                let guard = lock_session();
                match guard.as_ref() {
                    Some(s) => (
                        s.downloads.clone(),
                        PathBuf::from(&s.config.general.download_dir),
                    ),
                    None => return,
                }
            };
            let _ = mgr.start_magnet_or_torrent(item, &dl_dir);
            Self::navigate_to("panda://downloads");
            return;
        }

        let local_path_opt: Option<PathBuf> = if item.starts_with("file://") {
            url::Url::parse(item)
                .ok()
                .and_then(|u| u.to_file_path().ok())
        } else if item.starts_with('/') && std::path::Path::new(item).exists() {
            Some(PathBuf::from(item))
        } else {
            None
        };

        if let Some(local_path) = local_path_opt {
            let ext_lower = local_path
                .extension()
                .and_then(|e| e.to_str())
                .map(|s| s.to_ascii_lowercase())
                .unwrap_or_default();
            if ext_lower == "crx" || ext_lower == "xpi" {
                Self::install_dropped_extension_path(&local_path);
                return;
            }
            if ext_lower == "torrent" {
                let (mgr, dl_dir) = {
                    let guard = lock_session();
                    match guard.as_ref() {
                        Some(s) => (
                            s.downloads.clone(),
                            PathBuf::from(&s.config.general.download_dir),
                        ),
                        None => return,
                    }
                };
                let _ = mgr.start_magnet_or_torrent(&local_path.to_string_lossy(), &dl_dir);
                Self::navigate_to("panda://downloads");
                return;
            }
            if let Ok(file_uri) = url::Url::from_file_path(&local_path) {
                Self::navigate_to(file_uri.as_str());
                return;
            }
        }

        let clean_path = item.split(['?', '#']).next().unwrap_or(item);
        let is_store_url = url::Url::parse(item)
            .ok()
            .filter(|u| u.scheme() == "https")
            .and_then(|u| u.host_str().map(|h| h.to_ascii_lowercase()))
            .map(|h| {
                h == "addons.mozilla.org"
                    || h == "chromewebstore.google.com"
                    || h == "chrome.google.com"
            })
            .unwrap_or(false);
        if clean_path.ends_with(".torrent") {
            let encoded: String = url::form_urlencoded::byte_serialize(item.as_bytes()).collect();
            Self::navigate_to(&Self::trusted_action_url(&format!(
                "panda://action/download-start?url={}",
                encoded
            )));
        } else if clean_path.ends_with(".crx") || clean_path.ends_with(".xpi") || is_store_url {
            let encoded: String = url::form_urlencoded::byte_serialize(item.as_bytes()).collect();
            Self::navigate_to(&Self::trusted_action_url(&format!(
                "panda://action/install-store?url={}",
                encoded
            )));
        } else {
            Self::navigate_to(item);
        }
    }

    unsafe extern "C" fn on_drag_data_received(
        _w: *mut c_void,
        drag_ctx: *mut c_void,
        _x: c_int,
        _y: c_int,
        selection_data: *mut c_void,
        _info: c_uint,
        time: u32,
        _user_data: *mut c_void,
    ) {
        let gtk = {
            let guard = lock_session();
            match guard.as_ref() {
                Some(s) => s.gtk,
                None => return,
            }
        };

        let mut items: Vec<String> = Vec::new();
        let uris_ptr = (gtk.gtk_selection_data_get_uris)(selection_data);
        if !uris_ptr.is_null() {
            let mut cur = uris_ptr;
            while !(*cur).is_null() {
                let s = CStr::from_ptr(*cur).to_string_lossy().to_string();
                if !s.trim().is_empty() {
                    items.push(s);
                }
                cur = cur.add(1);
            }
            (gtk.g_strfreev)(uris_ptr);
        } else {
            let text_ptr = (gtk.gtk_selection_data_get_text)(selection_data);
            if !text_ptr.is_null() {
                let s = CStr::from_ptr(text_ptr).to_string_lossy().to_string();
                (gtk.g_free)(text_ptr as *mut c_void);
                for line in s.lines() {
                    let trimmed = line.trim();
                    if !trimmed.is_empty() {
                        items.push(trimmed.to_string());
                    }
                }
            }
        }

        let success = if !items.is_empty() { 1 } else { 0 };
        (gtk.gtk_drag_finish)(drag_ctx, success, 0, time);

        if let Some(first) = items.into_iter().next() {
            Self::handle_dropped_item(&first);
        }
    }

    fn focus_url_entry() {
        Self::set_top_chrome_revealed(true);
        let entry = Self::shell_handles().entry;
        if entry.is_null() {
            return;
        }
        let gtk = {
            let guard = lock_session();
            match guard.as_ref() {
                Some(s) => s.gtk,
                None => return,
            }
        };
        unsafe {
            (gtk.gtk_widget_grab_focus)(entry);
            (gtk.gtk_editable_select_region)(entry, 0, -1);
        }
    }

    fn toggle_fullscreen() {
        let win = Self::shell_handles().window;
        if win.is_null() {
            return;
        }
        let (gtk, now_fs) = {
            let mut guard = lock_session();
            let session = match guard.as_mut() {
                Some(s) => s,
                None => return,
            };
            session.is_fullscreen = !session.is_fullscreen;
            (session.gtk, session.is_fullscreen)
        };
        unsafe {
            if now_fs {
                (gtk.gtk_window_fullscreen)(win);
            } else {
                (gtk.gtk_window_unfullscreen)(win);
            }
        }
    }

    fn close_active_tab() {
        let idx_opt = {
            let guard = lock_session();
            guard.as_ref().map(|s| s.active_tab_idx)
        };
        if let Some(idx) = idx_opt {
            unsafe {
                Self::on_close_tab_clicked(ptr::null_mut(), idx as *mut c_void);
            }
        }
    }

    fn reopen_last_closed_tab() {
        let url_opt = {
            let mut guard = lock_session();
            guard.as_mut().and_then(|s| s.closed_tabs.pop())
        };
        if let Some(url) = url_opt {
            let (target_url, cfg) = {
                let mut guard = lock_session();
                let session = match guard.as_mut() {
                    Some(s) => s,
                    None => return,
                };
                session.tab_counter += 1;
                let id = format!("tab-{}", session.tab_counter);
                let space = session.active_space.clone();
                session
                    .tabs
                    .push(MustTab::new(id, Self::tab_title_for_url(&url), &url, space));
                session.active_tab_idx = session.tabs.len() - 1;
                (url, session.config.clone())
            };
            Self::apply_theme_css(&cfg, &target_url);
            Self::rebuild_tabs_ui();
            Self::load_url_into_active_viewport(&target_url, None);
        }
    }

    fn switch_tab_by_offset(delta: isize) {
        let next_idx_opt = {
            let guard = lock_session();
            guard.as_ref().and_then(|s| {
                let space_tabs: Vec<usize> = s
                    .tabs
                    .iter()
                    .enumerate()
                    .filter(|(_, t)| t.space_id == s.active_space)
                    .map(|(i, _)| i)
                    .collect();
                if space_tabs.is_empty() {
                    return None;
                }
                let pos = space_tabs
                    .iter()
                    .position(|&i| i == s.active_tab_idx)
                    .unwrap_or(0) as isize;
                let n = space_tabs.len() as isize;
                let next_pos = ((pos + delta).rem_euclid(n)) as usize;
                Some(space_tabs[next_pos])
            })
        };
        if let Some(idx) = next_idx_opt {
            unsafe {
                Self::on_select_tab_clicked(ptr::null_mut(), idx as *mut c_void);
            }
        }
    }

    fn switch_tab_by_number(num_1_to_9: usize) {
        let target_idx_opt = {
            let guard = lock_session();
            guard.as_ref().and_then(|s| {
                let space_tabs: Vec<usize> = s
                    .tabs
                    .iter()
                    .enumerate()
                    .filter(|(_, t)| t.space_id == s.active_space)
                    .map(|(i, _)| i)
                    .collect();
                if space_tabs.is_empty() {
                    return None;
                }
                if num_1_to_9 >= 9 {
                    space_tabs.last().copied()
                } else {
                    space_tabs.get(num_1_to_9.saturating_sub(1)).copied()
                }
            })
        };
        if let Some(idx) = target_idx_opt {
            unsafe {
                Self::on_select_tab_clicked(ptr::null_mut(), idx as *mut c_void);
            }
        }
    }

    fn toggle_sidebar_shortcut() {
        let cur = SIDEBAR_MODE.load(Ordering::SeqCst);
        let next = if cur == SidebarMode::Pinned as u8 {
            SidebarMode::Hidden as u8
        } else {
            SidebarMode::Pinned as u8
        };
        SIDEBAR_MODE.store(next, Ordering::SeqCst);
        Self::sync_sidebar_mode_ui();
    }

    unsafe extern "C" fn on_window_key_press(
        _w: *mut c_void,
        event: *mut c_void,
        _user_data: *mut c_void,
    ) -> c_int {
        if event.is_null() {
            return 0;
        }
        let ev = &*(event as *const GdkEventKeyHeader);
        let mods = ev.state & 0x0D;
        let ctrl = (mods & 0x04) != 0;
        let shift = (mods & 0x01) != 0;
        let alt = (mods & 0x08) != 0;
        let kv = ev.keyval;

        if !ctrl && !alt && kv == 0xffc6 {
            // F9 -> Reader Mode
            Self::on_reader_mode_clicked(ptr::null_mut(), ptr::null_mut());
            return 1;
        }
        if ctrl && alt && (kv == 0x72 || kv == 0x52) {
            // Ctrl+Alt+R -> Reader Mode
            Self::on_reader_mode_clicked(ptr::null_mut(), ptr::null_mut());
            return 1;
        }
        if !ctrl && !alt && kv == 0xffc8 {
            // F11
            Self::toggle_fullscreen();
            return 1;
        }
        if !ctrl && !alt && kv == 0xffc2 {
            // F5
            Self::on_reload_clicked(ptr::null_mut(), ptr::null_mut());
            return 1;
        }
        if !ctrl && !alt && kv == 0xffc3 {
            // F6
            Self::focus_url_entry();
            return 1;
        }
        if alt && !ctrl && !shift {
            match kv {
                0x64 | 0x44 => {
                    // Alt+D
                    Self::focus_url_entry();
                    return 1;
                }
                0xff51 => {
                    // Alt+Left
                    Self::on_back_clicked(ptr::null_mut(), ptr::null_mut());
                    return 1;
                }
                0xff53 => {
                    // Alt+Right
                    Self::on_forward_clicked(ptr::null_mut(), ptr::null_mut());
                    return 1;
                }
                0x70 | 0x50 => {
                    // Alt+P -> Picture-in-Picture
                    Self::trigger_pip();
                    return 1;
                }
                _ => {}
            }
        }
        if ctrl && !alt {
            match kv {
                0x74 | 0x54 => {
                    if shift {
                        Self::reopen_last_closed_tab();
                    } else {
                        Self::on_new_tab_clicked(ptr::null_mut(), ptr::null_mut());
                    }
                    return 1;
                }
                0x77 | 0x57 => {
                    if shift {
                        Self::on_window_destroy(ptr::null_mut(), ptr::null_mut());
                    } else {
                        Self::close_active_tab();
                    }
                    return 1;
                }
                0x6c | 0x4c => {
                    Self::focus_url_entry();
                    return 1;
                }
                0x72 | 0x52 => {
                    Self::on_reload_clicked(ptr::null_mut(), ptr::null_mut());
                    return 1;
                }
                0x64 | 0x44 => {
                    Self::on_bookmark_current_page_clicked(ptr::null_mut(), ptr::null_mut());
                    return 1;
                }
                0x6a | 0x4a => {
                    Self::navigate_to("panda://downloads");
                    return 1;
                }
                0x68 | 0x48 => {
                    Self::navigate_to("panda://newtab");
                    return 1;
                }
                0x2c => {
                    Self::navigate_to("panda://settings");
                    return 1;
                }
                0x6e | 0x4e => {
                    if shift {
                        Self::on_create_temp_profile_clicked(ptr::null_mut(), ptr::null_mut());
                    } else {
                        Self::on_menu_new_window_clicked(ptr::null_mut(), ptr::null_mut());
                    }
                    return 1;
                }
                0x70 | 0x50 => {
                    Self::on_menu_print_clicked(ptr::null_mut(), ptr::null_mut());
                    return 1;
                }
                0x66 | 0x46 => {
                    Self::on_menu_find_clicked(ptr::null_mut(), ptr::null_mut());
                    return 1;
                }
                0xffff if shift => {
                    Self::on_clear_browsing_data_clicked(ptr::null_mut(), ptr::null_mut());
                    return 1;
                }
                0x62 | 0x42 => {
                    Self::toggle_sidebar_shortcut();
                    return 1;
                }
                0x71 | 0x51 => {
                    Self::on_window_destroy(ptr::null_mut(), ptr::null_mut());
                    return 1;
                }
                0x2b | 0x3d | 0xffab => {
                    Self::on_zoom_in_clicked(ptr::null_mut(), ptr::null_mut());
                    return 1;
                }
                0x2d | 0x5f | 0xffad => {
                    Self::on_zoom_out_clicked(ptr::null_mut(), ptr::null_mut());
                    return 1;
                }
                0x30 | 0xffb0 => {
                    Self::navigate_to(&Self::trusted_action_url(
                        "panda://action/set?key=appearance.page_zoom_percent&val=100",
                    ));
                    return 1;
                }
                0x31..=0x39 => {
                    Self::switch_tab_by_number((kv - 0x30) as usize);
                    return 1;
                }
                0xff09 | 0xfe20 | 0xff55 | 0xff56 => {
                    let prev = shift || kv == 0xfe20 || kv == 0xff55;
                    Self::switch_tab_by_offset(if prev { -1 } else { 1 });
                    return 1;
                }
                _ => {}
            }
        }
        0
    }

    unsafe fn setup_mpris2(gio_opt: Option<GioSymbols>) {
        let gio = match gio_opt {
            Some(g) => g,
            None => return,
        };
        let bus_name = b"org.mpris.MediaPlayer2.ilpanda\0";
        (gio.g_bus_own_name)(
            2, // G_BUS_TYPE_SESSION
            bus_name.as_ptr() as *const c_char,
            0, // G_BUS_NAME_OWNER_FLAGS_NONE
            Self::on_mpris_bus_acquired as *const c_void,
            ptr::null(),
            ptr::null(),
            ptr::null_mut(),
            ptr::null(),
        );
    }

    unsafe extern "C" fn on_mpris_bus_acquired(
        connection: *mut c_void,
        _name: *const c_char,
        _user_data: *mut c_void,
    ) {
        static MPRIS_VTABLE: GDBusInterfaceVTable = GDBusInterfaceVTable {
            method_call: Some(GuiRunner::on_mpris_method_call),
            get_property: Some(GuiRunner::on_mpris_get_property),
            set_property: ptr::null(),
            padding: [ptr::null(); 8],
        };
        let gio = {
            let guard = lock_session();
            match guard.as_ref().and_then(|s| s.gio) {
                Some(g) => g,
                None => return,
            }
        };
        let xml = b"<node>\
<interface name='org.mpris.MediaPlayer2'>\
<method name='Raise'/>\
<method name='Quit'/>\
<property name='CanQuit' type='b' access='read'/>\
<property name='CanRaise' type='b' access='read'/>\
<property name='HasTrackList' type='b' access='read'/>\
<property name='Identity' type='s' access='read'/>\
<property name='DesktopEntry' type='s' access='read'/>\
<property name='SupportedUriSchemes' type='as' access='read'/>\
<property name='SupportedMimeTypes' type='as' access='read'/>\
</interface>\
<interface name='org.mpris.MediaPlayer2.Player'>\
<method name='Next'/>\
<method name='Previous'/>\
<method name='Pause'/>\
<method name='PlayPause'/>\
<method name='Stop'/>\
<method name='Play'/>\
<property name='PlaybackStatus' type='s' access='read'/>\
<property name='Metadata' type='a{sv}' access='read'/>\
<property name='CanGoNext' type='b' access='read'/>\
<property name='CanGoPrevious' type='b' access='read'/>\
<property name='CanPlay' type='b' access='read'/>\
<property name='CanPause' type='b' access='read'/>\
<property name='CanControl' type='b' access='read'/>\
</interface>\
</node>\0";

        let node =
            (gio.g_dbus_node_info_new_for_xml)(xml.as_ptr() as *const c_char, ptr::null_mut());
        if node.is_null() {
            return;
        }
        let header = &*(node as *const GDBusNodeInfoHeader);
        if header.interfaces.is_null() {
            if let Some(unref) = gio.g_dbus_node_info_unref {
                unref(node);
            }
            return;
        }
        let obj_path = b"/org/mpris/MediaPlayer2\0".as_ptr() as *const c_char;
        let mut idx = 0usize;
        loop {
            let iface = *header.interfaces.add(idx);
            if iface.is_null() {
                break;
            }
            (gio.g_dbus_connection_register_object)(
                connection,
                obj_path,
                iface,
                &MPRIS_VTABLE as *const GDBusInterfaceVTable,
                ptr::null_mut(),
                ptr::null(),
                ptr::null_mut(),
            );
            idx += 1;
        }
        if let Some(unref) = gio.g_dbus_node_info_unref {
            unref(node);
        }
    }

    unsafe extern "C" fn on_mpris_method_call(
        _connection: *mut c_void,
        _sender: *const c_char,
        _object_path: *const c_char,
        _interface_name: *const c_char,
        method_name: *const c_char,
        _parameters: *mut c_void,
        invocation: *mut c_void,
        _user_data: *mut c_void,
    ) {
        let method = if method_name.is_null() {
            ""
        } else {
            CStr::from_ptr(method_name).to_str().unwrap_or("")
        };
        match method {
            "PlayPause" | "Play" | "Pause" | "Next" | "Previous" | "Stop" => {
                Self::run_javascript_on_webview(&format!(
                    "window.__mustMediaControl && window.__mustMediaControl('{}');",
                    method
                ));
            }
            "Quit" => {
                Self::on_window_destroy(ptr::null_mut(), ptr::null_mut());
            }
            _ => {}
        }
        let gio = {
            let guard = lock_session();
            guard.as_ref().and_then(|s| s.gio)
        };
        if let Some(g) = gio {
            (g.g_dbus_method_invocation_return_value)(invocation, ptr::null_mut());
        }
    }

    unsafe extern "C" fn on_mpris_get_property(
        _connection: *mut c_void,
        _sender: *const c_char,
        _object_path: *const c_char,
        _interface_name: *const c_char,
        property_name: *const c_char,
        _error: *mut *mut c_void,
        _user_data: *mut c_void,
    ) -> *mut c_void {
        let gio = {
            let guard = lock_session();
            match guard.as_ref().and_then(|s| s.gio) {
                Some(g) => g,
                None => return ptr::null_mut(),
            }
        };
        let prop = if property_name.is_null() {
            ""
        } else {
            CStr::from_ptr(property_name).to_str().unwrap_or("")
        };
        match prop {
            "Identity" => {
                (gio.g_variant_new_string)(b"IlPanda Browser\0".as_ptr() as *const c_char)
            }
            "DesktopEntry" => (gio.g_variant_new_string)(b"ilpanda\0".as_ptr() as *const c_char),
            "PlaybackStatus" => (gio.g_variant_new_string)(b"Playing\0".as_ptr() as *const c_char),
            "CanControl" | "CanPlay" | "CanPause" | "CanGoNext" | "CanGoPrevious" => {
                (gio.g_variant_new_boolean)(1)
            }
            "CanQuit" | "CanRaise" | "HasTrackList" => (gio.g_variant_new_boolean)(0),
            "Metadata" => (gio.g_variant_new_parsed)(b"@a{sv} {}\0".as_ptr() as *const c_char),
            "SupportedUriSchemes" | "SupportedMimeTypes" => {
                (gio.g_variant_new_parsed)(b"@as []\0".as_ptr() as *const c_char)
            }
            _ => ptr::null_mut(),
        }
    }

    #[allow(dead_code)]
    unsafe extern "C" fn on_kofi_clicked(_w: *mut c_void, _d: *mut c_void) {
        Self::popdown_menu();
        Self::navigate_to(KOFI_URL);
    }

    unsafe extern "C" fn on_quit_clicked(w: *mut c_void, d: *mut c_void) {
        Self::popdown_menu();
        Self::on_window_destroy(w, d);
    }

    unsafe extern "C" fn on_window_destroy(_w: *mut c_void, _d: *mut c_void) {
        let handles = Self::shell_handles();
        let (should_clear, wk_opt, gtk_opt, drpc_opt) = {
            let mut guard = lock_session();
            if let Some(session) = guard.as_mut() {
                session.ctx_guards.clear();
                let clear = session.config.privacy.clear_on_exit || session.is_private;
                if clear {
                    if let Some(prof) = session.workspace.active_profile_mut() {
                        prof.visited_sites.clear();
                    }
                }
                if !session.is_private {
                    let _ = session.workspace.save_to_file(&session.workspace_path);
                }
                (
                    clear,
                    session.webkit.clone(),
                    Some(session.gtk),
                    Some(session.discord_rpc.clone()),
                )
            } else {
                (false, None, None, None)
            }
        };
        if let Some(drpc) = drpc_opt {
            drpc.disconnect();
        }
        // M-28: Run blocking clear_context_site_data strictly with SESSION unlocked
        if should_clear {
            if let Some(webkit) = wk_opt {
                if let Some(ctx) = handles.current_context.or_else(|| webkit.default_context()) {
                    webkit.clear_context_site_data(ctx);
                }
            }
            MustMemoryManager::compact_host_heap();
        }
        if let Some(gtk) = gtk_opt {
            (gtk.gtk_main_quit)();
        }
    }
}
