//! Transitory WebKit2GTK Dynamic FFI Bindings (`must-sys::webkit`)
//!
//! By architectural rule **R4** and **R7**, WebKit2GTK is strictly a transitory
//! rendering backend and all dynamic `dlopen`/`dlsym` symbol bindings reside here
//! behind safe, opaque wrapper types.

use std::ffi::{c_char, c_double, c_int, c_uint, c_void, CStr, CString};
use std::path::Path;
use std::ptr;

#[derive(Clone, Copy)]
struct WebKitFnTable {
    web_view_new_with_user_content_manager: unsafe extern "C" fn(*mut c_void) -> *mut c_void,
    web_view_load_uri: unsafe extern "C" fn(*mut c_void, *const c_char),
    web_view_load_html: unsafe extern "C" fn(*mut c_void, *const c_char, *const c_char),
    web_view_go_back: unsafe extern "C" fn(*mut c_void),
    web_view_go_forward: unsafe extern "C" fn(*mut c_void),
    web_view_reload: unsafe extern "C" fn(*mut c_void),
    web_view_get_uri: unsafe extern "C" fn(*mut c_void) -> *const c_char,
    web_view_set_zoom_level: unsafe extern "C" fn(*mut c_void, c_double),
    web_view_get_settings: unsafe extern "C" fn(*mut c_void) -> *mut c_void,
    web_view_get_user_content_manager: unsafe extern "C" fn(*mut c_void) -> *mut c_void,
    settings_set_enable_page_cache: unsafe extern "C" fn(*mut c_void, c_int),
    settings_set_enable_smooth_scrolling: unsafe extern "C" fn(*mut c_void, c_int),
    settings_set_enable_dns_prefetching: unsafe extern "C" fn(*mut c_void, c_int),
    user_content_manager_new: unsafe extern "C" fn() -> *mut c_void,
    user_content_manager_remove_all_scripts: unsafe extern "C" fn(*mut c_void),
    user_content_manager_remove_all_style_sheets: unsafe extern "C" fn(*mut c_void),
    user_style_sheet_new: unsafe extern "C" fn(
        *const c_char,
        c_int,
        c_int,
        *const *const c_char,
        *const *const c_char,
    ) -> *mut c_void,
    user_content_manager_add_style_sheet: unsafe extern "C" fn(*mut c_void, *mut c_void),
    user_script_new: unsafe extern "C" fn(
        *const c_char,
        c_int,
        c_int,
        *const *const c_char,
        *const *const c_char,
    ) -> *mut c_void,
    user_content_manager_add_script: unsafe extern "C" fn(*mut c_void, *mut c_void),
    navigation_policy_decision_get_request: unsafe extern "C" fn(*mut c_void) -> *mut c_void,
    navigation_policy_decision_get_navigation_action:
        Option<unsafe extern "C" fn(*mut c_void) -> *mut c_void>,
    navigation_action_get_request: Option<unsafe extern "C" fn(*mut c_void) -> *mut c_void>,
    uri_request_get_uri: unsafe extern "C" fn(*mut c_void) -> *const c_char,
    policy_decision_ignore: unsafe extern "C" fn(*mut c_void),
    policy_decision_use: unsafe extern "C" fn(*mut c_void),
    web_context_get_default: Option<unsafe extern "C" fn() -> *mut c_void>,
    web_context_set_sandbox_enabled: Option<unsafe extern "C" fn(*mut c_void, c_int)>,
    web_context_get_sandbox_enabled: Option<unsafe extern "C" fn(*mut c_void) -> c_int>,
    web_context_set_process_model: Option<unsafe extern "C" fn(*mut c_void, c_int)>,
    web_context_set_cache_model: Option<unsafe extern "C" fn(*mut c_void, c_int)>,
    web_context_prefetch_dns: Option<unsafe extern "C" fn(*mut c_void, *const c_char)>,
    web_context_clear_cache: Option<unsafe extern "C" fn(*mut c_void)>,
    settings_set_user_agent: Option<unsafe extern "C" fn(*mut c_void, *const c_char)>,
    settings_set_hardware_acceleration_policy: Option<unsafe extern "C" fn(*mut c_void, c_int)>,
    settings_set_enable_hyperlink_auditing: Option<unsafe extern "C" fn(*mut c_void, c_int)>,
    settings_set_enable_accelerated_2d_canvas: Option<unsafe extern "C" fn(*mut c_void, c_int)>,
    settings_set_enable_offline_web_application_cache:
        Option<unsafe extern "C" fn(*mut c_void, c_int)>,
    settings_set_enable_back_forward_navigation_gestures:
        Option<unsafe extern "C" fn(*mut c_void, c_int)>,
    settings_set_enable_write_console_messages_to_stdout:
        Option<unsafe extern "C" fn(*mut c_void, c_int)>,
    settings_set_enable_webrtc: Option<unsafe extern "C" fn(*mut c_void, c_int)>,
    settings_set_enable_webgl: Option<unsafe extern "C" fn(*mut c_void, c_int)>,
    settings_set_enable_webaudio: Option<unsafe extern "C" fn(*mut c_void, c_int)>,
    settings_set_enable_media_stream: Option<unsafe extern "C" fn(*mut c_void, c_int)>,
    web_context_set_tls_errors_policy: Option<unsafe extern "C" fn(*mut c_void, c_int)>,
    website_data_manager_set_tls_errors_policy: Option<unsafe extern "C" fn(*mut c_void, c_int)>,
    web_view_can_go_back: Option<unsafe extern "C" fn(*mut c_void) -> c_int>,
    web_view_can_go_forward: Option<unsafe extern "C" fn(*mut c_void) -> c_int>,
    memory_pressure_settings_new: Option<unsafe extern "C" fn() -> *mut c_void>,
    memory_pressure_settings_set_memory_limit: Option<unsafe extern "C" fn(*mut c_void, c_uint)>,
    memory_pressure_settings_set_conservative_threshold:
        Option<unsafe extern "C" fn(*mut c_void, c_double)>,
    memory_pressure_settings_set_strict_threshold:
        Option<unsafe extern "C" fn(*mut c_void, c_double)>,
    memory_pressure_settings_set_poll_interval: Option<unsafe extern "C" fn(*mut c_void, c_double)>,
    memory_pressure_settings_free: Option<unsafe extern "C" fn(*mut c_void)>,
    website_data_manager_set_memory_pressure_settings: Option<unsafe extern "C" fn(*mut c_void)>,
    website_data_manager_new: Option<
        unsafe extern "C" fn(
            *const c_char,
            *const c_char,
            *const c_char,
            *const c_char,
            *const c_void,
        ) -> *mut c_void,
    >,
    web_context_new_with_website_data_manager:
        Option<unsafe extern "C" fn(*mut c_void) -> *mut c_void>,
    web_context_new_ephemeral: Option<unsafe extern "C" fn() -> *mut c_void>,
    web_view_new_with_context: Option<unsafe extern "C" fn(*mut c_void) -> *mut c_void>,
    web_view_run_javascript: Option<
        unsafe extern "C" fn(*mut c_void, *const c_char, *mut c_void, *mut c_void, *mut c_void),
    >,
    web_context_get_cookie_manager: Option<unsafe extern "C" fn(*mut c_void) -> *mut c_void>,
    cookie_manager_set_accept_policy: Option<unsafe extern "C" fn(*mut c_void, c_int)>,
    web_context_get_website_data_manager: Option<unsafe extern "C" fn(*mut c_void) -> *mut c_void>,
    website_data_manager_clear: Option<
        unsafe extern "C" fn(*mut c_void, c_uint, i64, *mut c_void, *mut c_void, *mut c_void),
    >,
    settings_set_enable_media: Option<unsafe extern "C" fn(*mut c_void, c_int)>,
    settings_set_enable_mediasource: Option<unsafe extern "C" fn(*mut c_void, c_int)>,
    settings_set_enable_media_capabilities: Option<unsafe extern "C" fn(*mut c_void, c_int)>,
    settings_set_enable_encrypted_media: Option<unsafe extern "C" fn(*mut c_void, c_int)>,
    permission_request_allow: Option<unsafe extern "C" fn(*mut c_void)>,
    permission_request_deny: Option<unsafe extern "C" fn(*mut c_void)>,
    response_policy_decision_get_response: Option<unsafe extern "C" fn(*mut c_void) -> *mut c_void>,
    uri_response_get_uri: Option<unsafe extern "C" fn(*mut c_void) -> *const c_char>,
    uri_response_get_mime_type: Option<unsafe extern "C" fn(*mut c_void) -> *const c_char>,
}

/// Safe handle to dynamically loaded WebKit2GTK runtime symbols.
#[derive(Clone, Copy)]
pub struct WebKitRuntime {
    fns: WebKitFnTable,
}

// SAFETY: Function pointers resolved from loaded shared objects are process-global and thread-safe to copy.
unsafe impl Send for WebKitRuntime {}
// SAFETY: Read-only table of process-global function pointers.
unsafe impl Sync for WebKitRuntime {}

/// Opaque handle to a `WebKitWebView` GTK widget.
#[derive(Clone, Copy, Debug)]
pub struct WebViewHandle {
    ptr: *mut c_void,
}

// SAFETY: GTK/WebKit widget pointers are only operated on the GTK main loop thread; opaque handle allows storage in session state.
unsafe impl Send for WebViewHandle {}
// SAFETY: Access is serialized by the GTK main loop and session mutex.
unsafe impl Sync for WebViewHandle {}

impl WebViewHandle {
    pub fn from_raw(ptr: *mut c_void) -> Option<Self> {
        if ptr.is_null() {
            None
        } else {
            Some(Self { ptr })
        }
    }

    pub fn as_raw(&self) -> *mut c_void {
        self.ptr
    }
}

/// Opaque handle to a `WebKitWebContext`.
#[derive(Clone, Copy, Debug)]
pub struct WebContextHandle {
    ptr: *mut c_void,
}

// SAFETY: WebContext pointer is managed on the GTK main loop / session mutex.
unsafe impl Send for WebContextHandle {}
// SAFETY: WebContext pointer is managed on the GTK main loop / session mutex.
unsafe impl Sync for WebContextHandle {}

impl WebContextHandle {
    pub fn from_raw(ptr: *mut c_void) -> Option<Self> {
        if ptr.is_null() {
            None
        } else {
            Some(Self { ptr })
        }
    }

    pub fn as_raw(&self) -> *mut c_void {
        self.ptr
    }
}

/// Opaque handle to a `WebKitPermissionRequest`.
#[derive(Clone, Copy)]
pub struct PermissionRequestHandle {
    ptr: *mut c_void,
}

impl PermissionRequestHandle {
    pub fn from_raw(ptr: *mut c_void) -> Option<Self> {
        if ptr.is_null() {
            None
        } else {
            Some(Self { ptr })
        }
    }
}

/// Opaque handle to a `WebKitPolicyDecision`.
#[derive(Clone, Copy, Debug)]
pub struct PolicyDecisionHandle {
    ptr: *mut c_void,
}

impl PolicyDecisionHandle {
    pub fn from_raw(ptr: *mut c_void) -> Option<Self> {
        if ptr.is_null() {
            None
        } else {
            Some(Self { ptr })
        }
    }
}

/// Observed runtime sandbox verification state for `WebKitWebContext`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebKitSandboxProbe {
    pub inside_flatpak: bool,
    pub bwrap_available: bool,
    pub sandbox_requested: bool,
    pub sandbox_confirmed: bool,
}

/// WebKit2GTK settings snapshot applied to a `WebViewHandle`.
#[derive(Debug, Clone)]
pub struct WebViewSettingsConfig {
    pub normalized_user_agent: Option<String>,
    pub zoom_percent: u16,
    pub force_software_compositing: bool,
    pub lockdown_mode: bool,
    pub block_webrtc: bool,
}

impl WebKitRuntime {
    /// Attempts to `dlopen` `libwebkit2gtk-4.1` (or `4.0`) on Unix and resolve all required symbols.
    pub fn load() -> Option<Self> {
        #[cfg(unix)]
        {
            let lib_names = [
                c"libwebkit2gtk-4.1.so.0",
                c"/usr/lib/libwebkit2gtk-4.1.so.0",
                c"/usr/lib64/libwebkit2gtk-4.1.so.0",
                c"/usr/lib/x86_64-linux-gnu/libwebkit2gtk-4.1.so.0",
                c"libwebkit2gtk-4.0.so.37",
            ];
            let mut handle: *mut c_void = ptr::null_mut();
            for name in &lib_names {
                // SAFETY: `name` is a static NUL-terminated C string; `RTLD_LAZY | RTLD_GLOBAL` is standard for GTK/WebKit.
                handle =
                    unsafe { libc::dlopen(name.as_ptr(), libc::RTLD_LAZY | libc::RTLD_GLOBAL) };
                if !handle.is_null() {
                    break;
                }
            }
            if handle.is_null() {
                return None;
            }

            let sym = |name: &CStr| -> *mut c_void {
                // SAFETY: `handle` is a valid non-null dlopen handle and `name` is NUL-terminated.
                unsafe { libc::dlsym(handle, name.as_ptr()) }
            };
            macro_rules! req_fn {
                ($name:expr, $ty:ty) => {{
                    let p = sym($name);
                    if p.is_null() {
                        return None;
                    }
                    // SAFETY: `p` was resolved from WebKit2GTK matching the exact C ABI signature `$ty`.
                    unsafe { std::mem::transmute::<*mut c_void, $ty>(p) }
                }};
            }
            macro_rules! opt_fn {
                ($name:expr, $ty:ty) => {{
                    let p = sym($name);
                    if p.is_null() {
                        None
                    } else {
                        // SAFETY: `p` was resolved from WebKit2GTK matching the exact C ABI signature `$ty`.
                        Some(unsafe { std::mem::transmute::<*mut c_void, $ty>(p) })
                    }
                }};
            }

            let fns = WebKitFnTable {
                web_view_new_with_user_content_manager: req_fn!(
                    c"webkit_web_view_new_with_user_content_manager",
                    unsafe extern "C" fn(*mut c_void) -> *mut c_void
                ),
                web_view_load_uri: req_fn!(
                    c"webkit_web_view_load_uri",
                    unsafe extern "C" fn(*mut c_void, *const c_char)
                ),
                web_view_load_html: req_fn!(
                    c"webkit_web_view_load_html",
                    unsafe extern "C" fn(*mut c_void, *const c_char, *const c_char)
                ),
                web_view_go_back: req_fn!(
                    c"webkit_web_view_go_back",
                    unsafe extern "C" fn(*mut c_void)
                ),
                web_view_go_forward: req_fn!(
                    c"webkit_web_view_go_forward",
                    unsafe extern "C" fn(*mut c_void)
                ),
                web_view_reload: req_fn!(
                    c"webkit_web_view_reload",
                    unsafe extern "C" fn(*mut c_void)
                ),
                web_view_get_uri: req_fn!(
                    c"webkit_web_view_get_uri",
                    unsafe extern "C" fn(*mut c_void) -> *const c_char
                ),
                web_view_set_zoom_level: req_fn!(
                    c"webkit_web_view_set_zoom_level",
                    unsafe extern "C" fn(*mut c_void, c_double)
                ),
                web_view_get_settings: req_fn!(
                    c"webkit_web_view_get_settings",
                    unsafe extern "C" fn(*mut c_void) -> *mut c_void
                ),
                web_view_get_user_content_manager: req_fn!(
                    c"webkit_web_view_get_user_content_manager",
                    unsafe extern "C" fn(*mut c_void) -> *mut c_void
                ),
                settings_set_enable_page_cache: req_fn!(
                    c"webkit_settings_set_enable_page_cache",
                    unsafe extern "C" fn(*mut c_void, c_int)
                ),
                settings_set_enable_smooth_scrolling: req_fn!(
                    c"webkit_settings_set_enable_smooth_scrolling",
                    unsafe extern "C" fn(*mut c_void, c_int)
                ),
                settings_set_enable_dns_prefetching: req_fn!(
                    c"webkit_settings_set_enable_dns_prefetching",
                    unsafe extern "C" fn(*mut c_void, c_int)
                ),
                user_content_manager_new: req_fn!(
                    c"webkit_user_content_manager_new",
                    unsafe extern "C" fn() -> *mut c_void
                ),
                user_content_manager_remove_all_scripts: req_fn!(
                    c"webkit_user_content_manager_remove_all_scripts",
                    unsafe extern "C" fn(*mut c_void)
                ),
                user_content_manager_remove_all_style_sheets: req_fn!(
                    c"webkit_user_content_manager_remove_all_style_sheets",
                    unsafe extern "C" fn(*mut c_void)
                ),
                user_style_sheet_new: req_fn!(
                    c"webkit_user_style_sheet_new",
                    unsafe extern "C" fn(
                        *const c_char,
                        c_int,
                        c_int,
                        *const *const c_char,
                        *const *const c_char,
                    ) -> *mut c_void
                ),
                user_content_manager_add_style_sheet: req_fn!(
                    c"webkit_user_content_manager_add_style_sheet",
                    unsafe extern "C" fn(*mut c_void, *mut c_void)
                ),
                user_script_new: req_fn!(
                    c"webkit_user_script_new",
                    unsafe extern "C" fn(
                        *const c_char,
                        c_int,
                        c_int,
                        *const *const c_char,
                        *const *const c_char,
                    ) -> *mut c_void
                ),
                user_content_manager_add_script: req_fn!(
                    c"webkit_user_content_manager_add_script",
                    unsafe extern "C" fn(*mut c_void, *mut c_void)
                ),
                navigation_policy_decision_get_request: req_fn!(
                    c"webkit_navigation_policy_decision_get_request",
                    unsafe extern "C" fn(*mut c_void) -> *mut c_void
                ),
                navigation_policy_decision_get_navigation_action: opt_fn!(
                    c"webkit_navigation_policy_decision_get_navigation_action",
                    unsafe extern "C" fn(*mut c_void) -> *mut c_void
                ),
                navigation_action_get_request: opt_fn!(
                    c"webkit_navigation_action_get_request",
                    unsafe extern "C" fn(*mut c_void) -> *mut c_void
                ),
                uri_request_get_uri: req_fn!(
                    c"webkit_uri_request_get_uri",
                    unsafe extern "C" fn(*mut c_void) -> *const c_char
                ),
                policy_decision_ignore: req_fn!(
                    c"webkit_policy_decision_ignore",
                    unsafe extern "C" fn(*mut c_void)
                ),
                policy_decision_use: req_fn!(
                    c"webkit_policy_decision_use",
                    unsafe extern "C" fn(*mut c_void)
                ),
                web_context_get_default: opt_fn!(
                    c"webkit_web_context_get_default",
                    unsafe extern "C" fn() -> *mut c_void
                ),
                web_context_set_sandbox_enabled: opt_fn!(
                    c"webkit_web_context_set_sandbox_enabled",
                    unsafe extern "C" fn(*mut c_void, c_int)
                ),
                web_context_get_sandbox_enabled: opt_fn!(
                    c"webkit_web_context_get_sandbox_enabled",
                    unsafe extern "C" fn(*mut c_void) -> c_int
                ),
                web_context_set_process_model: opt_fn!(
                    c"webkit_web_context_set_process_model",
                    unsafe extern "C" fn(*mut c_void, c_int)
                ),
                web_context_set_cache_model: opt_fn!(
                    c"webkit_web_context_set_cache_model",
                    unsafe extern "C" fn(*mut c_void, c_int)
                ),
                web_context_prefetch_dns: opt_fn!(
                    c"webkit_web_context_prefetch_dns",
                    unsafe extern "C" fn(*mut c_void, *const c_char)
                ),
                web_context_clear_cache: opt_fn!(
                    c"webkit_web_context_clear_cache",
                    unsafe extern "C" fn(*mut c_void)
                ),
                settings_set_user_agent: opt_fn!(
                    c"webkit_settings_set_user_agent",
                    unsafe extern "C" fn(*mut c_void, *const c_char)
                ),
                settings_set_hardware_acceleration_policy: opt_fn!(
                    c"webkit_settings_set_hardware_acceleration_policy",
                    unsafe extern "C" fn(*mut c_void, c_int)
                ),
                settings_set_enable_hyperlink_auditing: opt_fn!(
                    c"webkit_settings_set_enable_hyperlink_auditing",
                    unsafe extern "C" fn(*mut c_void, c_int)
                ),
                settings_set_enable_accelerated_2d_canvas: opt_fn!(
                    c"webkit_settings_set_enable_accelerated_2d_canvas",
                    unsafe extern "C" fn(*mut c_void, c_int)
                ),
                settings_set_enable_offline_web_application_cache: opt_fn!(
                    c"webkit_settings_set_enable_offline_web_application_cache",
                    unsafe extern "C" fn(*mut c_void, c_int)
                ),
                settings_set_enable_back_forward_navigation_gestures: opt_fn!(
                    c"webkit_settings_set_enable_back_forward_navigation_gestures",
                    unsafe extern "C" fn(*mut c_void, c_int)
                ),
                settings_set_enable_write_console_messages_to_stdout: opt_fn!(
                    c"webkit_settings_set_enable_write_console_messages_to_stdout",
                    unsafe extern "C" fn(*mut c_void, c_int)
                ),
                settings_set_enable_webrtc: opt_fn!(
                    c"webkit_settings_set_enable_webrtc",
                    unsafe extern "C" fn(*mut c_void, c_int)
                ),
                settings_set_enable_webgl: opt_fn!(
                    c"webkit_settings_set_enable_webgl",
                    unsafe extern "C" fn(*mut c_void, c_int)
                ),
                settings_set_enable_webaudio: opt_fn!(
                    c"webkit_settings_set_enable_webaudio",
                    unsafe extern "C" fn(*mut c_void, c_int)
                ),
                settings_set_enable_media_stream: opt_fn!(
                    c"webkit_settings_set_enable_media_stream",
                    unsafe extern "C" fn(*mut c_void, c_int)
                ),
                web_context_set_tls_errors_policy: opt_fn!(
                    c"webkit_web_context_set_tls_errors_policy",
                    unsafe extern "C" fn(*mut c_void, c_int)
                ),
                website_data_manager_set_tls_errors_policy: opt_fn!(
                    c"webkit_website_data_manager_set_tls_errors_policy",
                    unsafe extern "C" fn(*mut c_void, c_int)
                ),
                web_view_can_go_back: opt_fn!(
                    c"webkit_web_view_can_go_back",
                    unsafe extern "C" fn(*mut c_void) -> c_int
                ),
                web_view_can_go_forward: opt_fn!(
                    c"webkit_web_view_can_go_forward",
                    unsafe extern "C" fn(*mut c_void) -> c_int
                ),
                memory_pressure_settings_new: opt_fn!(
                    c"webkit_memory_pressure_settings_new",
                    unsafe extern "C" fn() -> *mut c_void
                ),
                memory_pressure_settings_set_memory_limit: opt_fn!(
                    c"webkit_memory_pressure_settings_set_memory_limit",
                    unsafe extern "C" fn(*mut c_void, c_uint)
                ),
                memory_pressure_settings_set_conservative_threshold: opt_fn!(
                    c"webkit_memory_pressure_settings_set_conservative_threshold",
                    unsafe extern "C" fn(*mut c_void, c_double)
                ),
                memory_pressure_settings_set_strict_threshold: opt_fn!(
                    c"webkit_memory_pressure_settings_set_strict_threshold",
                    unsafe extern "C" fn(*mut c_void, c_double)
                ),
                memory_pressure_settings_set_poll_interval: opt_fn!(
                    c"webkit_memory_pressure_settings_set_poll_interval",
                    unsafe extern "C" fn(*mut c_void, c_double)
                ),
                memory_pressure_settings_free: opt_fn!(
                    c"webkit_memory_pressure_settings_free",
                    unsafe extern "C" fn(*mut c_void)
                ),
                website_data_manager_set_memory_pressure_settings: opt_fn!(
                    c"webkit_website_data_manager_set_memory_pressure_settings",
                    unsafe extern "C" fn(*mut c_void)
                ),
                website_data_manager_new: opt_fn!(
                    c"webkit_website_data_manager_new",
                    unsafe extern "C" fn(
                        *const c_char,
                        *const c_char,
                        *const c_char,
                        *const c_char,
                        *const c_void,
                    ) -> *mut c_void
                ),
                web_context_new_with_website_data_manager: opt_fn!(
                    c"webkit_web_context_new_with_website_data_manager",
                    unsafe extern "C" fn(*mut c_void) -> *mut c_void
                ),
                web_context_new_ephemeral: opt_fn!(
                    c"webkit_web_context_new_ephemeral",
                    unsafe extern "C" fn() -> *mut c_void
                ),
                web_view_new_with_context: opt_fn!(
                    c"webkit_web_view_new_with_context",
                    unsafe extern "C" fn(*mut c_void) -> *mut c_void
                ),
                web_view_run_javascript: opt_fn!(
                    c"webkit_web_view_run_javascript",
                    unsafe extern "C" fn(
                        *mut c_void,
                        *const c_char,
                        *mut c_void,
                        *mut c_void,
                        *mut c_void,
                    )
                ),
                web_context_get_cookie_manager: opt_fn!(
                    c"webkit_web_context_get_cookie_manager",
                    unsafe extern "C" fn(*mut c_void) -> *mut c_void
                ),
                cookie_manager_set_accept_policy: opt_fn!(
                    c"webkit_cookie_manager_set_accept_policy",
                    unsafe extern "C" fn(*mut c_void, c_int)
                ),
                web_context_get_website_data_manager: opt_fn!(
                    c"webkit_web_context_get_website_data_manager",
                    unsafe extern "C" fn(*mut c_void) -> *mut c_void
                ),
                website_data_manager_clear: opt_fn!(
                    c"webkit_website_data_manager_clear",
                    unsafe extern "C" fn(
                        *mut c_void,
                        c_uint,
                        i64,
                        *mut c_void,
                        *mut c_void,
                        *mut c_void,
                    )
                ),
                settings_set_enable_media: opt_fn!(
                    c"webkit_settings_set_enable_media",
                    unsafe extern "C" fn(*mut c_void, c_int)
                ),
                settings_set_enable_mediasource: opt_fn!(
                    c"webkit_settings_set_enable_mediasource",
                    unsafe extern "C" fn(*mut c_void, c_int)
                ),
                settings_set_enable_media_capabilities: opt_fn!(
                    c"webkit_settings_set_enable_media_capabilities",
                    unsafe extern "C" fn(*mut c_void, c_int)
                ),
                settings_set_enable_encrypted_media: opt_fn!(
                    c"webkit_settings_set_enable_encrypted_media",
                    unsafe extern "C" fn(*mut c_void, c_int)
                ),
                permission_request_allow: opt_fn!(
                    c"webkit_permission_request_allow",
                    unsafe extern "C" fn(*mut c_void)
                ),
                permission_request_deny: opt_fn!(
                    c"webkit_permission_request_deny",
                    unsafe extern "C" fn(*mut c_void)
                ),
                response_policy_decision_get_response: opt_fn!(
                    c"webkit_response_policy_decision_get_response",
                    unsafe extern "C" fn(*mut c_void) -> *mut c_void
                ),
                uri_response_get_uri: opt_fn!(
                    c"webkit_uri_response_get_uri",
                    unsafe extern "C" fn(*mut c_void) -> *const c_char
                ),
                uri_response_get_mime_type: opt_fn!(
                    c"webkit_uri_response_get_mime_type",
                    unsafe extern "C" fn(*mut c_void) -> *const c_char
                ),
            };
            Some(Self { fns })
        }
        #[cfg(not(unix))]
        {
            None
        }
    }

    /// Configures JavaScriptCore JIT hardening environment variables prior to WebProcess launch.
    pub fn apply_security_profile(&self, lockdown: bool) {
        if lockdown {
            std::env::set_var("JSC_useJIT", "0");
            std::env::set_var("JSC_useDFGJIT", "0");
            std::env::set_var("JSC_useFTLJIT", "0");
        } else {
            std::env::remove_var("JSC_useJIT");
            std::env::remove_var("JSC_useDFGJIT");
            std::env::remove_var("JSC_useFTLJIT");
        }
    }

    pub fn apply_memory_pressure_settings(&self, limit_mb: u32) {
        if let (
            Some(new_mps),
            Some(set_limit),
            Some(set_cons),
            Some(set_strict),
            Some(set_poll),
            Some(set_dm_mps),
        ) = (
            self.fns.memory_pressure_settings_new,
            self.fns.memory_pressure_settings_set_memory_limit,
            self.fns.memory_pressure_settings_set_conservative_threshold,
            self.fns.memory_pressure_settings_set_strict_threshold,
            self.fns.memory_pressure_settings_set_poll_interval,
            self.fns.website_data_manager_set_memory_pressure_settings,
        ) {
            // SAFETY: Allocates, configures, installs, and frees a `WebKitMemoryPressureSettings` struct.
            unsafe {
                let mps = new_mps();
                if !mps.is_null() {
                    set_limit(mps, limit_mb);
                    set_cons(mps, 0.25);
                    set_strict(mps, 0.45);
                    set_poll(mps, 2.0);
                    set_dm_mps(mps);
                    if let Some(free_fn) = self.fns.memory_pressure_settings_free {
                        free_fn(mps);
                    }
                }
            }
        }
    }

    pub fn default_context(&self) -> Option<WebContextHandle> {
        let get_ctx = self.fns.web_context_get_default?;
        // SAFETY: Queries process default `WebKitWebContext`.
        let ptr = unsafe { get_ctx() };
        WebContextHandle::from_raw(ptr)
    }

    pub fn create_ephemeral_context(&self) -> Option<WebContextHandle> {
        let f = self.fns.web_context_new_ephemeral?;
        // SAFETY: Creates a new ephemeral RAM-only `WebKitWebContext`.
        WebContextHandle::from_raw(unsafe { f() })
    }

    pub fn create_isolated_context(
        &self,
        data_dir: &Path,
        cache_dir: &Path,
    ) -> Option<WebContextHandle> {
        let dm_new = self.fns.website_data_manager_new?;
        let ctx_new = self.fns.web_context_new_with_website_data_manager?;
        let c_data = CString::new(data_dir.to_string_lossy().as_ref()).ok()?;
        let c_cache = CString::new(cache_dir.to_string_lossy().as_ref()).ok()?;
        // SAFETY: Passes NUL-terminated property names and directory paths terminated with NULL sentinel.
        let dm = unsafe {
            dm_new(
                c"base-data-directory".as_ptr(),
                c_data.as_ptr(),
                c"base-cache-directory".as_ptr(),
                c_cache.as_ptr(),
                ptr::null(),
            )
        };
        if dm.is_null() {
            return None;
        }
        // SAFETY: `dm` is a valid non-null `WebKitWebsiteDataManager`.
        if let Some(set_tls) = self.fns.website_data_manager_set_tls_errors_policy {
            unsafe { set_tls(dm, 1) };
        }
        // SAFETY: `dm` is a valid non-null `WebKitWebsiteDataManager`.
        WebContextHandle::from_raw(unsafe { ctx_new(dm) })
    }

    /// Configures a `WebKitWebContext` (process-per-site-instance, cache model, and verified sandbox).
    pub fn configure_context_and_verify_sandbox(
        &self,
        ctx: WebContextHandle,
        cache_model: i32,
        search_host: Option<&str>,
    ) -> WebKitSandboxProbe {
        let inside_flatpak = crate::sandbox::is_flatpak();
        let bwrap_available = crate::sandbox::probe_bwrap_available();
        let mut sandbox_requested = false;

        // SAFETY: `ctx.as_raw()` is a valid non-null `WebKitWebContext`.
        unsafe {
            if let Some(set_pm) = self.fns.web_context_set_process_model {
                set_pm(ctx.as_raw(), 1);
            }
            if let Some(set_cm) = self.fns.web_context_set_cache_model {
                set_cm(ctx.as_raw(), cache_model);
            }
            if let Some(set_tls) = self.fns.web_context_set_tls_errors_policy {
                set_tls(ctx.as_raw(), 1);
            }
            // Dual-stack IPv4/IPv6 & HTTP/1.1 + HTTP/2 + HTTP/3 ALPN/Alt-Svc via libsoup/GLib GIO
            if std::env::var_os("SOUP_FORCE_HTTP1").is_none() {
                std::env::set_var("WEBKIT_ENABLE_HTTP3", "1");
            }
            if !inside_flatpak {
                if let Some(set_sb) = self.fns.web_context_set_sandbox_enabled {
                    set_sb(ctx.as_raw(), 1);
                    sandbox_requested = true;
                }
            }
            if let (Some(prefetch), Some(host)) = (self.fns.web_context_prefetch_dns, search_host) {
                if let Ok(c_host) = CString::new(host) {
                    prefetch(ctx.as_raw(), c_host.as_ptr());
                }
            }
        }

        let sandbox_confirmed = if inside_flatpak {
            true
        } else if let Some(get_sb) = self.fns.web_context_get_sandbox_enabled {
            // SAFETY: `ctx.as_raw()` is a valid non-null `WebKitWebContext`.
            (unsafe { get_sb(ctx.as_raw()) }) != 0 && bwrap_available
        } else {
            false
        };

        WebKitSandboxProbe {
            inside_flatpak,
            bwrap_available,
            sandbox_requested,
            sandbox_confirmed,
        }
    }

    pub fn set_context_cache_model(&self, ctx: WebContextHandle, cache_model: i32) {
        if let Some(set_cm) = self.fns.web_context_set_cache_model {
            // SAFETY: `ctx.as_raw()` is a valid `WebKitWebContext`.
            unsafe { set_cm(ctx.as_raw(), cache_model) };
        }
    }

    pub fn prefetch_dns(&self, ctx: WebContextHandle, host: &str) {
        if let Some(prefetch) = self.fns.web_context_prefetch_dns {
            if let Ok(c_host) = CString::new(host) {
                // SAFETY: `ctx.as_raw()` and `c_host` are valid.
                unsafe { prefetch(ctx.as_raw(), c_host.as_ptr()) };
            }
        }
    }

    pub fn clear_context_cache(&self, ctx: WebContextHandle) {
        if let Some(clear_cache) = self.fns.web_context_clear_cache {
            // SAFETY: `ctx.as_raw()` is a valid `WebKitWebContext`.
            unsafe { clear_cache(ctx.as_raw()) };
        }
    }

    pub fn create_web_view_default(&self) -> Option<WebViewHandle> {
        // SAFETY: Creates a fresh UserContentManager and attaches a WebView to it.
        unsafe {
            let cm = (self.fns.user_content_manager_new)();
            if cm.is_null() {
                return None;
            }
            WebViewHandle::from_raw((self.fns.web_view_new_with_user_content_manager)(cm))
        }
    }

    pub fn create_web_view_with_context(&self, ctx: WebContextHandle) -> Option<WebViewHandle> {
        let f = self.fns.web_view_new_with_context?;
        // SAFETY: `ctx.as_raw()` is a valid `WebKitWebContext`.
        WebViewHandle::from_raw(unsafe { f(ctx.as_raw()) })
    }

    pub fn apply_view_settings(&self, view: WebViewHandle, cfg: &WebViewSettingsConfig) {
        // SAFETY: `view.as_raw()` is a valid `WebKitWebView`.
        unsafe {
            let settings = (self.fns.web_view_get_settings)(view.as_raw());
            if !settings.is_null() {
                (self.fns.settings_set_enable_page_cache)(settings, 0);
                (self.fns.settings_set_enable_dns_prefetching)(
                    settings,
                    if cfg.lockdown_mode { 0 } else { 1 },
                );
                (self.fns.settings_set_enable_smooth_scrolling)(settings, 1);
                if let Some(set_audit) = self.fns.settings_set_enable_hyperlink_auditing {
                    set_audit(settings, 0);
                }
                if let Some(set_rtc) = self.fns.settings_set_enable_webrtc {
                    set_rtc(
                        settings,
                        if cfg.block_webrtc || cfg.lockdown_mode {
                            0
                        } else {
                            1
                        },
                    );
                }
                if let Some(set_media) = self.fns.settings_set_enable_media {
                    set_media(settings, 1);
                }
                if let Some(set_mse) = self.fns.settings_set_enable_mediasource {
                    set_mse(settings, 1);
                }
                if let Some(set_mc) = self.fns.settings_set_enable_media_capabilities {
                    set_mc(settings, 1);
                }
                if let Some(set_eme) = self.fns.settings_set_enable_encrypted_media {
                    set_eme(settings, if cfg.lockdown_mode { 0 } else { 1 });
                }
                if cfg.lockdown_mode {
                    if let Some(set_gl) = self.fns.settings_set_enable_webgl {
                        set_gl(settings, 0);
                    }
                    if let Some(set_audio) = self.fns.settings_set_enable_webaudio {
                        set_audio(settings, 0);
                    }
                    if let Some(set_ms) = self.fns.settings_set_enable_media_stream {
                        set_ms(settings, 0);
                    }
                } else {
                    if let Some(set_gl) = self.fns.settings_set_enable_webgl {
                        set_gl(settings, 1);
                    }
                    if let Some(set_audio) = self.fns.settings_set_enable_webaudio {
                        set_audio(settings, 1);
                    }
                }
                if let (Some(set_ua), Some(ua)) = (
                    self.fns.settings_set_user_agent,
                    cfg.normalized_user_agent.as_deref(),
                ) {
                    if let Ok(c_ua) = CString::new(ua) {
                        set_ua(settings, c_ua.as_ptr());
                    }
                }
                if let Some(set_2d) = self.fns.settings_set_enable_accelerated_2d_canvas {
                    set_2d(settings, 0);
                }
                if let Some(set_appcache) =
                    self.fns.settings_set_enable_offline_web_application_cache
                {
                    set_appcache(settings, 0);
                }
                if let Some(set_gest) = self
                    .fns
                    .settings_set_enable_back_forward_navigation_gestures
                {
                    set_gest(settings, 0);
                }
                if let Some(set_con) = self
                    .fns
                    .settings_set_enable_write_console_messages_to_stdout
                {
                    set_con(settings, 0);
                }
                if let Some(set_hw) = self.fns.settings_set_hardware_acceleration_policy {
                    // 0 = ON_DEMAND (only allocates GL compositor when page uses video/WebGL, saving ~100MB on static/internal pages)
                    // 2 = NEVER when software compositing is explicitly forced
                    set_hw(settings, if cfg.force_software_compositing { 2 } else { 0 });
                }
            }
            (self.fns.web_view_set_zoom_level)(view.as_raw(), (cfg.zoom_percent as f64) / 100.0);
        }
    }

    pub fn set_zoom_percent(&self, view: WebViewHandle, zoom_percent: u16) {
        // SAFETY: `view.as_raw()` is a valid `WebKitWebView`.
        unsafe {
            (self.fns.web_view_set_zoom_level)(view.as_raw(), (zoom_percent as f64) / 100.0);
        }
    }

    pub fn disable_page_cache(&self, view: WebViewHandle) {
        // SAFETY: `view.as_raw()` is a valid `WebKitWebView`.
        unsafe {
            let settings = (self.fns.web_view_get_settings)(view.as_raw());
            if !settings.is_null() {
                (self.fns.settings_set_enable_page_cache)(settings, 0);
            }
        }
    }

    pub fn reset_content_injections(&self, view: WebViewHandle) -> bool {
        // SAFETY: `view.as_raw()` is a valid `WebKitWebView`.
        unsafe {
            let cm = (self.fns.web_view_get_user_content_manager)(view.as_raw());
            if cm.is_null() {
                return false;
            }
            (self.fns.user_content_manager_remove_all_style_sheets)(cm);
            (self.fns.user_content_manager_remove_all_scripts)(cm);
            true
        }
    }

    pub fn add_user_style_sheet(&self, view: WebViewHandle, css: &str) {
        let Ok(c_css) = CString::new(css) else {
            return;
        };
        // SAFETY: `view.as_raw()` is valid and `c_css` is NUL-terminated.
        unsafe {
            let cm = (self.fns.web_view_get_user_content_manager)(view.as_raw());
            if !cm.is_null() {
                let sheet =
                    (self.fns.user_style_sheet_new)(c_css.as_ptr(), 0, 0, ptr::null(), ptr::null());
                if !sheet.is_null() {
                    (self.fns.user_content_manager_add_style_sheet)(cm, sheet);
                }
            }
        }
    }

    pub fn add_user_script(
        &self,
        view: WebViewHandle,
        js: &str,
        all_frames: bool,
        at_document_end: bool,
    ) {
        let Ok(c_js) = CString::new(js) else {
            return;
        };
        let frames_mode = if all_frames { 0 } else { 1 };
        let inject_time = if at_document_end { 1 } else { 0 };
        // SAFETY: `view.as_raw()` is valid and `c_js` is NUL-terminated.
        unsafe {
            let cm = (self.fns.web_view_get_user_content_manager)(view.as_raw());
            if !cm.is_null() {
                let scr = (self.fns.user_script_new)(
                    c_js.as_ptr(),
                    frames_mode,
                    inject_time,
                    ptr::null(),
                    ptr::null(),
                );
                if !scr.is_null() {
                    (self.fns.user_content_manager_add_script)(cm, scr);
                }
            }
        }
    }

    pub fn load_uri(&self, view: WebViewHandle, uri: &str) {
        if let Ok(c_uri) = CString::new(uri) {
            // SAFETY: `view.as_raw()` is valid and `c_uri` is NUL-terminated.
            unsafe { (self.fns.web_view_load_uri)(view.as_raw(), c_uri.as_ptr()) };
        }
    }

    pub fn load_html(&self, view: WebViewHandle, html: &str, base_uri: Option<&str>) {
        if let Ok(c_html) = CString::new(html) {
            let c_base = base_uri.and_then(|b| CString::new(b).ok());
            let base_ptr = c_base.as_ref().map_or(ptr::null(), |s| s.as_ptr());
            // SAFETY: `view.as_raw()`, `c_html`, and `base_ptr` (or NULL) are valid.
            unsafe { (self.fns.web_view_load_html)(view.as_raw(), c_html.as_ptr(), base_ptr) };
        }
    }

    pub fn go_back(&self, view: WebViewHandle) {
        // SAFETY: `view.as_raw()` is a valid `WebKitWebView`.
        unsafe { (self.fns.web_view_go_back)(view.as_raw()) };
    }

    pub fn go_forward(&self, view: WebViewHandle) {
        // SAFETY: `view.as_raw()` is a valid `WebKitWebView`.
        unsafe { (self.fns.web_view_go_forward)(view.as_raw()) };
    }

    pub fn can_go_back(&self, view: WebViewHandle) -> bool {
        if let Some(f) = self.fns.web_view_can_go_back {
            // SAFETY: `view.as_raw()` is a valid `WebKitWebView`.
            unsafe { f(view.as_raw()) != 0 }
        } else {
            false
        }
    }

    pub fn can_go_forward(&self, view: WebViewHandle) -> bool {
        if let Some(f) = self.fns.web_view_can_go_forward {
            // SAFETY: `view.as_raw()` is a valid `WebKitWebView`.
            unsafe { f(view.as_raw()) != 0 }
        } else {
            false
        }
    }

    pub fn reload(&self, view: WebViewHandle) {
        // SAFETY: `view.as_raw()` is a valid `WebKitWebView`.
        unsafe { (self.fns.web_view_reload)(view.as_raw()) };
    }

    pub fn run_javascript(&self, view: WebViewHandle, js: &str) {
        if let (Some(run_js), Ok(c_js)) = (self.fns.web_view_run_javascript, CString::new(js)) {
            // SAFETY: `view.as_raw()` and `c_js` are valid; NULL cancellable/callback/user_data are allowed by WebKit2GTK.
            unsafe {
                run_js(
                    view.as_raw(),
                    c_js.as_ptr(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                );
            }
        }
    }

    pub fn current_uri(&self, view: WebViewHandle) -> Option<String> {
        // SAFETY: `view.as_raw()` is a valid `WebKitWebView`; returned pointer is owned by WebKit until next navigation.
        unsafe {
            let p = (self.fns.web_view_get_uri)(view.as_raw());
            if p.is_null() {
                None
            } else {
                Some(CStr::from_ptr(p).to_string_lossy().to_string())
            }
        }
    }

    pub fn decision_uri(&self, decision: PolicyDecisionHandle) -> Option<String> {
        // SAFETY: `decision.ptr` is a `WebKitNavigationPolicyDecision` inside `decide-policy` callback.
        unsafe {
            let req = match (
                self.fns.navigation_policy_decision_get_navigation_action,
                self.fns.navigation_action_get_request,
            ) {
                (Some(get_act), Some(get_req)) => {
                    let act = get_act(decision.ptr);
                    if act.is_null() {
                        ptr::null_mut()
                    } else {
                        get_req(act)
                    }
                }
                _ => (self.fns.navigation_policy_decision_get_request)(decision.ptr),
            };
            if req.is_null() {
                return None;
            }
            let uri_ptr = (self.fns.uri_request_get_uri)(req);
            if uri_ptr.is_null() {
                return None;
            }
            Some(CStr::from_ptr(uri_ptr).to_string_lossy().to_string())
        }
    }

    pub fn decision_ignore(&self, decision: PolicyDecisionHandle) {
        // SAFETY: `decision.ptr` is a valid `WebKitPolicyDecision`.
        unsafe { (self.fns.policy_decision_ignore)(decision.ptr) };
    }

    pub fn decision_use(&self, decision: PolicyDecisionHandle) {
        // SAFETY: `decision.ptr` is a valid `WebKitPolicyDecision`.
        unsafe { (self.fns.policy_decision_use)(decision.ptr) };
    }

    pub fn set_cookie_accept_policy(&self, ctx: WebContextHandle, block_third_party: bool) {
        if let (Some(get_cm), Some(set_pol)) = (
            self.fns.web_context_get_cookie_manager,
            self.fns.cookie_manager_set_accept_policy,
        ) {
            // 0 = WEBKIT_COOKIE_POLICY_ACCEPT_ALWAYS, 2 = WEBKIT_COOKIE_POLICY_ACCEPT_NO_THIRD_PARTY
            let policy = if block_third_party { 2 } else { 0 };
            // SAFETY: `ctx.as_raw()` is a valid `WebKitWebContext`.
            unsafe {
                let cm = get_cm(ctx.as_raw());
                if !cm.is_null() {
                    set_pol(cm, policy);
                }
            }
        }
    }

    pub fn clear_context_site_data(&self, ctx: WebContextHandle) {
        self.clear_context_cache(ctx);
        if let (Some(get_dm), Some(clear_dm)) = (
            self.fns.web_context_get_website_data_manager,
            self.fns.website_data_manager_clear,
        ) {
            // 0x3FFF = all WebKitWebsiteDataTypes bitmask; timespan 0 = clear all history/cookies/localStorage/caches
            // SAFETY: `ctx.as_raw()` is a valid `WebKitWebContext`.
            unsafe {
                let dm = get_dm(ctx.as_raw());
                if !dm.is_null() {
                    clear_dm(
                        dm,
                        0x3FFF,
                        0,
                        ptr::null_mut(),
                        ptr::null_mut(),
                        ptr::null_mut(),
                    );
                }
            }
        }
    }

    pub fn permission_allow(&self, req: PermissionRequestHandle) {
        if let Some(f) = self.fns.permission_request_allow {
            // SAFETY: `req.ptr` is a valid `WebKitPermissionRequest`.
            unsafe { f(req.ptr) };
        }
    }

    pub fn permission_deny(&self, req: PermissionRequestHandle) {
        if let Some(f) = self.fns.permission_request_deny {
            // SAFETY: `req.ptr` is a valid `WebKitPermissionRequest`.
            unsafe { f(req.ptr) };
        }
    }

    pub fn response_decision_uri_and_mime(
        &self,
        decision: PolicyDecisionHandle,
    ) -> Option<(String, String)> {
        let (get_resp, get_uri, get_mime) = (
            self.fns.response_policy_decision_get_response?,
            self.fns.uri_response_get_uri?,
            self.fns.uri_response_get_mime_type,
        );
        // SAFETY: `decision.ptr` is a `WebKitResponsePolicyDecision` inside `decide-policy` with decision_type == 2.
        unsafe {
            let resp = get_resp(decision.ptr);
            if resp.is_null() {
                return None;
            }
            let uri_ptr = get_uri(resp);
            if uri_ptr.is_null() {
                return None;
            }
            let uri = CStr::from_ptr(uri_ptr).to_string_lossy().to_string();
            let mime = match get_mime {
                Some(gm) => {
                    let mp = gm(resp);
                    if mp.is_null() {
                        String::new()
                    } else {
                        CStr::from_ptr(mp).to_string_lossy().to_string()
                    }
                }
                None => String::new(),
            };
            Some((uri, mime))
        }
    }
}
