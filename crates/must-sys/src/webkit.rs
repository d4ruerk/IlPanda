// SPDX-License-Identifier: GPL-3.0-or-later
//! Transitory WebKit2GTK 4.1 Dynamic FFI Bindings (`must-sys::webkit`)
//!
//! By architectural rule **R4** and **R7**, WebKit2GTK is strictly a transitory
//! rendering backend and all dynamic `dlopen`/`dlsym` symbol bindings reside here
//! behind safe, opaque wrapper types.

use std::ffi::{c_char, c_double, c_int, c_uint, c_void, CStr, CString};
use std::path::Path;
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Observed GObject subtype of a `WebKitPermissionRequest`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WebKitPermissionKind {
    Geolocation,
    Notifications,
    Camera,
    Microphone,
    CameraAndMicrophone,
    DisplayCapture,
    Clipboard,
    DeviceInfo,
    PointerLock,
    WebsiteDataAccess,
    Unknown,
}

/// Extracted metadata from a `WebKitNavigationPolicyDecision`.
#[derive(Debug, Clone, Default)]
pub struct NavigationDecisionInfo {
    pub uri: Option<String>,
    pub is_main_frame: bool,
    pub is_user_gesture: bool,
}

#[derive(Clone, Copy)]
struct WebKitFnTable {
    web_view_new_with_user_content_manager: unsafe extern "C" fn(*mut c_void) -> *mut c_void,
    web_view_load_uri: unsafe extern "C" fn(*mut c_void, *const c_char),
    web_view_load_html: unsafe extern "C" fn(*mut c_void, *const c_char, *const c_char),
    web_view_go_back: unsafe extern "C" fn(*mut c_void),
    web_view_go_forward: unsafe extern "C" fn(*mut c_void),
    web_view_reload: unsafe extern "C" fn(*mut c_void),
    web_view_get_uri: unsafe extern "C" fn(*mut c_void) -> *const c_char,
    web_view_get_title: Option<unsafe extern "C" fn(*mut c_void) -> *const c_char>,
    web_view_set_zoom_level: unsafe extern "C" fn(*mut c_void, c_double),
    web_view_get_settings: unsafe extern "C" fn(*mut c_void) -> *mut c_void,
    web_view_get_user_content_manager: unsafe extern "C" fn(*mut c_void) -> *mut c_void,
    web_view_download_uri: Option<unsafe extern "C" fn(*mut c_void, *const c_char) -> *mut c_void>,
    settings_set_enable_page_cache: unsafe extern "C" fn(*mut c_void, c_int),
    settings_set_enable_smooth_scrolling: unsafe extern "C" fn(*mut c_void, c_int),
    settings_set_enable_dns_prefetching: unsafe extern "C" fn(*mut c_void, c_int),
    user_content_manager_new: unsafe extern "C" fn() -> *mut c_void,
    user_content_manager_remove_all_scripts: unsafe extern "C" fn(*mut c_void),
    user_content_manager_remove_all_style_sheets: unsafe extern "C" fn(*mut c_void),
    user_content_manager_remove_all_filters: Option<unsafe extern "C" fn(*mut c_void)>,
    user_content_manager_add_filter: Option<unsafe extern "C" fn(*mut c_void, *mut c_void)>,
    user_style_sheet_new: unsafe extern "C" fn(
        *const c_char,
        c_int,
        c_int,
        *const *const c_char,
        *const *const c_char,
    ) -> *mut c_void,
    user_style_sheet_unref: Option<unsafe extern "C" fn(*mut c_void)>,
    user_content_manager_add_style_sheet: unsafe extern "C" fn(*mut c_void, *mut c_void),
    user_script_new: unsafe extern "C" fn(
        *const c_char,
        c_int,
        c_int,
        *const *const c_char,
        *const *const c_char,
    ) -> *mut c_void,
    user_script_new_for_world: Option<
        unsafe extern "C" fn(
            *const c_char,
            c_int,
            c_int,
            *const c_char,
            *const *const c_char,
            *const *const c_char,
        ) -> *mut c_void,
    >,
    user_script_unref: Option<unsafe extern "C" fn(*mut c_void)>,
    user_content_manager_add_script: unsafe extern "C" fn(*mut c_void, *mut c_void),
    user_content_manager_register_script_message_handler_in_world:
        Option<unsafe extern "C" fn(*mut c_void, *const c_char, *const c_char) -> c_int>,
    user_content_manager_register_script_message_handler:
        Option<unsafe extern "C" fn(*mut c_void, *const c_char) -> c_int>,
    javascript_result_get_js_value: Option<unsafe extern "C" fn(*mut c_void) -> *mut c_void>,
    jsc_value_to_string: Option<unsafe extern "C" fn(*mut c_void) -> *mut c_char>,
    user_content_filter_store_new: Option<unsafe extern "C" fn(*const c_char) -> *mut c_void>,
    user_content_filter_store_save: Option<
        unsafe extern "C" fn(
            *mut c_void,
            *const c_char,
            *mut c_void,
            *mut c_void,
            Option<unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void)>,
            *mut c_void,
        ),
    >,
    user_content_filter_store_save_finish:
        Option<unsafe extern "C" fn(*mut c_void, *mut c_void, *mut *mut c_void) -> *mut c_void>,
    user_content_filter_unref: Option<unsafe extern "C" fn(*mut c_void)>,
    navigation_policy_decision_get_request: unsafe extern "C" fn(*mut c_void) -> *mut c_void,
    navigation_policy_decision_get_navigation_action:
        Option<unsafe extern "C" fn(*mut c_void) -> *mut c_void>,
    navigation_policy_decision_get_frame_name:
        Option<unsafe extern "C" fn(*mut c_void) -> *const c_char>,
    navigation_action_get_request: Option<unsafe extern "C" fn(*mut c_void) -> *mut c_void>,
    navigation_action_is_user_gesture: Option<unsafe extern "C" fn(*mut c_void) -> c_int>,
    navigation_action_get_frame_name: Option<unsafe extern "C" fn(*mut c_void) -> *const c_char>,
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
    settings_set_enable_accelerated_2d_canvas: Option<unsafe extern "C" fn(*mut c_void, c_int)>,
    settings_set_media_playback_requires_user_gesture:
        Option<unsafe extern "C" fn(*mut c_void, c_int)>,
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
    web_context_set_memory_pressure_settings:
        Option<unsafe extern "C" fn(*mut c_void, *mut c_void)>,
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
    web_view_run_javascript_in_world: Option<
        unsafe extern "C" fn(
            *mut c_void,
            *const c_char,
            *const c_char,
            *mut c_void,
            *mut c_void,
            *mut c_void,
        ),
    >,
    web_context_get_cookie_manager: Option<unsafe extern "C" fn(*mut c_void) -> *mut c_void>,
    cookie_manager_set_accept_policy: Option<unsafe extern "C" fn(*mut c_void, c_int)>,
    web_context_get_website_data_manager: Option<unsafe extern "C" fn(*mut c_void) -> *mut c_void>,
    website_data_manager_clear: Option<
        unsafe extern "C" fn(
            *mut c_void,
            c_uint,
            i64,
            *mut c_void,
            Option<unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void)>,
            *mut c_void,
        ),
    >,
    website_data_manager_clear_finish:
        Option<unsafe extern "C" fn(*mut c_void, *mut c_void, *mut *mut c_void) -> c_int>,
    settings_set_enable_media: Option<unsafe extern "C" fn(*mut c_void, c_int)>,
    settings_set_enable_mediasource: Option<unsafe extern "C" fn(*mut c_void, c_int)>,
    settings_set_enable_media_capabilities: Option<unsafe extern "C" fn(*mut c_void, c_int)>,
    settings_set_enable_encrypted_media: Option<unsafe extern "C" fn(*mut c_void, c_int)>,
    permission_request_allow: Option<unsafe extern "C" fn(*mut c_void)>,
    permission_request_deny: Option<unsafe extern "C" fn(*mut c_void)>,
    geo_perm_get_type: Option<unsafe extern "C" fn() -> usize>,
    notif_perm_get_type: Option<unsafe extern "C" fn() -> usize>,
    user_media_perm_get_type: Option<unsafe extern "C" fn() -> usize>,
    user_media_is_audio: Option<unsafe extern "C" fn(*mut c_void) -> c_int>,
    user_media_is_video: Option<unsafe extern "C" fn(*mut c_void) -> c_int>,
    user_media_is_display: Option<unsafe extern "C" fn(*mut c_void) -> c_int>,
    clipboard_perm_get_type: Option<unsafe extern "C" fn() -> usize>,
    device_info_perm_get_type: Option<unsafe extern "C" fn() -> usize>,
    pointer_lock_perm_get_type: Option<unsafe extern "C" fn() -> usize>,
    data_access_perm_get_type: Option<unsafe extern "C" fn() -> usize>,
    response_policy_decision_get_response: Option<unsafe extern "C" fn(*mut c_void) -> *mut c_void>,
    uri_response_get_uri: Option<unsafe extern "C" fn(*mut c_void) -> *const c_char>,
    uri_response_get_mime_type: Option<unsafe extern "C" fn(*mut c_void) -> *const c_char>,
    g_object_unref: Option<unsafe extern "C" fn(*mut c_void)>,
    g_type_check_instance_is_a: Option<unsafe extern "C" fn(*mut c_void, usize) -> c_int>,
    g_bytes_new: Option<unsafe extern "C" fn(*const c_void, usize) -> *mut c_void>,
    g_bytes_unref: Option<unsafe extern "C" fn(*mut c_void)>,
    g_free: Option<unsafe extern "C" fn(*mut c_void)>,
    g_error_free: Option<unsafe extern "C" fn(*mut c_void)>,
    g_main_context_iteration: Option<unsafe extern "C" fn(*mut c_void, c_int) -> c_int>,
    g_object_new_webview_with_cm_ctx: bool,
    g_object_new: Option<
        unsafe extern "C" fn(
            usize,
            *const c_char,
            *mut c_void,
            *const c_char,
            *mut c_void,
            *const c_void,
        ) -> *mut c_void,
    >,
    web_view_get_type: Option<unsafe extern "C" fn() -> usize>,
}

/// Safe handle to dynamically loaded WebKit2GTK 4.1 runtime symbols.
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

// SAFETY: GTK/WebKit widget pointers are only operated on the GTK main loop thread.
unsafe impl Send for WebViewHandle {}
// SAFETY: Access is serialized by the GTK main loop.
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

// SAFETY: WebContext pointer is managed on the GTK main loop.
unsafe impl Send for WebContextHandle {}
// SAFETY: WebContext pointer is managed on the GTK main loop.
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
    pub zero_telemetry: bool,
    pub hardware_acceleration: bool,
}

struct ContentFilterSaveState {
    done: AtomicBool,
    filter_ptr: Mutex<usize>,
    save_finish: unsafe extern "C" fn(*mut c_void, *mut c_void, *mut *mut c_void) -> *mut c_void,
    error_free: Option<unsafe extern "C" fn(*mut c_void)>,
}

unsafe extern "C" fn on_content_filter_saved(
    source: *mut c_void,
    res: *mut c_void,
    user_data: *mut c_void,
) {
    if user_data.is_null() {
        return;
    }
    let state = Arc::from_raw(user_data as *const ContentFilterSaveState);
    let mut err: *mut c_void = ptr::null_mut();
    let filter = (state.save_finish)(source, res, &mut err);
    if !err.is_null() {
        if let Some(free_err) = state.error_free {
            free_err(err);
        }
    }
    if !filter.is_null() {
        if let Ok(mut slot) = state.filter_ptr.lock() {
            *slot = filter as usize;
        }
    }
    state.done.store(true, Ordering::Release);
}

struct ClearDataState {
    done: AtomicBool,
    clear_finish: unsafe extern "C" fn(*mut c_void, *mut c_void, *mut *mut c_void) -> c_int,
    error_free: Option<unsafe extern "C" fn(*mut c_void)>,
}

unsafe extern "C" fn on_website_data_cleared(
    source: *mut c_void,
    res: *mut c_void,
    user_data: *mut c_void,
) {
    if user_data.is_null() {
        return;
    }
    let state = Arc::from_raw(user_data as *const ClearDataState);
    let mut err: *mut c_void = ptr::null_mut();
    let _ = (state.clear_finish)(source, res, &mut err);
    if !err.is_null() {
        if let Some(free_err) = state.error_free {
            free_err(err);
        }
    }
    state.done.store(true, Ordering::Release);
}

impl WebKitRuntime {
    /// Attempts to `dlopen` `libwebkit2gtk-4.1.so.0` on Unix and resolve all required symbols.
    /// Does not silently fall back to EOL `libwebkit2gtk-4.0.so.37`.
    pub fn load() -> Option<Self> {
        #[cfg(unix)]
        {
            let lib_names = [
                c"libwebkit2gtk-4.1.so.0",
                c"/usr/lib/libwebkit2gtk-4.1.so.0",
                c"/usr/lib64/libwebkit2gtk-4.1.so.0",
                c"/usr/lib/x86_64-linux-gnu/libwebkit2gtk-4.1.so.0",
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

            let gobj_handle = unsafe {
                let h = libc::dlopen(
                    c"libgobject-2.0.so.0".as_ptr(),
                    libc::RTLD_LAZY | libc::RTLD_GLOBAL,
                );
                if h.is_null() {
                    handle
                } else {
                    h
                }
            };
            let glib_handle = unsafe {
                let h = libc::dlopen(
                    c"libglib-2.0.so.0".as_ptr(),
                    libc::RTLD_LAZY | libc::RTLD_GLOBAL,
                );
                if h.is_null() {
                    handle
                } else {
                    h
                }
            };
            let jsc_handle = unsafe {
                let h = libc::dlopen(
                    c"libjavascriptcoregtk-4.1.so.0".as_ptr(),
                    libc::RTLD_LAZY | libc::RTLD_GLOBAL,
                );
                if h.is_null() {
                    handle
                } else {
                    h
                }
            };

            let sym_in = |lib: *mut c_void, name: &CStr| -> *mut c_void {
                // SAFETY: `lib` is a valid non-null dlopen handle and `name` is NUL-terminated.
                unsafe { libc::dlsym(lib, name.as_ptr()) }
            };
            let sym = |name: &CStr| -> *mut c_void { sym_in(handle, name) };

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
            macro_rules! opt_fn_in {
                ($lib:expr, $name:expr, $ty:ty) => {{
                    let p = sym_in($lib, $name);
                    if p.is_null() {
                        None
                    } else {
                        // SAFETY: `p` matches exact C ABI signature `$ty`.
                        Some(unsafe { std::mem::transmute::<*mut c_void, $ty>(p) })
                    }
                }};
            }

            let g_object_new = opt_fn_in!(
                gobj_handle,
                c"g_object_new",
                unsafe extern "C" fn(
                    usize,
                    *const c_char,
                    *mut c_void,
                    *const c_char,
                    *mut c_void,
                    *const c_void,
                ) -> *mut c_void
            );
            let web_view_get_type =
                opt_fn!(c"webkit_web_view_get_type", unsafe extern "C" fn() -> usize);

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
                web_view_get_title: opt_fn!(
                    c"webkit_web_view_get_title",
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
                web_view_download_uri: opt_fn!(
                    c"webkit_web_view_download_uri",
                    unsafe extern "C" fn(*mut c_void, *const c_char) -> *mut c_void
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
                user_content_manager_remove_all_filters: opt_fn!(
                    c"webkit_user_content_manager_remove_all_filters",
                    unsafe extern "C" fn(*mut c_void)
                ),
                user_content_manager_add_filter: opt_fn!(
                    c"webkit_user_content_manager_add_filter",
                    unsafe extern "C" fn(*mut c_void, *mut c_void)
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
                user_style_sheet_unref: opt_fn!(
                    c"webkit_user_style_sheet_unref",
                    unsafe extern "C" fn(*mut c_void)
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
                user_script_new_for_world: opt_fn!(
                    c"webkit_user_script_new_for_world",
                    unsafe extern "C" fn(
                        *const c_char,
                        c_int,
                        c_int,
                        *const c_char,
                        *const *const c_char,
                        *const *const c_char,
                    ) -> *mut c_void
                ),
                user_script_unref: opt_fn!(
                    c"webkit_user_script_unref",
                    unsafe extern "C" fn(*mut c_void)
                ),
                user_content_manager_add_script: req_fn!(
                    c"webkit_user_content_manager_add_script",
                    unsafe extern "C" fn(*mut c_void, *mut c_void)
                ),
                user_content_manager_register_script_message_handler_in_world: opt_fn!(
                    c"webkit_user_content_manager_register_script_message_handler_in_world",
                    unsafe extern "C" fn(*mut c_void, *const c_char, *const c_char) -> c_int
                ),
                user_content_manager_register_script_message_handler: opt_fn!(
                    c"webkit_user_content_manager_register_script_message_handler",
                    unsafe extern "C" fn(*mut c_void, *const c_char) -> c_int
                ),
                javascript_result_get_js_value: opt_fn!(
                    c"webkit_javascript_result_get_js_value",
                    unsafe extern "C" fn(*mut c_void) -> *mut c_void
                ),
                jsc_value_to_string: opt_fn_in!(
                    jsc_handle,
                    c"jsc_value_to_string",
                    unsafe extern "C" fn(*mut c_void) -> *mut c_char
                ),
                user_content_filter_store_new: opt_fn!(
                    c"webkit_user_content_filter_store_new",
                    unsafe extern "C" fn(*const c_char) -> *mut c_void
                ),
                user_content_filter_store_save: opt_fn!(
                    c"webkit_user_content_filter_store_save",
                    unsafe extern "C" fn(
                        *mut c_void,
                        *const c_char,
                        *mut c_void,
                        *mut c_void,
                        Option<unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void)>,
                        *mut c_void,
                    )
                ),
                user_content_filter_store_save_finish: opt_fn!(
                    c"webkit_user_content_filter_store_save_finish",
                    unsafe extern "C" fn(*mut c_void, *mut c_void, *mut *mut c_void) -> *mut c_void
                ),
                user_content_filter_unref: opt_fn!(
                    c"webkit_user_content_filter_unref",
                    unsafe extern "C" fn(*mut c_void)
                ),
                navigation_policy_decision_get_request: req_fn!(
                    c"webkit_navigation_policy_decision_get_request",
                    unsafe extern "C" fn(*mut c_void) -> *mut c_void
                ),
                navigation_policy_decision_get_navigation_action: opt_fn!(
                    c"webkit_navigation_policy_decision_get_navigation_action",
                    unsafe extern "C" fn(*mut c_void) -> *mut c_void
                ),
                navigation_policy_decision_get_frame_name: opt_fn!(
                    c"webkit_navigation_policy_decision_get_frame_name",
                    unsafe extern "C" fn(*mut c_void) -> *const c_char
                ),
                navigation_action_get_request: opt_fn!(
                    c"webkit_navigation_action_get_request",
                    unsafe extern "C" fn(*mut c_void) -> *mut c_void
                ),
                navigation_action_is_user_gesture: opt_fn!(
                    c"webkit_navigation_action_is_user_gesture",
                    unsafe extern "C" fn(*mut c_void) -> c_int
                ),
                navigation_action_get_frame_name: opt_fn!(
                    c"webkit_navigation_action_get_frame_name",
                    unsafe extern "C" fn(*mut c_void) -> *const c_char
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
                settings_set_enable_accelerated_2d_canvas: opt_fn!(
                    c"webkit_settings_set_enable_accelerated_2d_canvas",
                    unsafe extern "C" fn(*mut c_void, c_int)
                ),
                settings_set_media_playback_requires_user_gesture: opt_fn!(
                    c"webkit_settings_set_media_playback_requires_user_gesture",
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
                web_context_set_memory_pressure_settings: opt_fn!(
                    c"webkit_web_context_set_memory_pressure_settings",
                    unsafe extern "C" fn(*mut c_void, *mut c_void)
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
                web_view_run_javascript_in_world: opt_fn!(
                    c"webkit_web_view_run_javascript_in_world",
                    unsafe extern "C" fn(
                        *mut c_void,
                        *const c_char,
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
                        Option<unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void)>,
                        *mut c_void,
                    )
                ),
                website_data_manager_clear_finish: opt_fn!(
                    c"webkit_website_data_manager_clear_finish",
                    unsafe extern "C" fn(*mut c_void, *mut c_void, *mut *mut c_void) -> c_int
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
                geo_perm_get_type: opt_fn!(
                    c"webkit_geolocation_permission_request_get_type",
                    unsafe extern "C" fn() -> usize
                ),
                notif_perm_get_type: opt_fn!(
                    c"webkit_notification_permission_request_get_type",
                    unsafe extern "C" fn() -> usize
                ),
                user_media_perm_get_type: opt_fn!(
                    c"webkit_user_media_permission_request_get_type",
                    unsafe extern "C" fn() -> usize
                ),
                user_media_is_audio: opt_fn!(
                    c"webkit_user_media_permission_is_for_audio_device",
                    unsafe extern "C" fn(*mut c_void) -> c_int
                ),
                user_media_is_video: opt_fn!(
                    c"webkit_user_media_permission_is_for_video_device",
                    unsafe extern "C" fn(*mut c_void) -> c_int
                ),
                user_media_is_display: opt_fn!(
                    c"webkit_user_media_permission_is_for_display_device",
                    unsafe extern "C" fn(*mut c_void) -> c_int
                ),
                clipboard_perm_get_type: opt_fn!(
                    c"webkit_clipboard_permission_request_get_type",
                    unsafe extern "C" fn() -> usize
                ),
                device_info_perm_get_type: opt_fn!(
                    c"webkit_device_info_permission_request_get_type",
                    unsafe extern "C" fn() -> usize
                ),
                pointer_lock_perm_get_type: opt_fn!(
                    c"webkit_pointer_lock_permission_request_get_type",
                    unsafe extern "C" fn() -> usize
                ),
                data_access_perm_get_type: opt_fn!(
                    c"webkit_website_data_access_permission_request_get_type",
                    unsafe extern "C" fn() -> usize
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
                g_object_unref: opt_fn_in!(
                    gobj_handle,
                    c"g_object_unref",
                    unsafe extern "C" fn(*mut c_void)
                ),
                g_type_check_instance_is_a: opt_fn_in!(
                    gobj_handle,
                    c"g_type_check_instance_is_a",
                    unsafe extern "C" fn(*mut c_void, usize) -> c_int
                ),
                g_bytes_new: opt_fn_in!(
                    glib_handle,
                    c"g_bytes_new",
                    unsafe extern "C" fn(*const c_void, usize) -> *mut c_void
                ),
                g_bytes_unref: opt_fn_in!(
                    glib_handle,
                    c"g_bytes_unref",
                    unsafe extern "C" fn(*mut c_void)
                ),
                g_free: opt_fn_in!(glib_handle, c"g_free", unsafe extern "C" fn(*mut c_void)),
                g_error_free: opt_fn_in!(
                    glib_handle,
                    c"g_error_free",
                    unsafe extern "C" fn(*mut c_void)
                ),
                g_main_context_iteration: opt_fn_in!(
                    glib_handle,
                    c"g_main_context_iteration",
                    unsafe extern "C" fn(*mut c_void, c_int) -> c_int
                ),
                g_object_new_webview_with_cm_ctx: g_object_new.is_some()
                    && web_view_get_type.is_some(),
                g_object_new,
                web_view_get_type,
            };
            Some(Self { fns })
        }
        #[cfg(not(unix))]
        {
            None
        }
    }

    /// Configures JavaScriptCore JIT hardening environment variables prior to spawning threads or WebProcess.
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

    pub fn apply_memory_pressure_settings(
        &self,
        limit_mb: u32,
        conservative_threshold: f64,
        strict_threshold: f64,
        poll_interval_secs: f64,
    ) {
        self.apply_context_memory_pressure_settings(
            None,
            limit_mb,
            conservative_threshold,
            strict_threshold,
            poll_interval_secs,
        );
    }

    pub fn apply_context_memory_pressure_settings(
        &self,
        ctx: Option<WebContextHandle>,
        limit_mb: u32,
        conservative_threshold: f64,
        strict_threshold: f64,
        poll_interval_secs: f64,
    ) {
        if let (Some(new_mps), Some(set_limit), Some(set_cons), Some(set_strict), Some(set_poll)) = (
            self.fns.memory_pressure_settings_new,
            self.fns.memory_pressure_settings_set_memory_limit,
            self.fns.memory_pressure_settings_set_conservative_threshold,
            self.fns.memory_pressure_settings_set_strict_threshold,
            self.fns.memory_pressure_settings_set_poll_interval,
        ) {
            let safe_strict = strict_threshold.clamp(0.50, 0.95);
            let safe_cons = conservative_threshold.clamp(0.25, (safe_strict - 0.05).max(0.25));
            let safe_poll = poll_interval_secs.clamp(2.0, 60.0);
            // SAFETY: Allocates, configures, installs on both data manager (NetworkProcess)
            // and WebKitWebContext (WebProcess), then frees the settings struct.
            unsafe {
                let mps = new_mps();
                if !mps.is_null() {
                    set_limit(mps, limit_mb.max(128));
                    // Must set strict threshold BEFORE conservative (WebKit asserts conservative < strict).
                    set_strict(mps, safe_strict);
                    set_cons(mps, safe_cons);
                    set_poll(mps, safe_poll);
                    if let Some(set_dm_mps) =
                        self.fns.website_data_manager_set_memory_pressure_settings
                    {
                        set_dm_mps(mps);
                    }
                    if let (Some(c), Some(set_ctx_mps)) =
                        (ctx, self.fns.web_context_set_memory_pressure_settings)
                    {
                        set_ctx_mps(c.as_raw(), mps);
                    }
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
        // SAFETY: `ctx_new` takes its own ref on `dm`; release our initial ref afterwards to avoid leak (IND-04).
        let ctx = unsafe { ctx_new(dm) };
        if let Some(unref) = self.fns.g_object_unref {
            unsafe { unref(dm) };
        }
        WebContextHandle::from_raw(ctx)
    }

    /// Releases a GObject reference previously obtained with transfer-full ownership.
    ///
    /// # Safety
    /// Caller guarantees `ptr` is null or owns a live GObject reference.
    pub unsafe fn unref_object(&self, ptr: *mut c_void) {
        if !ptr.is_null() {
            if let Some(unref) = self.fns.g_object_unref {
                unref(ptr);
            }
        }
    }

    /// Configures a `WebKitWebContext` (process-per-site-instance, cache model, and verified sandbox).
    /// Respects `zero_telemetry`: does not trigger speculative DNS prefetch when `search_host` is `None`.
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
        // SAFETY: Creates a fresh UserContentManager and attaches a WebView to it, then releases our ref.
        unsafe {
            let cm = (self.fns.user_content_manager_new)();
            if cm.is_null() {
                return None;
            }
            let view = (self.fns.web_view_new_with_user_content_manager)(cm);
            if let Some(unref) = self.fns.g_object_unref {
                unref(cm);
            }
            WebViewHandle::from_raw(view)
        }
    }

    pub fn create_web_view_with_context(&self, ctx: WebContextHandle) -> Option<WebViewHandle> {
        // Prefer creating with both an explicit isolated WebContext AND a dedicated UserContentManager.
        if self.fns.g_object_new_webview_with_cm_ctx {
            if let (Some(g_new), Some(get_ty)) = (self.fns.g_object_new, self.fns.web_view_get_type)
            {
                // SAFETY: Creates a fresh UserContentManager and constructs WebKitWebView with both properties.
                unsafe {
                    let cm = (self.fns.user_content_manager_new)();
                    if !cm.is_null() {
                        let wv = g_new(
                            get_ty(),
                            c"web-context".as_ptr(),
                            ctx.as_raw(),
                            c"user-content-manager".as_ptr(),
                            cm,
                            ptr::null(),
                        );
                        if let Some(unref) = self.fns.g_object_unref {
                            unref(cm);
                        }
                        if !wv.is_null() {
                            return WebViewHandle::from_raw(wv);
                        }
                    }
                }
            }
        }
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
                    if cfg.lockdown_mode || cfg.zero_telemetry {
                        0
                    } else {
                        1
                    },
                );
                (self.fns.settings_set_enable_smooth_scrolling)(settings, 1);
                if let Some(set_gesture) =
                    self.fns.settings_set_media_playback_requires_user_gesture
                {
                    // BUG-015: Require user gesture for audible media playback to prevent silent audio/autoplay abuse
                    set_gesture(settings, 1);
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
                    // L-30: Allow media-stream capability outside Lockdown so explicit user Allow works.
                    // Default access stays denied/simulated via permission-request handler & JS guard.
                    if let Some(set_ms) = self.fns.settings_set_enable_media_stream {
                        set_ms(settings, 1);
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
                let use_hw = cfg.hardware_acceleration && !cfg.force_software_compositing;
                if let Some(set_2d) = self.fns.settings_set_enable_accelerated_2d_canvas {
                    set_2d(settings, if use_hw { 1 } else { 0 });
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
                    // WEBKIT_HARDWARE_ACCELERATION_POLICY_ALWAYS = 1, NEVER = 2
                    // (ON_DEMAND = 0 is deprecated in WebKit2GTK 2.54+ and equivalent to ALWAYS)
                    set_hw(settings, if use_hw { 1 } else { 2 });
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

    pub fn user_content_manager_raw(&self, view: WebViewHandle) -> *mut c_void {
        // SAFETY: `view.as_raw()` is a valid `WebKitWebView`.
        unsafe { (self.fns.web_view_get_user_content_manager)(view.as_raw()) }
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
                    if let Some(unref) = self.fns.user_style_sheet_unref {
                        unref(sheet);
                    }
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
                    if let Some(unref) = self.fns.user_script_unref {
                        unref(scr);
                    }
                }
            }
        }
    }

    /// Injects a user script into a named isolated `WebKitScriptWorld` with optional URL `allow_list`.
    /// Falls back to default world only if `webkit_user_script_new_for_world` is unavailable.
    pub fn add_user_script_isolated(
        &self,
        view: WebViewHandle,
        js: &str,
        world_name: &str,
        all_frames: bool,
        at_document_end: bool,
        allow_list: &[&str],
    ) {
        let Ok(c_js) = CString::new(js) else {
            return;
        };
        let Ok(c_world) = CString::new(world_name) else {
            return;
        };
        let c_allows: Vec<CString> = allow_list
            .iter()
            .filter_map(|p| CString::new(*p).ok())
            .collect();
        let mut allow_ptrs: Vec<*const c_char> = c_allows.iter().map(|s| s.as_ptr()).collect();
        let allow_ptr = if allow_ptrs.is_empty() {
            ptr::null()
        } else {
            allow_ptrs.push(ptr::null());
            allow_ptrs.as_ptr()
        };
        let frames_mode = if all_frames { 0 } else { 1 };
        let inject_time = if at_document_end { 1 } else { 0 };
        // SAFETY: All C strings remain alive across the call; WebKit copies them internally.
        unsafe {
            let cm = (self.fns.web_view_get_user_content_manager)(view.as_raw());
            if !cm.is_null() {
                let scr = if let Some(new_for_world) = self.fns.user_script_new_for_world {
                    new_for_world(
                        c_js.as_ptr(),
                        frames_mode,
                        inject_time,
                        c_world.as_ptr(),
                        allow_ptr,
                        ptr::null(),
                    )
                } else {
                    (self.fns.user_script_new)(
                        c_js.as_ptr(),
                        frames_mode,
                        inject_time,
                        allow_ptr,
                        ptr::null(),
                    )
                };
                if !scr.is_null() {
                    (self.fns.user_content_manager_add_script)(cm, scr);
                    if let Some(unref) = self.fns.user_script_unref {
                        unref(scr);
                    }
                }
            }
        }
    }

    /// Registers a WebKit script message handler inside an isolated world (or default world if `None`).
    pub fn register_script_message_handler(
        &self,
        view: WebViewHandle,
        handler_name: &str,
        world_name: Option<&str>,
    ) -> bool {
        let Ok(c_name) = CString::new(handler_name) else {
            return false;
        };
        // SAFETY: `view.as_raw()` is a valid `WebKitWebView`.
        unsafe {
            let cm = (self.fns.web_view_get_user_content_manager)(view.as_raw());
            if cm.is_null() {
                return false;
            }
            if let (Some(w), Some(reg_w)) = (
                world_name,
                self.fns
                    .user_content_manager_register_script_message_handler_in_world,
            ) {
                if let Ok(c_world) = CString::new(w) {
                    return reg_w(cm, c_name.as_ptr(), c_world.as_ptr()) != 0;
                }
            }
            if let Some(reg) = self
                .fns
                .user_content_manager_register_script_message_handler
            {
                return reg(cm, c_name.as_ptr()) != 0;
            }
            false
        }
    }

    /// Extracts a UTF-8 string payload from a `WebKitJavascriptResult*` pointer received via `script-message-received`.
    ///
    /// # Safety
    /// `js_result` must be a valid `WebKitJavascriptResult*` passed by WebKit2GTK signal callback.
    pub unsafe fn extract_js_result_string(&self, js_result: *mut c_void) -> Option<String> {
        if js_result.is_null() {
            return None;
        }
        let get_val = self.fns.javascript_result_get_js_value?;
        let to_str = self.fns.jsc_value_to_string?;
        let val = get_val(js_result);
        if val.is_null() {
            return None;
        }
        let c_str = to_str(val);
        if c_str.is_null() {
            return None;
        }
        let out = CStr::from_ptr(c_str).to_string_lossy().to_string();
        if let Some(free_fn) = self.fns.g_free {
            free_fn(c_str as *mut c_void);
        }
        Some(out)
    }

    /// Compiles a WebKit Content Blocker JSON ruleset into `store_dir` and attaches it to `view`.
    /// Runs synchronously via short main-context pumping (bounded to 2s) so AdBlock/DNR rules apply immediately.
    pub fn compile_and_apply_content_filter(
        &self,
        view: WebViewHandle,
        store_dir: &Path,
        identifier: &str,
        json_rules: &str,
    ) -> bool {
        let (
            Some(store_new),
            Some(store_save),
            Some(save_finish),
            Some(add_filter),
            Some(bytes_new),
        ) = (
            self.fns.user_content_filter_store_new,
            self.fns.user_content_filter_store_save,
            self.fns.user_content_filter_store_save_finish,
            self.fns.user_content_manager_add_filter,
            self.fns.g_bytes_new,
        )
        else {
            return false;
        };
        let _ = std::fs::create_dir_all(store_dir);
        let Ok(c_dir) = CString::new(store_dir.to_string_lossy().as_ref()) else {
            return false;
        };
        let Ok(c_id) = CString::new(identifier) else {
            return false;
        };
        let raw_bytes = json_rules.as_bytes();
        let state = Arc::new(ContentFilterSaveState {
            done: AtomicBool::new(false),
            filter_ptr: Mutex::new(0),
            save_finish,
            error_free: self.fns.g_error_free,
        });
        let user_data = Arc::into_raw(state.clone()) as *mut c_void;

        // SAFETY: `c_dir`, `c_id`, and `raw_bytes` remain valid for the duration of `g_bytes_new`/`store_save`.
        unsafe {
            let store = store_new(c_dir.as_ptr());
            if store.is_null() {
                let _ = Arc::from_raw(user_data as *const ContentFilterSaveState);
                return false;
            }
            let gbytes = bytes_new(raw_bytes.as_ptr() as *const c_void, raw_bytes.len());
            if gbytes.is_null() {
                let _ = Arc::from_raw(user_data as *const ContentFilterSaveState);
                self.unref_object(store);
                return false;
            }
            store_save(
                store,
                c_id.as_ptr(),
                gbytes,
                ptr::null_mut(),
                Some(on_content_filter_saved),
                user_data,
            );
            if let Some(gb_unref) = self.fns.g_bytes_unref {
                gb_unref(gbytes);
            }
            if let Some(iter) = self.fns.g_main_context_iteration {
                let deadline = Instant::now() + Duration::from_secs(2);
                while !state.done.load(Ordering::Acquire) && Instant::now() < deadline {
                    if iter(ptr::null_mut(), 0) == 0 {
                        std::thread::sleep(Duration::from_millis(2));
                    }
                }
            }
            let filter_addr = state.filter_ptr.lock().map(|g| *g).unwrap_or(0);
            let applied = if filter_addr != 0 {
                let filter = filter_addr as *mut c_void;
                let cm = (self.fns.web_view_get_user_content_manager)(view.as_raw());
                if !cm.is_null() {
                    if let Some(rem) = self.fns.user_content_manager_remove_all_filters {
                        rem(cm);
                    }
                    add_filter(cm, filter);
                }
                if let Some(f_unref) = self.fns.user_content_filter_unref {
                    f_unref(filter);
                }
                !cm.is_null()
            } else {
                false
            };
            self.unref_object(store);
            applied
        }
    }

    pub fn remove_all_content_filters(&self, view: WebViewHandle) {
        if let Some(rem) = self.fns.user_content_manager_remove_all_filters {
            // SAFETY: `view.as_raw()` is valid.
            unsafe {
                let cm = (self.fns.web_view_get_user_content_manager)(view.as_raw());
                if !cm.is_null() {
                    rem(cm);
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

    pub fn download_uri(&self, view: WebViewHandle, uri: &str) -> bool {
        let Some(dl_fn) = self.fns.web_view_download_uri else {
            return false;
        };
        let Ok(c_uri) = CString::new(uri) else {
            return false;
        };
        // SAFETY: `view.as_raw()` and `c_uri` are valid; release returned ref if non-null.
        unsafe {
            let dl = dl_fn(view.as_raw(), c_uri.as_ptr());
            if !dl.is_null() {
                self.unref_object(dl);
                true
            } else {
                false
            }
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
            // SAFETY: `view.as_raw()` and `c_js` are valid; NULL cancellable/callback/user_data are allowed.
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

    pub fn run_javascript_in_world(&self, view: WebViewHandle, js: &str, world_name: &str) {
        if let (Some(run_w), Ok(c_js), Ok(c_world)) = (
            self.fns.web_view_run_javascript_in_world,
            CString::new(js),
            CString::new(world_name),
        ) {
            // SAFETY: `view.as_raw()`, `c_js`, and `c_world` are valid.
            unsafe {
                run_w(
                    view.as_raw(),
                    c_js.as_ptr(),
                    c_world.as_ptr(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                );
            }
        } else {
            self.run_javascript(view, js);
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

    pub fn current_title(&self, view: WebViewHandle) -> Option<String> {
        let f = self.fns.web_view_get_title?;
        // SAFETY: `view.as_raw()` is a valid `WebKitWebView`; returned pointer is owned by WebKit until title changes.
        unsafe {
            let p = f(view.as_raw());
            if p.is_null() {
                None
            } else {
                let s = CStr::from_ptr(p).to_string_lossy().trim().to_string();
                if s.is_empty() {
                    None
                } else {
                    Some(s)
                }
            }
        }
    }

    pub fn decision_uri(&self, decision: PolicyDecisionHandle) -> Option<String> {
        self.navigation_decision_info(decision).uri
    }

    /// Extracts URI, main-frame indicator, and user-gesture flag from a `WebKitNavigationPolicyDecision`.
    pub fn navigation_decision_info(
        &self,
        decision: PolicyDecisionHandle,
    ) -> NavigationDecisionInfo {
        // SAFETY: `decision.ptr` is a `WebKitNavigationPolicyDecision` inside `decide-policy`.
        unsafe {
            let mut is_user_gesture = false;
            let mut frame_name: Option<String> = None;
            let req = match (
                self.fns.navigation_policy_decision_get_navigation_action,
                self.fns.navigation_action_get_request,
            ) {
                (Some(get_act), Some(get_req)) => {
                    let act = get_act(decision.ptr);
                    if act.is_null() {
                        ptr::null_mut()
                    } else {
                        if let Some(is_gest) = self.fns.navigation_action_is_user_gesture {
                            is_user_gesture = is_gest(act) != 0;
                        }
                        if let Some(get_fn) = self.fns.navigation_action_get_frame_name {
                            let p = get_fn(act);
                            if !p.is_null() {
                                frame_name = Some(CStr::from_ptr(p).to_string_lossy().to_string());
                            }
                        }
                        get_req(act)
                    }
                }
                _ => (self.fns.navigation_policy_decision_get_request)(decision.ptr),
            };
            if frame_name.is_none() {
                if let Some(get_fn) = self.fns.navigation_policy_decision_get_frame_name {
                    let p = get_fn(decision.ptr);
                    if !p.is_null() {
                        frame_name = Some(CStr::from_ptr(p).to_string_lossy().to_string());
                    }
                }
            }
            let uri = if req.is_null() {
                None
            } else {
                let uri_ptr = (self.fns.uri_request_get_uri)(req);
                if uri_ptr.is_null() {
                    None
                } else {
                    Some(CStr::from_ptr(uri_ptr).to_string_lossy().to_string())
                }
            };
            let is_main_frame = frame_name
                .as_deref()
                .map(|n| n.is_empty() || matches!(n, "_self" | "_top" | "_parent"))
                .unwrap_or(true);
            NavigationDecisionInfo {
                uri,
                is_main_frame,
                is_user_gesture,
            }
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
        self.clear_context_site_data_blocking(ctx);
    }

    /// Clears cookies/cache/storage and waits briefly (up to 1.5s) for async completion before returning (M-28).
    pub fn clear_context_site_data_blocking(&self, ctx: WebContextHandle) {
        self.clear_context_cache(ctx);
        if let (Some(get_dm), Some(clear_dm)) = (
            self.fns.web_context_get_website_data_manager,
            self.fns.website_data_manager_clear,
        ) {
            // SAFETY: `ctx.as_raw()` is a valid `WebKitWebContext`.
            unsafe {
                let dm = get_dm(ctx.as_raw());
                if dm.is_null() {
                    return;
                }
                if let Some(clear_finish) = self.fns.website_data_manager_clear_finish {
                    let state = Arc::new(ClearDataState {
                        done: AtomicBool::new(false),
                        clear_finish,
                        error_free: self.fns.g_error_free,
                    });
                    let user_data = Arc::into_raw(state.clone()) as *mut c_void;
                    clear_dm(
                        dm,
                        0x3FFF,
                        0,
                        ptr::null_mut(),
                        Some(on_website_data_cleared),
                        user_data,
                    );
                    if let Some(iter) = self.fns.g_main_context_iteration {
                        let deadline = Instant::now() + Duration::from_millis(1500);
                        while !state.done.load(Ordering::Acquire) && Instant::now() < deadline {
                            if iter(ptr::null_mut(), 0) == 0 {
                                std::thread::sleep(Duration::from_millis(2));
                            }
                        }
                    }
                } else {
                    clear_dm(dm, 0x3FFF, 0, ptr::null_mut(), None, ptr::null_mut());
                }
            }
        }
    }

    /// Determines the exact subtype of a `WebKitPermissionRequest` using GObject type checks (H-01).
    pub fn classify_permission_request(
        &self,
        req: PermissionRequestHandle,
    ) -> WebKitPermissionKind {
        let Some(is_a) = self.fns.g_type_check_instance_is_a else {
            return WebKitPermissionKind::Unknown;
        };
        // SAFETY: `req.ptr` is a valid GObject implementing `WebKitPermissionRequest`.
        unsafe {
            if let Some(ty) = self.fns.geo_perm_get_type {
                if is_a(req.ptr, ty()) != 0 {
                    return WebKitPermissionKind::Geolocation;
                }
            }
            if let Some(ty) = self.fns.notif_perm_get_type {
                if is_a(req.ptr, ty()) != 0 {
                    return WebKitPermissionKind::Notifications;
                }
            }
            if let Some(ty) = self.fns.user_media_perm_get_type {
                if is_a(req.ptr, ty()) != 0 {
                    let is_display = self
                        .fns
                        .user_media_is_display
                        .map(|f| f(req.ptr) != 0)
                        .unwrap_or(false);
                    if is_display {
                        return WebKitPermissionKind::DisplayCapture;
                    }
                    let audio = self
                        .fns
                        .user_media_is_audio
                        .map(|f| f(req.ptr) != 0)
                        .unwrap_or(false);
                    let video = self
                        .fns
                        .user_media_is_video
                        .map(|f| f(req.ptr) != 0)
                        .unwrap_or(false);
                    return match (video, audio) {
                        (true, true) => WebKitPermissionKind::CameraAndMicrophone,
                        (true, false) => WebKitPermissionKind::Camera,
                        (false, true) => WebKitPermissionKind::Microphone,
                        (false, false) => WebKitPermissionKind::Unknown,
                    };
                }
            }
            if let Some(ty) = self.fns.clipboard_perm_get_type {
                if is_a(req.ptr, ty()) != 0 {
                    return WebKitPermissionKind::Clipboard;
                }
            }
            if let Some(ty) = self.fns.device_info_perm_get_type {
                if is_a(req.ptr, ty()) != 0 {
                    return WebKitPermissionKind::DeviceInfo;
                }
            }
            if let Some(ty) = self.fns.pointer_lock_perm_get_type {
                if is_a(req.ptr, ty()) != 0 {
                    return WebKitPermissionKind::PointerLock;
                }
            }
            if let Some(ty) = self.fns.data_access_perm_get_type {
                if is_a(req.ptr, ty()) != 0 {
                    return WebKitPermissionKind::WebsiteDataAccess;
                }
            }
        }
        WebKitPermissionKind::Unknown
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
