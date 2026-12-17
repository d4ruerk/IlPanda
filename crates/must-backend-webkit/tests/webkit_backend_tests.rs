use must_backend_webkit::{WebKitBackend, WebKitSandboxReport};
use must_render_api::{BackendId, ContentBackend, MustError, NavRequest, TabId};
use must_sys::webkit::WebKitSandboxProbe;

#[test]
fn test_sandbox_report_flatpak_and_native_warnings() {
    let flatpak = WebKitSandboxReport::from_probe(&WebKitSandboxProbe {
        inside_flatpak: true,
        bwrap_available: false,
        sandbox_requested: false,
        sandbox_confirmed: true,
    });
    assert!(flatpak.is_confined);
    assert!(flatpak.warning_message.is_none());

    let native_ok = WebKitSandboxReport::from_probe(&WebKitSandboxProbe {
        inside_flatpak: false,
        bwrap_available: true,
        sandbox_requested: true,
        sandbox_confirmed: true,
    });
    assert!(native_ok.is_confined);
    assert!(native_ok.warning_message.is_none());

    let missing_bwrap = WebKitSandboxReport::from_probe(&WebKitSandboxProbe {
        inside_flatpak: false,
        bwrap_available: false,
        sandbox_requested: true,
        sandbox_confirmed: false,
    });
    assert!(!missing_bwrap.is_confined);
    assert!(missing_bwrap.warning_message.is_some());
}

#[test]
fn test_webkit_backend_reports_unavailable_cleanly_without_library() {
    let mut backend = WebKitBackend::new(None);
    assert_eq!(backend.id(), BackendId::LegacyWebKit);
    let res = backend.navigate(
        TabId(1),
        NavRequest {
            url: "https://example.org".to_string(),
            space_id: "Personal".to_string(),
            is_temporary_profile: false,
        },
    );
    assert!(matches!(res, Err(MustError::BackendUnavailable(_))));
}
