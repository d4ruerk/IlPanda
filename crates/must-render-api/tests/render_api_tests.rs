use must_render_api::compat::{probe, LfrTracker, ResponseHead, SiteMemory, Verdict};
use must_render_api::dom::Node;
use must_render_api::{
    BackendId, ContentBackend, NavRequest, NullBackend, TabId, TabSecurityPolicy,
};

#[test]
fn test_dom_node_size_within_32_bytes() {
    assert!(std::mem::size_of::<Node>() <= 32);
}

#[test]
fn test_null_backend_headless_lifecycle_and_suspend_pss_drop() {
    let mut backend = NullBackend::new();
    assert_eq!(backend.id(), BackendId::NullHeadless);

    let tab = TabId(1);
    backend
        .navigate(
            tab,
            NavRequest {
                url: "https://example.org".to_string(),
                space_id: "Personal".to_string(),
                is_temporary_profile: false,
            },
        )
        .unwrap();

    backend.resize(tab, 1440, 900, 2.0);
    backend.apply_policy(tab, &TabSecurityPolicy::default());

    let before = backend.stats(tab);
    assert!(!before.suspended);
    assert!(before.estimated_pss_bytes > 10 * 1024 * 1024);

    let released = backend.suspend(tab);
    assert!(released > 10 * 1024 * 1024);
    let after = backend.stats(tab);
    assert!(after.suspended);
    assert!(after.estimated_pss_bytes < before.estimated_pss_bytes);

    backend.resume(tab).unwrap();
    assert!(!backend.stats(tab).suspended);
    assert!(!backend.poll().is_empty());
}

#[test]
fn test_must_compat_probe_and_local_lfr_tracker() {
    let mem = SiteMemory::default();
    let v_internal = probe(
        &ResponseHead {
            url: "panda://newtab".to_string(),
            content_type: Some("text/html".to_string()),
        },
        b"<html></html>",
        &mem,
    );
    assert_eq!(v_internal, Verdict::Native);

    let v_ext = probe(
        &ResponseHead {
            url: "https://example.org".to_string(),
            content_type: Some("text/html".to_string()),
        },
        b"<html><canvas></canvas></html>",
        &mem,
    );
    assert!(matches!(v_ext, Verdict::Legacy(_)));

    let mut lfr = LfrTracker::new();
    lfr.record(&v_internal);
    lfr.record(&v_ext);
    assert_eq!(lfr.total_navigations, 2);
    assert!((lfr.lfr_percent() - 50.0).abs() < 0.01);
    assert!(lfr.export_local_json().contains("\"lfr_percent\":50.00"));
}
