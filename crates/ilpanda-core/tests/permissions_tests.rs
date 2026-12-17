use ilpanda_core::permissions::{
    PermissionDecision, PermissionInterceptor, PermissionState, PermissionType,
};
use std::collections::HashMap;

#[tokio::test]
async fn test_temporal_permissions_and_mock_response() {
    let interceptor = PermissionInterceptor::new();

    // 1. Session permission
    interceptor
        .set_permission(
            "ext_darkreader",
            PermissionType::PageReadWrite,
            PermissionState::TemporarySession,
            None,
        )
        .await;
    assert!(
        interceptor
            .check_permission("ext_darkreader", PermissionType::PageReadWrite, None)
            .await
    );

    // 2. Active tab only permission
    interceptor
        .set_permission(
            "ext_recorder",
            PermissionType::CameraMicrophone,
            PermissionState::TemporaryActiveTabOnly("tab_video_1".to_string()),
            Some("tab_video_1".to_string()),
        )
        .await;
    assert!(
        interceptor
            .check_permission(
                "ext_recorder",
                PermissionType::CameraMicrophone,
                Some("tab_video_1")
            )
            .await
    );
    assert!(
        !interceptor
            .check_permission(
                "ext_recorder",
                PermissionType::CameraMicrophone,
                Some("tab_other")
            )
            .await
    );

    // 3. Tab closed -> revocation
    interceptor.on_tab_closed("tab_video_1").await;
    assert!(
        !interceptor
            .check_permission(
                "ext_recorder",
                PermissionType::CameraMicrophone,
                Some("tab_video_1")
            )
            .await
    );

    // 4. Mock response keeps application alive without throwing exceptions
    let mock = PermissionInterceptor::generate_mock_response(PermissionType::CameraMicrophone);
    assert_eq!(mock.mock_value, "false");
    assert!(!mock.success);

    let clip_mock = PermissionInterceptor::generate_mock_response(PermissionType::Clipboard);
    assert_eq!(clip_mock.mock_value, "");
    assert!(clip_mock.success);
}

#[tokio::test]
async fn test_android_four_state_permissions_and_fake_simulation() {
    let interceptor = PermissionInterceptor::new();

    // 1. AlwaysAllow
    interceptor
        .set_permission(
            "https://meet.example.com",
            PermissionType::Camera,
            PermissionState::AlwaysAllow,
            None,
        )
        .await;
    assert_eq!(
        interceptor
            .evaluate_permission("https://meet.example.com", PermissionType::Camera, None)
            .await,
        PermissionDecision::Allow
    );

    // 2. AllowOnce -> first call Allow, second call falls back to SimulateFake
    interceptor
        .set_permission(
            "https://maps.example.com",
            PermissionType::Geolocation,
            PermissionState::AllowOnce,
            None,
        )
        .await;
    assert_eq!(
        interceptor
            .evaluate_permission(
                "https://maps.example.com",
                PermissionType::Geolocation,
                None
            )
            .await,
        PermissionDecision::Allow
    );
    assert!(matches!(
        interceptor
            .evaluate_permission(
                "https://maps.example.com",
                PermissionType::Geolocation,
                None
            )
            .await,
        PermissionDecision::SimulateFake(_)
    ));

    // 3. AlwaysDeny
    interceptor
        .set_permission(
            "ext:tracker@bad",
            PermissionType::Clipboard,
            PermissionState::AlwaysDeny,
            None,
        )
        .await;
    assert_eq!(
        interceptor
            .evaluate_permission("ext:tracker@bad", PermissionType::Clipboard, None)
            .await,
        PermissionDecision::Deny
    );

    // 4. SimulatedFake returns coherent pseudo-real data & JS enforcement shim
    interceptor
        .set_permission(
            "https://shop.example.com",
            PermissionType::Geolocation,
            PermissionState::SimulatedFake,
            None,
        )
        .await;
    match interceptor
        .evaluate_permission(
            "https://shop.example.com",
            PermissionType::Geolocation,
            None,
        )
        .await
    {
        PermissionDecision::SimulateFake(resp) => {
            assert!(resp.success);
            assert!(resp.mock_value.contains("latitude"));
        }
        other => panic!("Expected SimulateFake, got {:?}", other),
    }

    let mut map = HashMap::new();
    map.insert(PermissionType::Geolocation, PermissionState::SimulatedFake);
    map.insert(PermissionType::Camera, PermissionState::SimulatedFake);
    let js = PermissionInterceptor::generate_permission_enforcement_js(&map);
    assert!(js.contains("navigator.geolocation"));
    assert!(js.contains("captureStream"));
}
