use ilpanda_engine::MustAntiFingerprintEngine;

#[test]
fn test_fortress_anti_fingerprinting_coherence_matrix() {
    let full = MustAntiFingerprintEngine::build_fortress_script(true, true, true, true);

    // Canvas, WebGL, Audio, Speech, Battery, WebRTC, Client Hints consistency
    for expected in [
        "toDataURL",
        "getImageData",
        "WebGLRenderingContext",
        "AudioBuffer.prototype.getChannelData",
        "AnalyserNode.prototype",
        "wrapFloat('getFloatFrequencyData')",
        "speechSynthesis",
        "getBattery",
        "RTCPeerConnection",
        "iceTransportPolicy",
        "userAgentData",
        "hardwareConcurrency",
        "deviceMemory",
        "Function.prototype.toString",
    ] {
        assert!(
            full.contains(expected),
            "Fortress anti-fingerprinting script missing vector coverage for: {}",
            expected
        );
    }

    // Normalized UA consistency across navigator.userAgent and userAgentData
    assert!(MustAntiFingerprintEngine::NORMALIZED_USER_AGENT.contains("Linux x86_64"));

    // Disabled protection yields empty or minimal inert payload without breaking JS
    let disabled = MustAntiFingerprintEngine::build_fortress_script(false, false, false, false);
    assert!(!disabled.contains("iceTransportPolicy"));
    assert!(!disabled.contains("AudioBuffer.prototype.getChannelData"));
}
