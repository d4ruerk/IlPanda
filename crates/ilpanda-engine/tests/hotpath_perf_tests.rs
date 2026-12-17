use ilpanda_engine::{MustEngine, MustShieldEngine};
use std::hint::black_box;
use std::time::Instant;

#[test]
fn test_unified_zero_alloc_tracker_blocking_and_hotpath_timing() {
    let engine = MustEngine::new();
    let mut shield = MustShieldEngine::new("1.1.0");
    for i in 0..5_000 {
        shield.add_custom_domain(&format!("tracker-{}.ads.example", i));
    }

    // Correctness across subdomains, ports, uppercase, and paths
    assert!(engine.should_block_request("https://metrics.doubleclick.net/collect"));
    assert!(engine.should_block_request("https://SUB.ADSERVICE.GOOGLE.COM:443/ads.js"));
    assert!(!engine.should_block_request("https://www.wikipedia.org/wiki/Rust"));

    assert!(shield.should_block("https://sub.tracker-4999.ads.example/pixel.gif"));
    assert!(shield.should_block("https://example.org/telemetry/ping"));
    assert!(!shield.should_block("https://duckduckgo.com/?q=ilpanda"));

    // Fast-path strip_tracking_parameters avoids corrupting clean URLs
    let clean = "https://example.org/docs/guide";
    assert_eq!(MustEngine::strip_tracking_parameters(clean), clean);
    let dirty = "https://example.org/item?id=99&utm_source=x&FBCLID=abc&spm=1";
    assert_eq!(
        MustEngine::strip_tracking_parameters(dirty),
        "https://example.org/item?id=99"
    );

    // Measure 10,000 lookups via Instant + black_box (no absurdly tight CI timing flakiness, verifies sub-ms average)
    let start = Instant::now();
    let mut hits = 0usize;
    for i in 0..10_000 {
        let u = if i % 2 == 0 {
            "https://sub.tracker-2500.ads.example/page"
        } else {
            "https://docs.rs/crates/must-engine"
        };
        if black_box(shield.should_block(black_box(u))) {
            hits += 1;
        }
    }
    let elapsed = start.elapsed();
    assert_eq!(hits, 5_000);
    assert!(
        elapsed.as_millis() < 1000,
        "10k shield lookups took unusually long: {:?}",
        elapsed
    );
}
