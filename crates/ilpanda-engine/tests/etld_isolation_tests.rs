use ilpanda_engine::{psl, OriginSiteIsolator};

#[test]
fn test_etld_isolation_multi_level_tlds_and_private_suffixes() {
    // Public multi-level TLDs (.co.uk, .com.au) must NOT collide
    assert_ne!(
        OriginSiteIsolator::container_id_for("Personal", "https://a.example.co.uk"),
        OriginSiteIsolator::container_id_for("Personal", "https://b.other.co.uk")
    );
    assert_ne!(
        OriginSiteIsolator::container_id_for("Personal", "https://shop.alpha.com.au"),
        OriginSiteIsolator::container_id_for("Personal", "https://shop.beta.com.au")
    );

    // PRIVATE PSL entries (.github.io, .blogspot.com) must isolate distinct tenants
    assert_ne!(
        OriginSiteIsolator::container_id_for("Personal", "https://alice.github.io"),
        OriginSiteIsolator::container_id_for("Personal", "https://bob.github.io")
    );
    assert_ne!(
        OriginSiteIsolator::container_id_for("Personal", "https://one.blogspot.com"),
        OriginSiteIsolator::container_id_for("Personal", "https://two.blogspot.com")
    );

    // Same-site subdomains share the same site container (same space + scheme + eTLD+1)
    assert_eq!(
        OriginSiteIsolator::container_id_for("Personal", "https://docs.github.com/en"),
        OriginSiteIsolator::container_id_for("Personal", "https://gist.github.com/d4ruerk")
    );
}

#[test]
fn test_ip_literals_stay_intact_and_never_collide() {
    let k1 = OriginSiteIsolator::extract_origin_key("http://10.0.1.5:8080/admin");
    let k2 = OriginSiteIsolator::extract_origin_key("http://192.168.1.5/login");
    assert_eq!(k1, "http://ip4:10.0.1.5");
    assert_eq!(k2, "http://ip4:192.168.1.5");
    assert_ne!(
        OriginSiteIsolator::container_id_for("Personal", "http://10.0.1.5"),
        OriginSiteIsolator::container_id_for("Personal", "http://192.168.1.5")
    );

    let v6_a = OriginSiteIsolator::container_id_for("Personal", "http://[2001:db8::1]/");
    let v6_b = OriginSiteIsolator::container_id_for("Personal", "http://[2001:db8::2]/");
    assert_ne!(v6_a, v6_b);
}

#[test]
fn test_psl1_schemeful_and_psl2_trailing_dot_and_psl3_opaque() {
    // PSL-1: http vs https must NOT collide
    assert_ne!(
        OriginSiteIsolator::container_id_for("Personal", "http://example.co.uk/a"),
        OriginSiteIsolator::container_id_for("Personal", "https://example.co.uk/a")
    );

    // Port ignored for site equality per WHATWG obtain-a-site
    assert_eq!(
        OriginSiteIsolator::container_id_for("Personal", "https://example.co.uk:443/"),
        OriginSiteIsolator::container_id_for("Personal", "https://example.co.uk:8443/")
    );

    // PSL-2: Trailing dot preserved as distinct
    assert_ne!(
        OriginSiteIsolator::container_id_for("Personal", "https://example.com."),
        OriginSiteIsolator::container_id_for("Personal", "https://example.com")
    );

    // PSL-3: Opaque origins never share a global bucket
    let o1 = OriginSiteIsolator::container_id_for("Personal", "about:blank");
    let o2 = OriginSiteIsolator::container_id_for("Personal", "about:blank");
    let o3 = OriginSiteIsolator::container_id_for("Personal", "data:text/html,hi");
    let o4 = OriginSiteIsolator::container_id_for("Personal", "file:///etc/passwd");
    let o5 = OriginSiteIsolator::container_id_for("Personal", "not a valid url");
    assert_ne!(o1, o2);
    assert_ne!(o2, o3);
    assert_ne!(o3, o4);
    assert_ne!(o4, o5);
}

#[test]
fn test_idn_punycode_wildcard_and_fs_safe_ids() {
    // IDN and Punycode resolve to identical container IDs
    assert_eq!(
        OriginSiteIsolator::container_id_for("Work", "https://sub.münchen.de"),
        OriginSiteIsolator::container_id_for("Work", "https://sub.xn--mnchen-3ya.de")
    );

    // Wildcard + exception (*.ck / !www.ck)
    assert_eq!(
        psl::registrable_domain("www.ck"),
        Some("www.ck".to_string())
    );
    assert_eq!(psl::registrable_domain("test.ck"), None);
    assert_eq!(
        psl::registrable_domain("sub.test.ck"),
        Some("sub.test.ck".to_string())
    );

    // Container IDs are strictly filesystem-safe
    let cid = OriginSiteIsolator::container_id_for("Work Space/1", "https://[::1]:8080/test");
    assert!(
        cid.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'),
        "Container ID must be filesystem-safe, got: {}",
        cid
    );
}
