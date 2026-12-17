use must_extensions::{matches_url_pattern, ExtensionSource, MustExtensionManager};

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

/// Builds a valid uncompressed (Stored) ZIP archive in memory for testing .xpi / .crx loading
fn build_stored_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut central = Vec::new();

    for (name, data) in entries {
        let offset = out.len() as u32;
        let c = crc32(data);
        let len = data.len() as u32;
        let name_bytes = name.as_bytes();
        let nlen = name_bytes.len() as u16;

        // Local file header
        out.extend_from_slice(b"PK\x03\x04");
        out.extend_from_slice(&20u16.to_le_bytes()); // version
        out.extend_from_slice(&0u16.to_le_bytes()); // flags
        out.extend_from_slice(&0u16.to_le_bytes()); // method 0 (stored)
        out.extend_from_slice(&0u16.to_le_bytes()); // time
        out.extend_from_slice(&0u16.to_le_bytes()); // date
        out.extend_from_slice(&c.to_le_bytes());
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&nlen.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name_bytes);
        out.extend_from_slice(data);

        // Central directory header
        central.extend_from_slice(b"PK\x01\x02");
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&c.to_le_bytes());
        central.extend_from_slice(&len.to_le_bytes());
        central.extend_from_slice(&len.to_le_bytes());
        central.extend_from_slice(&nlen.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u32.to_le_bytes());
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(name_bytes);
    }

    let cd_offset = out.len() as u32;
    let cd_size = central.len() as u32;
    out.extend_from_slice(&central);

    // EOCD
    out.extend_from_slice(b"PK\x05\x06");
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());

    out
}

fn wrap_crx3(zip_bytes: &[u8]) -> Vec<u8> {
    let header = b"CRX3_HEADER_MOCK";
    let mut out = Vec::new();
    out.extend_from_slice(b"Cr24");
    out.extend_from_slice(&3u32.to_le_bytes());
    out.extend_from_slice(&(header.len() as u32).to_le_bytes());
    out.extend_from_slice(header);
    out.extend_from_slice(zip_bytes);
    out
}

#[test]
fn test_install_chrome_crx_and_firefox_xpi() {
    let tmp = tempfile::tempdir().unwrap();
    let ext_root = tmp.path().join("extensions");
    let mut mgr = MustExtensionManager::new(ext_root);

    // 1. Install Chrome MV3 .crx
    let chrome_manifest = br#"{
      "manifest_version": 3,
      "name": "Dark Reader Test Chrome",
      "version": "4.9.0",
      "description": "Chrome MV3 extension",
      "permissions": ["storage"],
      "content_scripts": [{
        "matches": ["https://*.example.com/*"],
        "css": ["style.css"],
        "js": ["content.js"],
        "run_at": "document_end"
      }]
    }"#;
    let chrome_zip = build_stored_zip(&[
        ("manifest.json", chrome_manifest),
        ("style.css", b"body { background: #111; }"),
        ("content.js", b"console.log('chrome-ext-ok');"),
    ]);
    let crx_path = tmp.path().join("darkreader.crx");
    std::fs::write(&crx_path, wrap_crx3(&chrome_zip)).unwrap();

    let chrome_ext = mgr.install_from_path(&crx_path).unwrap();
    assert_eq!(chrome_ext.source, ExtensionSource::ChromeCrx);
    assert_eq!(chrome_ext.manifest_version, 3);

    // 2. Install Firefox MV2 .xpi with Gecko ID
    let firefox_manifest = br#"{
      "manifest_version": 2,
      "name": "Privacy Helper Firefox",
      "version": "2.1.0",
      "browser_specific_settings": {
        "gecko": { "id": "privacy-helper@d4ruerk.org" }
      },
      "content_scripts": [{
        "matches": ["<all_urls>"],
        "js": ["ff.js"],
        "run_at": "document_start"
      }]
    }"#;
    let xpi_path = tmp.path().join("privacy.xpi");
    std::fs::write(
        &xpi_path,
        build_stored_zip(&[
            ("manifest.json", firefox_manifest),
            ("ff.js", b"console.log('firefox-ext-ok');"),
        ]),
    )
    .unwrap();

    let ff_ext = mgr.install_from_path(&xpi_path).unwrap();
    assert_eq!(ff_ext.source, ExtensionSource::FirefoxXpi);
    assert_eq!(ff_ext.id, "privacy-helper@d4ruerk.org");

    // 3. Verify injections for matching URL include chrome.*/browser.* shim + CSS + JS
    let bundle = mgr.get_injections_for_url("https://docs.example.com/page");
    assert_eq!(bundle.css.len(), 1);
    assert!(bundle.css[0].contains("#111"));
    assert!(bundle
        .js_document_start
        .iter()
        .any(|s| s.contains("window.chrome") && s.contains("window.browser")));
    assert!(bundle
        .js_document_start
        .iter()
        .any(|s| s.contains("firefox-ext-ok")));
    assert!(bundle
        .js_document_end
        .iter()
        .any(|s| s.contains("chrome-ext-ok")));

    // 4. Disable Chrome extension -> only Firefox injects
    mgr.set_enabled(&chrome_ext.id, false).unwrap();
    let bundle2 = mgr.get_injections_for_url("https://docs.example.com/page");
    assert!(bundle2.css.is_empty());
    assert!(bundle2
        .js_document_start
        .iter()
        .any(|s| s.contains("firefox-ext-ok")));

    // 5. Native Must Shield cannot be uninstalled
    assert!(mgr.uninstall("must-shield-native@ilpanda").is_err());

    // 6. Uninstall user extension succeeds
    mgr.uninstall(&chrome_ext.id).unwrap();
    assert!(!mgr.list_extensions().iter().any(|e| e.id == chrome_ext.id));
}

#[test]
fn test_locales_globs_and_dnr_blocking() {
    let tmp = tempfile::tempdir().unwrap();
    let mut mgr = MustExtensionManager::new(tmp.path().join("exts"));

    let manifest = br#"{
      "manifest_version": 3,
      "name": "__MSG_extName__",
      "description": "__MSG_extDesc__",
      "version": "1.0.0",
      "default_locale": "en",
      "permissions": ["declarativeNetRequest", "storage"],
      "declarative_net_request": {
        "rule_resources": [{ "id": "ruleset_1", "enabled": true, "path": "rules.json" }]
      },
      "content_scripts": [{
        "matches": ["https://*.news.test/*"],
        "include_globs": ["*/article/*"],
        "exclude_globs": ["*/article/skip*"],
        "js": ["reader.js"],
        "all_frames": true
      }]
    }"#;
    let it_msgs = br#"{
      "extName": { "message": "Lettore Pulito" },
      "extDesc": { "message": "Blocca tracker locali" }
    }"#;
    let rules = br#"[
      { "id": 1, "action": { "type": "block" }, "condition": { "urlFilter": "||ads.news.test^" } }
    ]"#;

    let crx = tmp.path().join("dnr.crx");
    std::fs::write(
        &crx,
        wrap_crx3(&build_stored_zip(&[
            ("manifest.json", manifest),
            ("_locales/it/messages.json", it_msgs),
            ("rules.json", rules),
            (
                "reader.js",
                b"console.log(chrome.i18n.getMessage('extName'));",
            ),
        ])),
    )
    .unwrap();

    let installed = mgr.install_from_path(&crx).unwrap();
    assert_eq!(installed.name, "Lettore Pulito");
    assert_eq!(installed.description, "Blocca tracker locali");
    assert_eq!(mgr.dnr_rule_count(), 1);
    assert!(mgr.should_block_url_by_extensions("https://ads.news.test/banner.js"));
    assert!(!mgr.should_block_url_by_extensions("https://www.news.test/article/1"));

    let hit = mgr.get_injections_for_url("https://www.news.test/article/1");
    assert_eq!(hit.js_document_end.len(), 1);
    assert_eq!(hit.js_end_all_frames, vec![true]);

    let miss_glob = mgr.get_injections_for_url("https://www.news.test/article/skip-this");
    assert!(miss_glob.js_document_end.is_empty());
}

#[test]
fn test_url_match_patterns() {
    assert!(matches_url_pattern(
        "<all_urls>",
        "https://github.com/d4ruerk"
    ));
    assert!(!matches_url_pattern("<all_urls>", "panda://settings"));
    assert!(matches_url_pattern(
        "*://*.google.com/*",
        "https://mail.google.com/mail/u/0/"
    ));
    assert!(matches_url_pattern(
        "*://*.google.com/*",
        "http://google.com/"
    ));
    assert!(!matches_url_pattern(
        "https://github.com/*",
        "http://github.com/d4ruerk"
    ));
}
