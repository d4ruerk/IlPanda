# WebExtension Compatibility (`must-extensions` — v1.1.3)

`crates/must-extensions` (`#![forbid(unsafe_code)]`) provides a clean-room Rust unpacker and content-injection runtime for Chrome (`.crx` CRX2/CRX3, MV2/MV3) and Firefox (`.xpi`) packages.

## Currently Supported
- Pure-Rust ZIP (Stored + Deflate RFC 1951) and CRX2/CRX3 header parsing with IEEE CRC32 + uncompressed-size verification.
- Hardened unpacking: path-traversal rejection, ZIP64/multi-disk/symlink blocking, atomic staging install, CRX public-key SHA-256 takeover guard, and pre-decompression ZIP-bomb caps.
- Manifest V2 / V3 `content_scripts` URL match pattern evaluation (`<all_urls>`, `*://*.example.com/*`, path globs).
- Declarative CSS and `document_start` / `document_end` JS injection executed inside the isolated WebKit script world `ilpanda_ext` (separated from the page's main JavaScript world).
- Manifest V3 `declarativeNetRequest` `resourceTypes` parsing compiled natively to `WebKitUserContentFilterStore` rulesets (`applies_to_main_frame` opt-in).

## Current Limitations (Honest Status `R4`)
- Full persistent background service workers, WebRequest blocking mutation hooks, and complete `chrome.tabs` / `chrome.storage.sync` multi-window APIs are not yet implemented and remain planned for future Extension Host phases.
