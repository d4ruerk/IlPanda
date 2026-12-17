# WebExtension Compatibility (`must-extensions` — v1.1.0)

`crates/must-extensions` (`#![forbid(unsafe_code)]`) provides a clean-room Rust unpacker and content-injection runtime for Chrome (`.crx` CRX2/CRX3, MV2/MV3) and Firefox (`.xpi`) packages.

## Currently Supported
- Pure-Rust ZIP (Stored + Deflate RFC 1951) and CRX2/CRX3 header parsing.
- Hardened unpacking: path-traversal rejection, symlink blocking, and pre-decompression ZIP-bomb caps.
- Manifest V2 / V3 `content_scripts` URL match pattern evaluation (`<all_urls>`, `*://*.example.com/*`, path globs).
- Declarative CSS and `document_start` / `document_end` JS injection with unified `chrome.*` / `browser.*` runtime shim.
- Basic `declarativeNetRequest` / host blocking hook integration.

## Current Limitations (Honest Status `R4`)
- Full persistent background service workers, WebRequest blocking mutation hooks, and complete `chrome.tabs` / `chrome.storage.sync` multi-window APIs are not yet implemented and remain planned for future Extension Host phases.
