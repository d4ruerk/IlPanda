#![forbid(unsafe_code)]

//! Must Browser Architecture Engine (Pure Rust)
//!
//! "Must" is IlPanda's original clean-room browser architecture engineered by `d4ruerk`
//! from official public web standards (WHATWG URL & Origins, Public Suffix List, RFCs).
//!
//! Copyright (C) 2026 d4ruerk <https://github.com/d4ruerk/IlPanda>
//! Licensed under the GNU General Public License v3.0.

pub mod psl;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
use url::{Host, Url};

/// Architectural policies enforced by the Must Engine
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub enum MustPolicy {
    /// Zero telemetry or background phone-home pings
    ZeroTelemetry,
    /// Upgrade insecure HTTP navigation to HTTPS automatically
    HttpsOnlyUpgrade,
    /// Randomize canvas/audio/hardware fingerprints per session
    AntiFingerprinting,
    /// Strip invasive query parameters (utm_*, fbclid, gclid, etc.)
    StripTrackingParams,
    /// Isolate memory/containers per (space_id, eTLD+1 origin)
    OriginSiteIsolation,
    /// Keep RAM minimal by disabling page back/forward RAM cache
    ZeroPageCache,
    /// Block third-party ad & tracker networks natively
    BlockThirdPartyTrackers,
}

#[derive(Debug, Clone, PartialEq)]
pub enum TabState {
    Active,
    Inactive {
        last_interaction: Instant,
    },
    Suspended {
        suspended_at: Instant,
        title: String,
        url: String,
        scroll_y: u32,
    },
}

/// A tab managed by the Must Engine
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MustTab {
    pub id: String,
    pub title: String,
    pub current_url: String,
    pub favicon_url: Option<String>,
    pub space_id: String,
    pub is_pinned: bool,
    pub container_id: String,
    pub tab_group: Option<String>,
    #[serde(skip, default = "default_tab_state")]
    pub state: TabState,
    pub estimated_memory_kb: usize,
}

/// Backward-compatible alias
pub type EngineTab = MustTab;

fn default_tab_state() -> TabState {
    TabState::Active
}

impl MustTab {
    pub fn new(
        id: impl Into<String>,
        title: impl Into<String>,
        url: impl Into<String>,
        space_id: impl Into<String>,
    ) -> Self {
        let url_str = url.into();
        let space = space_id.into();
        let container_id = OriginSiteIsolator::container_id_for(&space, &url_str);
        Self {
            id: id.into(),
            title: title.into(),
            current_url: url_str,
            favicon_url: None,
            space_id: space,
            is_pinned: false,
            container_id,
            tab_group: None,
            state: TabState::Active,
            estimated_memory_kb: 24 * 1024,
        }
    }
}

static NEXT_OPAQUE_SITE_ID: AtomicU64 = AtomicU64::new(1);

/// Assigns deterministic per-(space, scheme, eTLD+1/host) container IDs so unrelated sites never share sandbox state.
/// Implements schemeful site isolation (PSL-1..4):
/// - PSL-1: Key includes scheme (`http` != `https`).
/// - PSL-2: Trailing dot is preserved as distinct (`example.com.` != `example.com`).
/// - PSL-3: Opaque origins (`about:blank`, `data:`, `file://`, malformed) never share a bucket.
/// - PSL-4: Uses canonical Public Suffix List (ICANN + PRIVATE) + IPv4/IPv6 integrity.
pub struct OriginSiteIsolator;

impl OriginSiteIsolator {
    /// Extracts a schemeful site key: `<scheme>://<registrable-or-ip>` or unique `opaque-<id>`.
    pub fn extract_origin_key(raw_url: &str) -> String {
        let trimmed = raw_url.trim();
        if trimmed.starts_with("panda://") {
            return "panda://internal.panda".to_string();
        }
        if let Ok(parsed) = Url::parse(trimmed) {
            let scheme = parsed.scheme().to_ascii_lowercase();
            // File, data, blob, javascript, about, etc. yield unique opaque sites (PSL-3)
            if matches!(
                scheme.as_str(),
                "file" | "data" | "about" | "blob" | "javascript"
            ) {
                let id = NEXT_OPAQUE_SITE_ID.fetch_add(1, Ordering::Relaxed);
                return format!("opaque-{}", id);
            }
            match parsed.host() {
                Some(Host::Ipv4(ip)) => {
                    return format!("{}://ip4:{}", scheme, ip);
                }
                Some(Host::Ipv6(ip)) => {
                    return format!("{}://ip6:{}", scheme, ip);
                }
                Some(Host::Domain(dom)) => {
                    if let Some(ascii_dom) = psl::to_ascii_host(dom) {
                        // Preserve trailing dot distinction (PSL-2)
                        let site_host =
                            psl::registrable_domain_ascii(&ascii_dom).unwrap_or(ascii_dom);
                        return format!("{}://{}", scheme, site_host);
                    }
                }
                None => {}
            }
        }
        let id = NEXT_OPAQUE_SITE_ID.fetch_add(1, Ordering::Relaxed);
        format!("opaque-{}", id)
    }

    /// Generates a filesystem-safe container identifier for `(space_id, raw_url)`.
    pub fn container_id_for(space_id: &str, raw_url: &str) -> String {
        let origin = Self::extract_origin_key(raw_url);
        let mut hasher = Sha256::new();
        hasher.update(space_id.as_bytes());
        hasher.update(b"|");
        hasher.update(origin.as_bytes());
        let digest = format!("{:x}", hasher.finalize());
        let slug: String = origin
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' {
                    c
                } else {
                    '_'
                }
            })
            .take(48)
            .collect();
        format!("must-{}-{}", slug.trim_matches('_'), &digest[..12])
    }
}

/// Generates anti-fingerprinting & privacy hardening JS payload (Fortress Shield)
pub struct MustAntiFingerprintEngine;

impl MustAntiFingerprintEngine {
    /// Standardized desktop User-Agent preventing OS/GPU/distro tagging while keeping full site compatibility
    pub const NORMALIZED_USER_AGENT: &'static str =
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Safari/605.1.15";

    pub fn build_protection_script(anti_fingerprint: bool, block_webrtc_leak: bool) -> String {
        Self::build_fortress_script(anti_fingerprint, block_webrtc_leak, true, true)
    }

    pub fn build_fortress_script(
        anti_fingerprint: bool,
        block_webrtc_leak: bool,
        normalize_ua: bool,
        anti_audio_fp: bool,
    ) -> String {
        let mut js = String::with_capacity(4096);
        js.push_str("// Must Engine Fortress Anti-Fingerprinting Shield\n");

        if normalize_ua {
            js.push_str(&format!(
                r#"(function(){{
  try {{
    const ua = "{ua}";
    Object.defineProperty(navigator, 'userAgent', {{ get: () => ua, configurable: true }});
    Object.defineProperty(navigator, 'appVersion', {{ get: () => ua.replace('Mozilla/', ''), configurable: true }});
    Object.defineProperty(navigator, 'platform', {{ get: () => 'Linux x86_64', configurable: true }});
    Object.defineProperty(navigator, 'vendor', {{ get: () => 'Apple Computer, Inc.', configurable: true }});
    Object.defineProperty(navigator, 'webdriver', {{ get: () => false, configurable: true }});
    if ('userAgentData' in navigator) {{
      const fakeUAData = {{
        brands: [{{ brand: 'Not(A:Brand', version: '99' }}, {{ brand: 'Safari', version: '17' }}],
        mobile: false,
        platform: 'Linux',
        getHighEntropyValues: async (hints) => ({{
          brands: [{{ brand: 'Safari', version: '17' }}],
          mobile: false,
          platform: 'Linux',
          architecture: 'x86',
          bitness: '64',
          platformVersion: '6.0.0',
          uaFullVersion: '17.0'
        }})
      }};
      Object.defineProperty(navigator, 'userAgentData', {{ get: () => fakeUAData, configurable: true }});
    }}
  }} catch(e) {{}}
}})();
"#,
                ua = Self::NORMALIZED_USER_AGENT
            ));
        }

        if anti_audio_fp {
            // Defends against silent AudioContext / OfflineAudioContext fingerprinting (e.g. AliExpress vector)
            js.push_str(
                r#"(function(){
  try {
    const noiseSeed = (Math.random() - 0.5) * 1e-6;
    if (window.AudioBuffer && AudioBuffer.prototype.getChannelData) {
      const origGetChannel = AudioBuffer.prototype.getChannelData;
      AudioBuffer.prototype.getChannelData = function(channel) {
        const arr = origGetChannel.apply(this, arguments);
        if (arr && arr.length > 0 && !arr.__mustProtected) {
          arr[0] = arr[0] + noiseSeed;
          if (arr.length > 17) arr[17] = arr[17] - noiseSeed;
          try { Object.defineProperty(arr, '__mustProtected', { value: true }); } catch(_){}
        }
        return arr;
      };
    }
    if (window.AnalyserNode && AnalyserNode.prototype.getFloatFrequencyData) {
      const origFreq = AnalyserNode.prototype.getFloatFrequencyData;
      AnalyserNode.prototype.getFloatFrequencyData = function(array) {
        origFreq.apply(this, arguments);
        if (array && array.length > 0) array[0] += noiseSeed * 10;
      };
    }
  } catch(e) {}
})();
"#,
            );
        }

        let noise_seed = {
            let mut b = [0u8; 4];
            let _ = must_sys::random::fill_os_random(&mut b);
            u32::from_le_bytes(b)
        };
        let canvas_alpha = format!("0.00{}", (noise_seed % 7) + 1);
        let xor_mask = ((noise_seed >> 8) % 3 + 1) as u8;

        if anti_fingerprint {
            js.push_str(&format!(
                r#"(function(){{
  try {{
    Object.defineProperty(navigator, 'deviceMemory', {{ get: () => 4, configurable: true }});
    Object.defineProperty(navigator, 'hardwareConcurrency', {{ get: () => 4, configurable: true }});
    Object.defineProperty(navigator, 'maxTouchPoints', {{ get: () => 0, configurable: true }});

    // Preserve native-like Function.prototype.toString for wrapped getters/APIs
    const origToString = Function.prototype.toString;
    const maskedFns = new WeakSet();
    Function.prototype.toString = function() {{
      if (maskedFns.has(this)) {{
        const name = this.name ? this.name : '';
        return 'function ' + name + '() {{ [native code] }}';
      }}
      return origToString.apply(this, arguments);
    }};

    // Canvas 2D per-session CSPRNG subtle noise across toDataURL & getImageData
    const origToDataURL = HTMLCanvasElement.prototype.toDataURL;
    HTMLCanvasElement.prototype.toDataURL = function() {{
      const ctx = this.getContext('2d');
      if (ctx && this.width > 0 && this.height > 0) {{
        try {{ ctx.fillStyle = 'rgba(255,255,255,{canvas_alpha})'; ctx.fillRect(0, 0, 1, 1); }} catch(e) {{}}
      }}
      return origToDataURL.apply(this, arguments);
    }};
    maskedFns.add(HTMLCanvasElement.prototype.toDataURL);

    if (window.CanvasRenderingContext2D && CanvasRenderingContext2D.prototype.getImageData) {{
      const origGetImageData = CanvasRenderingContext2D.prototype.getImageData;
      CanvasRenderingContext2D.prototype.getImageData = function() {{
        const img = origGetImageData.apply(this, arguments);
        if (img && img.data && img.data.length >= 4) {{
          img.data[0] = img.data[0] ^ {xor_mask};
        }}
        return img;
      }};
      maskedFns.add(CanvasRenderingContext2D.prototype.getImageData);
    }}

    // WebGL unmasked GPU vendor/renderer normalization
    const patchGL = (proto) => {{
      if (!proto || !proto.getParameter) return;
      const origGetParam = proto.getParameter;
      proto.getParameter = function(param) {{
        if (param === 37445) return 'Mesa';
        if (param === 37446) return 'Mesa Intel(R) UHD Graphics';
        return origGetParam.apply(this, arguments);
      }};
    }};
    if (window.WebGLRenderingContext) patchGL(WebGLRenderingContext.prototype);
    if (window.WebGL2RenderingContext) patchGL(WebGL2RenderingContext.prototype);

    // SpeechSynthesis voices standardization
    if (window.speechSynthesis && window.speechSynthesis.getVoices) {{
      window.speechSynthesis.getVoices = () => [];
    }}

    // Battery Status API constant neutral profile
    if (navigator.getBattery) {{
      navigator.getBattery = async () => ({{
        charging: true, chargingTime: 0, dischargingTime: Infinity, level: 0.85,
        addEventListener: () => {{}}, removeEventListener: () => {{}}
      }});
    }}

    // Performance.now timing quantization (0.1ms) against timing side-channels
    if (window.performance && performance.now) {{
      const origNow = performance.now.bind(performance);
      performance.now = () => Math.round(origNow() * 10) / 10;
    }}

    // MediaDevices label scrubbing
    if (navigator.mediaDevices && navigator.mediaDevices.enumerateDevices) {{
      const origEnum = navigator.mediaDevices.enumerateDevices.bind(navigator.mediaDevices);
      navigator.mediaDevices.enumerateDevices = async () => {{
        const list = await origEnum();
        return list.map((d, i) => ({{ deviceId: 'must-' + i, groupId: 'must-grp', kind: d.kind, label: '' }}));
      }};
    }}
  }} catch(e) {{}}
}})();
"#,
                canvas_alpha = canvas_alpha,
                xor_mask = xor_mask
            ));
        }

        if block_webrtc_leak {
            js.push_str(
                r#"(function(){
  try {
    if (window.RTCPeerConnection) {
      const Orig = window.RTCPeerConnection;
      window.RTCPeerConnection = function(cfg) {
        const c = cfg || {};
        c.iceTransportPolicy = 'relay';
        return new Orig(c);
      };
    }
  } catch(e) {}
})();
"#,
            );
        }
        js
    }
}

/// Priority classes for Must's multi-process tab container scheduler (low-RAM + smooth foreground).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum ContainerPriority {
    Foreground = 0,
    VisibleMedia = 1,
    BackgroundThrottled = 2,
    Frozen = 3,
    Discarded = 4,
}

/// Metadata tracking an active isolated process container in the Must Scheduler.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IsolatedContainerRecord {
    pub container_id: String,
    pub profile_id: String,
    pub space_id: String,
    pub origin_key: String,
    pub priority: ContainerPriority,
    pub estimated_ram_mb: usize,
    pub has_active_media: bool,
    pub last_active_seq: u64,
}

/// Schedules process containers by `(profile_id, space_id, origin_key)` and enforces memory caps.
pub struct MustProcessScheduler {
    containers: HashMap<String, IsolatedContainerRecord>,
    seq_counter: u64,
}

impl Default for MustProcessScheduler {
    fn default() -> Self {
        Self::new()
    }
}

impl MustProcessScheduler {
    pub fn new() -> Self {
        Self {
            containers: HashMap::new(),
            seq_counter: 0,
        }
    }

    /// Strict Must process-sharing invariant: containers share a renderer process ONLY when
    /// profile, workspace, and eTLD+1 origin all match.
    pub fn can_share_process(a: &IsolatedContainerRecord, b: &IsolatedContainerRecord) -> bool {
        a.profile_id == b.profile_id && a.space_id == b.space_id && a.origin_key == b.origin_key
    }

    pub fn schedule_navigation(
        &mut self,
        profile_id: &str,
        space_id: &str,
        raw_url: &str,
        estimated_ram_mb: usize,
    ) -> &IsolatedContainerRecord {
        self.seq_counter = self.seq_counter.saturating_add(1);
        let origin_key = OriginSiteIsolator::extract_origin_key(raw_url);
        let composite_key = format!("{}::{}::{}", profile_id, space_id, origin_key);
        let container_id =
            OriginSiteIsolator::container_id_for(&format!("{}:{}", profile_id, space_id), raw_url);

        for rec in self.containers.values_mut() {
            if rec.priority == ContainerPriority::Foreground {
                rec.priority = if rec.has_active_media {
                    ContainerPriority::VisibleMedia
                } else {
                    ContainerPriority::BackgroundThrottled
                };
            }
        }

        let seq = self.seq_counter;
        self.containers
            .entry(composite_key)
            .and_modify(|r| {
                r.priority = ContainerPriority::Foreground;
                r.last_active_seq = seq;
                if estimated_ram_mb > 0 {
                    r.estimated_ram_mb = estimated_ram_mb;
                }
            })
            .or_insert_with(|| IsolatedContainerRecord {
                container_id,
                profile_id: profile_id.to_string(),
                space_id: space_id.to_string(),
                origin_key,
                priority: ContainerPriority::Foreground,
                estimated_ram_mb: estimated_ram_mb.max(24),
                has_active_media: false,
                last_active_seq: seq,
            })
    }

    /// Freezes or discards lowest-priority containers when total estimated RAM exceeds `max_ram_mb`.
    pub fn enforce_memory_budget(&mut self, max_ram_mb: usize) -> Vec<String> {
        let mut total_mb: usize = self
            .containers
            .values()
            .filter(|c| c.priority != ContainerPriority::Discarded)
            .map(|c| c.estimated_ram_mb)
            .sum();
        if total_mb <= max_ram_mb {
            return Vec::new();
        }

        let mut victims: Vec<(String, u64)> = self
            .containers
            .iter()
            .filter(|(_, c)| {
                c.priority == ContainerPriority::BackgroundThrottled
                    || c.priority == ContainerPriority::Frozen
            })
            .map(|(k, c)| (k.clone(), c.last_active_seq))
            .collect();
        victims.sort_by_key(|(_, seq)| *seq);

        let mut downgraded = Vec::new();
        for (key, _) in victims {
            if total_mb <= max_ram_mb {
                break;
            }
            if let Some(c) = self.containers.get_mut(&key) {
                if c.priority == ContainerPriority::BackgroundThrottled {
                    c.priority = ContainerPriority::Frozen;
                    let saved = c.estimated_ram_mb.saturating_sub(8);
                    c.estimated_ram_mb = 8;
                    total_mb = total_mb.saturating_sub(saved);
                    downgraded.push(c.container_id.clone());
                } else if c.priority == ContainerPriority::Frozen {
                    c.priority = ContainerPriority::Discarded;
                    let saved = c.estimated_ram_mb;
                    c.estimated_ram_mb = 0;
                    total_mb = total_mb.saturating_sub(saved);
                    downgraded.push(c.container_id.clone());
                }
            }
        }
        downgraded
    }

    pub fn active_container_count(&self) -> usize {
        self.containers
            .values()
            .filter(|c| c.priority != ContainerPriority::Discarded)
            .count()
    }
}

/// Decision produced by MustNetworkPipeline for any navigation or sub-resource URI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetworkDecision {
    Allow(String),
    Redirect {
        from: String,
        to: String,
        reason: String,
    },
    Block {
        url: String,
        reason: String,
    },
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct MustPipelineStats {
    pub requests_inspected: u64,
    pub blocked_by_shield: u64,
    pub blocked_by_extensions: u64,
    pub blocked_dangerous_schemes: u64,
    pub https_upgrades: u64,
    pub tracking_params_stripped: u64,
    pub estimated_bytes_saved: u64,
}

/// Unified Rust request-evaluation stage combining scheme guards, HTTPS-Only,
/// tracking parameter stripping, Must Shield, and Chrome/Firefox DNR rules.
pub struct MustNetworkPipeline {
    shield: MustShieldEngine,
    stats: MustPipelineStats,
}

impl Default for MustNetworkPipeline {
    fn default() -> Self {
        Self::new()
    }
}

impl MustNetworkPipeline {
    pub fn new() -> Self {
        Self {
            shield: MustShieldEngine::new("1.1.0"),
            stats: MustPipelineStats::default(),
        }
    }

    pub fn stats(&self) -> &MustPipelineStats {
        &self.stats
    }

    pub fn evaluate_navigation<F>(
        &mut self,
        raw_url: &str,
        https_only: bool,
        strip_tracking: bool,
        shield_enabled: bool,
        external_extension_block: F,
    ) -> NetworkDecision
    where
        F: Fn(&str) -> bool,
    {
        self.stats.requests_inspected = self.stats.requests_inspected.saturating_add(1);
        let trimmed = raw_url.trim();
        let canonical_scheme: String = trimmed
            .chars()
            .filter(|c| !c.is_control() && !c.is_whitespace())
            .collect::<String>()
            .to_ascii_lowercase();

        // Guard against executable/script navigation payloads even when obfuscated with control/whitespace chars
        if canonical_scheme.starts_with("javascript:")
            || canonical_scheme.starts_with("vbscript:")
            || canonical_scheme.starts_with("data:text/html")
            || canonical_scheme.starts_with("data:image/svg+xml")
        {
            self.stats.blocked_dangerous_schemes =
                self.stats.blocked_dangerous_schemes.saturating_add(1);
            return NetworkDecision::Block {
                url: trimmed.to_string(),
                reason: "Blocked unsafe executable URI scheme".to_string(),
            };
        }

        let routed = MustEngine::normalize_and_route_url(trimmed);
        if routed.starts_with("panda://") {
            return NetworkDecision::Allow(routed);
        }

        if shield_enabled && self.shield.should_block_top_level(&routed) {
            self.stats.blocked_by_shield = self.stats.blocked_by_shield.saturating_add(1);
            self.stats.estimated_bytes_saved =
                self.stats.estimated_bytes_saved.saturating_add(32_768);
            return NetworkDecision::Block {
                url: routed,
                reason: "Blocked by AdBlock".to_string(),
            };
        }

        if external_extension_block(&routed) {
            self.stats.blocked_by_extensions = self.stats.blocked_by_extensions.saturating_add(1);
            self.stats.estimated_bytes_saved =
                self.stats.estimated_bytes_saved.saturating_add(24_576);
            return NetworkDecision::Block {
                url: routed,
                reason: "Blocked by WebExtension declarativeNetRequest".to_string(),
            };
        }

        let upgraded = MustEngine::upgrade_https_if_needed(&routed, https_only);
        let did_upgrade = upgraded != routed;
        if did_upgrade {
            self.stats.https_upgrades = self.stats.https_upgrades.saturating_add(1);
        }

        let final_url = if strip_tracking {
            let cleaned = MustEngine::strip_tracking_parameters(&upgraded);
            if cleaned != upgraded {
                self.stats.tracking_params_stripped =
                    self.stats.tracking_params_stripped.saturating_add(1);
            }
            cleaned
        } else {
            upgraded
        };

        if final_url != routed {
            NetworkDecision::Redirect {
                from: routed,
                to: final_url,
                reason: if did_upgrade {
                    "HTTPS-Only + Must hygiene".to_string()
                } else {
                    "Tracking parameter stripped".to_string()
                },
            }
        } else {
            NetworkDecision::Allow(final_url)
        }
    }
}

/// Zero-disk speculative DNS transition predictor (strictly ephemeral in RAM).
pub struct MustSpeculativePreloader {
    transitions: HashMap<String, Vec<String>>,
}

impl Default for MustSpeculativePreloader {
    fn default() -> Self {
        Self::new()
    }
}

impl MustSpeculativePreloader {
    pub fn new() -> Self {
        Self {
            transitions: HashMap::new(),
        }
    }

    pub fn record_transition(&mut self, from_host: &str, to_host: &str) {
        let f = from_host.trim().to_ascii_lowercase();
        let t = to_host.trim().to_ascii_lowercase();
        if f.is_empty() || t.is_empty() || f == t {
            return;
        }
        let targets = self.transitions.entry(f).or_default();
        targets.retain(|h| h != &t);
        targets.insert(0, t);
        if targets.len() > 6 {
            targets.truncate(6);
        }
        if self.transitions.len() > 128 {
            if let Some(oldest_k) = self.transitions.keys().next().cloned() {
                self.transitions.remove(&oldest_k);
            }
        }
    }

    pub fn predict_next_hosts(&self, current_host: &str) -> Vec<String> {
        self.transitions
            .get(&current_host.trim().to_ascii_lowercase())
            .cloned()
            .unwrap_or_default()
    }
}

#[inline]
fn extract_http_host_and_path_fast(url: &str) -> Option<(&str, &str)> {
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))?;
    let sep = rest.find(['/', '\\', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..sep];
    let after_auth = &rest[sep..];
    let path = after_auth.split(['?', '#']).next().unwrap_or("/");
    let host_port = authority.rsplit('@').next().unwrap_or(authority);
    let host = if host_port.starts_with('[') {
        host_port
            .find(']')
            .map(|end| &host_port[..=end])
            .unwrap_or(host_port)
    } else {
        host_port.split(':').next().unwrap_or(host_port)
    }
    .trim_end_matches('.');
    if host.is_empty() {
        None
    } else {
        Some((host, if path.is_empty() { "/" } else { path }))
    }
}

#[inline]
fn host_matches_domain_set(host: &str, set: &HashSet<String>) -> bool {
    if host.bytes().any(|b| b.is_ascii_uppercase()) {
        let lower = host.to_ascii_lowercase();
        let mut slice = lower.as_str();
        loop {
            if set.contains(slice) {
                return true;
            }
            match slice.find('.') {
                Some(dot) => slice = &slice[dot + 1..],
                None => return false,
            }
        }
    } else {
        let mut slice = host;
        loop {
            if set.contains(slice) {
                return true;
            }
            match slice.find('.') {
                Some(dot) => slice = &slice[dot + 1..],
                None => return false,
            }
        }
    }
}

#[inline]
fn is_tracking_param(k: &str) -> bool {
    k.len() >= 2
        && (k.get(..4).is_some_and(|p| p.eq_ignore_ascii_case("utm_"))
            || k.eq_ignore_ascii_case("fbclid")
            || k.eq_ignore_ascii_case("gclid")
            || k.eq_ignore_ascii_case("msclkid")
            || k.eq_ignore_ascii_case("mc_eid")
            || k.eq_ignore_ascii_case("igshid")
            || k.eq_ignore_ascii_case("si")
            || k.eq_ignore_ascii_case("spm")
            || k.eq_ignore_ascii_case("yclid")
            || k.eq_ignore_ascii_case("_hsenc")
            || k.eq_ignore_ascii_case("scm")
            || k.eq_ignore_ascii_case("pvid")
            || k.eq_ignore_ascii_case("algo_pvid")
            || k.eq_ignore_ascii_case("algo_exp_id"))
}

/// Core Must Architecture Engine
pub struct MustEngine {
    active_policies: HashSet<MustPolicy>,
    tracker_domains: HashSet<String>,
    origin_containers: HashMap<String, String>,
    pub scheduler: MustProcessScheduler,
    pub pipeline: MustNetworkPipeline,
    pub preloader: MustSpeculativePreloader,
    pub shield: MustShieldEngine,
}

impl Default for MustEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl MustEngine {
    pub const ARCHITECTURE_NAME: &'static str = "Must";
    pub const ARCHITECTURE_VERSION: &'static str = "1.1.0";

    pub fn new() -> Self {
        let mut policies = HashSet::new();
        policies.insert(MustPolicy::ZeroTelemetry);
        policies.insert(MustPolicy::HttpsOnlyUpgrade);
        policies.insert(MustPolicy::AntiFingerprinting);
        policies.insert(MustPolicy::StripTrackingParams);
        policies.insert(MustPolicy::OriginSiteIsolation);
        policies.insert(MustPolicy::ZeroPageCache);
        policies.insert(MustPolicy::BlockThirdPartyTrackers);

        let mut trackers = HashSet::new();
        for domain in [
            "google-analytics.com",
            "googletagmanager.com",
            "facebook.net",
            "doubleclick.net",
            "adservice.google.com",
            "telemetry.mozilla.org",
            "sb.scorecardresearch.com",
            "connect.facebook.net",
            "bat.bing.com",
            "analytics.tiktok.com",
        ] {
            trackers.insert(domain.to_string());
        }

        Self {
            active_policies: policies,
            tracker_domains: trackers,
            origin_containers: HashMap::new(),
            scheduler: MustProcessScheduler::new(),
            pipeline: MustNetworkPipeline::new(),
            preloader: MustSpeculativePreloader::new(),
            shield: MustShieldEngine::new("1.1.0"),
        }
    }

    pub fn is_policy_active(&self, policy: &MustPolicy) -> bool {
        self.active_policies.contains(policy)
    }

    pub fn active_policies(&self) -> &HashSet<MustPolicy> {
        &self.active_policies
    }

    pub fn register_tab_origin(&mut self, space_id: &str, url: &str) -> String {
        let cid = OriginSiteIsolator::container_id_for(space_id, url);
        let origin = OriginSiteIsolator::extract_origin_key(url);
        self.origin_containers.insert(origin, cid.clone());
        cid
    }

    /// Reroutes legacy schemes (chrome://, brave://, edge://, must://, about:) to IlPanda's panda:// scheme
    pub fn normalize_and_route_url(input_url: &str) -> String {
        let trimmed = input_url.trim();
        if let Some(rest) = trimmed.strip_prefix("chrome://") {
            format!("panda://{}", rest)
        } else if let Some(rest) = trimmed.strip_prefix("brave://") {
            format!("panda://{}", rest)
        } else if let Some(rest) = trimmed.strip_prefix("must://") {
            format!("panda://{}", rest)
        } else if trimmed == "about:blank" || trimmed == "about:newtab" {
            "panda://newtab".to_string()
        } else if trimmed == "about:settings" || trimmed == "about:preferences" {
            "panda://settings".to_string()
        } else if trimmed == "about:addons" {
            "panda://extensions".to_string()
        } else {
            trimmed.to_string()
        }
    }

    /// Upgrades http:// URLs to https:// when HTTPS-Only policy is enabled (excluding loopback, LAN IPs & local domains)
    pub fn upgrade_https_if_needed(input_url: &str, https_only: bool) -> String {
        if !https_only {
            return input_url.to_string();
        }
        if let Ok(mut parsed) = Url::parse(input_url) {
            if parsed.scheme() == "http" {
                let host = parsed
                    .host_str()
                    .unwrap_or("")
                    .trim_matches(['[', ']'])
                    .trim_end_matches('.')
                    .to_ascii_lowercase();
                let is_local_name = host == "localhost"
                    || host.ends_with(".localhost")
                    || host.ends_with(".local")
                    || host.ends_with(".internal")
                    || host.ends_with(".lan");
                let is_local_ip = host.parse::<std::net::IpAddr>().is_ok_and(|ip| match ip {
                    std::net::IpAddr::V4(v4) => {
                        v4.is_loopback() || v4.is_private() || v4.is_link_local()
                    }
                    std::net::IpAddr::V6(v6) => {
                        v6.is_loopback() || v6.is_unique_local() || v6.is_unicast_link_local()
                    }
                });
                if !is_local_name && !is_local_ip {
                    let _ = parsed.set_scheme("https");
                    return parsed.to_string();
                }
            }
        }
        input_url.to_string()
    }

    /// Strips invasive tracking query parameters (e.g. fbclid, gclid, utm_*, igshid) without mutating valueless params
    pub fn strip_tracking_parameters(input_url: &str) -> String {
        if !input_url.contains('?') {
            return input_url.to_string();
        }
        if let Ok(mut parsed) = Url::parse(input_url) {
            let has_tracker = parsed.query_pairs().any(|(k, _)| is_tracking_param(&k));
            if !has_tracker {
                return input_url.to_string();
            }
            let raw_query = parsed.query().unwrap_or("");
            let mut kept_segments = Vec::new();
            for seg in raw_query.split('&') {
                if seg.is_empty() {
                    continue;
                }
                let raw_key = seg.split('=').next().unwrap_or(seg);
                let decoded_key: String = url::form_urlencoded::parse(raw_key.as_bytes())
                    .map(|(k, _)| k.into_owned())
                    .collect();
                if !is_tracking_param(&decoded_key) {
                    kept_segments.push(seg.to_string());
                }
            }

            if kept_segments.is_empty() {
                parsed.set_query(None);
            } else {
                parsed.set_query(Some(&kept_segments.join("&")));
            }
            parsed.to_string()
        } else {
            input_url.to_string()
        }
    }

    /// Checks if a request URL points to an ad or tracker that must be blocked (zero-alloc suffix lookup)
    pub fn should_block_request(&self, request_url: &str) -> bool {
        if request_url.len() > 8192 {
            return false;
        }
        if let Some((host, _)) = extract_http_host_and_path_fast(request_url) {
            return host_matches_domain_set(host, &self.tracker_domains);
        }
        if let Ok(parsed) = Url::parse(request_url) {
            if let Some(host) = parsed.host_str() {
                return host_matches_domain_set(host, &self.tracker_domains);
            }
        }
        false
    }

    /// Automatic Page Accelerator & RAM Minimizer script (runs at document_end on http/https pages).
    /// Non-blocking single idle sweep (zero forced reflows, zero MutationObserver) that sets lazy-loading
    /// and async decoding, plus lightweight passive DNS prefetch on link hover.
    pub fn generate_page_accelerator_script() -> &'static str {
        r#"(function() {
  if (window.__mustPageAccel) return;
  window.__mustPageAccel = true;

  function sweepIdle() {
    try {
      var list = document.querySelectorAll('img, iframe');
      var len = Math.min(list.length, 200);
      for (var i = 0; i < len; i++) {
        var el = list[i];
        if (i >= 3 && !el.hasAttribute('loading')) {
          el.setAttribute('loading', 'lazy');
        }
        if (el.tagName === 'IMG' && !el.hasAttribute('decoding')) {
          el.setAttribute('decoding', 'async');
        }
      }
    } catch (_) {}
  }

  var schedule = window.requestIdleCallback || function(cb) { return setTimeout(cb, 0); };
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', function() { schedule(sweepIdle); }, { once: true });
  } else {
    schedule(sweepIdle);
  }

  try {
    var prefetched = Object.create(null);
    var prefetchCount = 0;
    document.addEventListener('pointerover', function(ev) {
      if (prefetchCount >= 8) return;
      var target = ev.target;
      var anchor = target && target.closest ? target.closest('a[href]') : null;
      if (!anchor) return;
      var href = anchor.getAttribute('href') || '';
      if (href.indexOf('https://') !== 0) return;
      var u = new URL(href);
      var origin = u.origin;
      if (!origin || origin === location.origin || prefetched[origin]) return;
      prefetched[origin] = true;
      prefetchCount++;
      var head = document.head || document.documentElement;
      if (head) {
        var link = document.createElement('link');
        link.rel = 'dns-prefetch';
        link.href = origin;
        head.appendChild(link);
      }
    }, { passive: true });
  } catch (_) {}
})();"#
    }

    /// Artifact-free Smart Dark Mode script: skips natively dark pages (luminance < 0.35 or dark color-scheme)
    /// and applies clean luminance inversion with double-inversion media protection on light sites.
    pub fn generate_smart_dark_mode_script() -> &'static str {
        r#"(function() {
  if (window.__mustSmartDarkApplied) return;
  window.__mustSmartDarkApplied = true;

  function parseRgb(str) {
    if (!str || str === 'transparent') return null;
    var m = str.match(/rgba?\((\d+),\s*(\d+),\s*(\d+)(?:,\s*([\d.]+))?\)/);
    if (!m) return null;
    if (m[4] !== undefined && parseFloat(m[4]) < 0.1) return null;
    return [parseInt(m[1], 10), parseInt(m[2], 10), parseInt(m[3], 10)];
  }

  function luminance(rgb) {
    return (0.2126 * rgb[0] + 0.7152 * rgb[1] + 0.0722 * rgb[2]) / 255.0;
  }

  function applyIfLight() {
    try {
      var meta = document.querySelector('meta[name="color-scheme"]');
      var metaVal = meta ? (meta.getAttribute('content') || '').toLowerCase() : '';
      var root = document.documentElement;
      var body = document.body;
      var csRoot = root ? getComputedStyle(root) : null;
      if (metaVal.indexOf('dark') === 0 || (csRoot && csRoot.colorScheme && csRoot.colorScheme.indexOf('dark') === 0)) {
        return;
      }
      var rgb = (body && parseRgb(getComputedStyle(body).backgroundColor))
             || (csRoot && parseRgb(csRoot.backgroundColor));
      if (rgb && luminance(rgb) < 0.35) {
        return;
      }
      if (document.getElementById('__must_smart_dark_css')) return;
      root.classList.add('__must_dark_root');
      var st = document.createElement('style');
      st.id = '__must_smart_dark_css';
      st.textContent =
        'html.__must_dark_root { filter: invert(0.92) hue-rotate(180deg) contrast(0.96); background: #141519 !important; }\n' +
        'html.__must_dark_root img, html.__must_dark_root picture, html.__must_dark_root video, ' +
        'html.__must_dark_root canvas, html.__must_dark_root iframe, html.__must_dark_root svg[class*="logo"], ' +
        'html.__must_dark_root [style*="background-image"] { filter: invert(1) hue-rotate(180deg) !important; }\n' +
        'html.__must_dark_root video:fullscreen, html.__must_dark_root :fullscreen { filter: none !important; }\n';
      (document.head || root).appendChild(st);
    } catch (_) {}
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', applyIfLight, { once: true });
  } else {
    applyIfLight();
  }
})();"#
    }

    /// Picture-in-Picture + OS Taskbar MPRIS2 media controller script.
    pub fn generate_media_pip_script() -> &'static str {
        r##"(function() {
  if (window.__mustMediaReady) return;
  window.__mustMediaReady = true;
  var overlayState = null;

  function findVideo() {
    var vids = Array.prototype.slice.call(document.querySelectorAll('video'));
    if (!vids.length) return null;
    for (var i = 0; i < vids.length; i++) {
      if (!vids[i].paused && !vids[i].ended) return vids[i];
    }
    return vids[0];
  }

  function closeFloatingPiP() {
    if (!overlayState) return;
    try {
      var st = overlayState;
      overlayState = null;
      st.video.style.cssText = st.prevStyle;
      if (st.placeholder && st.placeholder.parentNode) {
        st.placeholder.parentNode.replaceChild(st.video, st.placeholder);
      }
      if (st.box && st.box.parentNode) st.box.parentNode.removeChild(st.box);
    } catch (_) {}
  }

  function openFloatingPiP(v) {
    if (overlayState) { closeFloatingPiP(); return; }
    try {
      var ph = document.createComment('__must_pip_anchor');
      var prevStyle = v.getAttribute('style') || '';
      if (v.parentNode) v.parentNode.replaceChild(ph, v);

      var box = document.createElement('div');
      box.id = '__must_pip_box';
      box.style.cssText = 'position:fixed;right:20px;bottom:20px;width:360px;z-index:2147483647;background:#14151B;border:1px solid rgba(123,140,255,0.5);border-radius:12px;overflow:hidden;box-shadow:0 16px 42px rgba(0,0,0,0.65);font-family:system-ui,sans-serif;';

      var hdr = document.createElement('div');
      hdr.style.cssText = 'display:flex;justify-content:space-between;align-items:center;padding:6px 10px;background:#1B1D26;color:#E5E7EB;font-size:12px;font-weight:600;cursor:move;';
      hdr.innerHTML = '<span>IlPanda PiP</span>';

      var ctrls = document.createElement('div');
      ctrls.style.cssText = 'display:flex;gap:6px;';
      function mkBtn(lbl, fn) {
        var b = document.createElement('button');
        b.textContent = lbl;
        b.style.cssText = 'background:#2A2D3A;color:#fff;border:none;border-radius:6px;padding:2px 8px;cursor:pointer;font-size:11px;';
        b.onclick = function(e) { e.stopPropagation(); fn(); };
        return b;
      }
      ctrls.appendChild(mkBtn('Play/Pausa', function() { v.paused ? v.play() : v.pause(); }));
      ctrls.appendChild(mkBtn('Muto', function() { v.muted = !v.muted; }));
      ctrls.appendChild(mkBtn('Chiudi', closeFloatingPiP));
      hdr.appendChild(ctrls);

      v.style.cssText = 'width:100%;height:auto;max-height:220px;display:block;background:#000;';
      box.appendChild(hdr);
      box.appendChild(v);
      document.body.appendChild(box);
      overlayState = { video: v, placeholder: ph, prevStyle: prevStyle, box: box };
    } catch (_) {}
  }

  window.__mustTogglePiP = function() {
    if (overlayState) { closeFloatingPiP(); return true; }
    var v = findVideo();
    if (!v) return false;
    if (document.pictureInPictureElement) {
      document.exitPictureInPicture().catch(function() {});
      return true;
    }
    if (document.pictureInPictureEnabled && !v.disablePictureInPicture && typeof v.requestPictureInPicture === 'function') {
      v.requestPictureInPicture().catch(function() { openFloatingPiP(v); });
      return true;
    }
    openFloatingPiP(v);
    return true;
  };

  window.__mustMediaControl = function(cmd) {
    var v = findVideo();
    if (!v) return false;
    if (cmd === 'playpause') { if (v.paused) v.play(); else v.pause(); }
    else if (cmd === 'play') { v.play(); }
    else if (cmd === 'pause') { v.pause(); }
    else if (cmd === 'next') { v.currentTime = Math.min(v.duration || (v.currentTime + 10), v.currentTime + 10); }
    else if (cmd === 'prev') { v.currentTime = Math.max(0, v.currentTime - 10); }
    else if (cmd === 'mute') { v.muted = !v.muted; }
    else if (cmd === 'pip') { window.__mustTogglePiP(); }
    return true;
  };
})();"##
    }
}

/// Must Shield — First-Party Ad, Tracker & Telemetry Blocking Circuit (100% Original Rust)
/// Authored by d4ruerk <https://github.com/d4ruerk/IlPanda> under GNU GPL v3.0.
pub struct MustShieldEngine {
    current_version: String,
    blocked_domains: HashSet<String>,
    blocked_path_prefixes: Vec<String>,
    total_blocked_requests: std::sync::atomic::AtomicU64,
}

impl Default for MustShieldEngine {
    fn default() -> Self {
        Self::new("1.1.2")
    }
}

impl MustShieldEngine {
    pub const SHIELD_ID: &'static str = "must-shield-native@ilpanda";
    pub const HOMEPAGE_URL: &'static str = "https://github.com/d4ruerk/IlPanda";
    pub const LICENSE: &'static str = "GNU GPL-3.0-or-later";

    pub fn new(version: &str) -> Self {
        let mut blocked_domains = HashSet::new();
        for d in [
            "pagead2.googlesyndication.com",
            "adservice.google.com",
            "google-analytics.com",
            "googletagmanager.com",
            "googletagservices.com",
            "doubleclick.net",
            "connect.facebook.net",
            "adnxs.com",
            "criteo.com",
            "outbrain.com",
            "taboola.com",
            "scorecardresearch.com",
            "amazon-adsystem.com",
            "quantserve.com",
            "rubiconproject.com",
            "pubmatic.com",
            "analytics.tiktok.com",
            "bat.bing.com",
            "telemetry.mozilla.org",
        ] {
            blocked_domains.insert(d.to_string());
        }

        let blocked_path_prefixes = vec![
            "/ads/".to_string(),
            "/adserver/".to_string(),
            "/tracking/".to_string(),
            "/telemetry/".to_string(),
            "/beacon/".to_string(),
            "/pixel/".to_string(),
        ];

        Self {
            current_version: version.to_string(),
            blocked_domains,
            blocked_path_prefixes,
            total_blocked_requests: std::sync::atomic::AtomicU64::new(0),
        }
    }

    pub fn version(&self) -> &str {
        &self.current_version
    }

    pub fn total_blocked(&self) -> u64 {
        self.total_blocked_requests
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    pub fn add_custom_domain(&mut self, domain: &str) {
        let clean = domain.trim().to_lowercase();
        if !clean.is_empty() {
            self.blocked_domains.insert(clean);
        }
    }

    pub fn remove_custom_domain(&mut self, domain: &str) {
        self.blocked_domains.remove(&domain.trim().to_lowercase());
    }

    /// Original Must Shield cosmetic CSS rules hiding ad containers and sponsored banners
    pub fn cosmetic_css() -> &'static str {
        "[id*='google_ads'], [class*='ad-container'], [class*='advertisement'], \
         [class*='sponsored-post'], iframe[src*='doubleclick'], iframe[src*='adservice'], \
         iframe[src*='googlesyndication'], [id*='ad_banner'], \
         [class*='ad_slot'], [data-ad-slot] { display: none !important; height: 0 !important; visibility: hidden !important; }"
    }

    /// Original Must Shield telemetry neutralizer script (prevents tracker SDK crashes)
    pub fn telemetry_neutralizer_js() -> &'static str {
        "window.ga = window.gtag = window.fbq = function() {}; \
         window.google_ad_client = null; \
         window._gaq = { push: function() {} };"
    }

    /// Domain-only check safe for top-level document navigations (avoids blocking `/ads/` or `/pixel/` articles).
    pub fn should_block_top_level(&self, request_url: &str) -> bool {
        if request_url.len() > 8192 {
            return false;
        }
        if let Some((host, _)) = extract_http_host_and_path_fast(request_url) {
            if host_matches_domain_set(host, &self.blocked_domains) {
                self.total_blocked_requests
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                return true;
            }
            return false;
        }
        if let Ok(parsed) = Url::parse(request_url) {
            if let Some(host) = parsed.host_str() {
                if host_matches_domain_set(host, &self.blocked_domains) {
                    self.total_blocked_requests
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    return true;
                }
            }
        }
        false
    }

    /// O(labels) domain-suffix + path check (zero-alloc on lowercase HTTP/HTTPS URLs; immune to ReDoS)
    pub fn should_block(&self, request_url: &str) -> bool {
        if request_url.len() > 8192 {
            return false;
        }
        if let Some((host, path)) = extract_http_host_and_path_fast(request_url) {
            if host_matches_domain_set(host, &self.blocked_domains) {
                self.total_blocked_requests
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                return true;
            }
            if self
                .blocked_path_prefixes
                .iter()
                .any(|p| path.contains(p.as_str()))
            {
                self.total_blocked_requests
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                return true;
            }
            return false;
        }
        if let Ok(parsed) = Url::parse(request_url) {
            if let Some(host) = parsed.host_str() {
                if host_matches_domain_set(host, &self.blocked_domains) {
                    self.total_blocked_requests
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    return true;
                }
            }
            let path = parsed.path();
            if self
                .blocked_path_prefixes
                .iter()
                .any(|p| path.contains(p.as_str()))
            {
                self.total_blocked_requests
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                return true;
            }
        }
        false
    }
}

/// First-Party Must Shield Rulepack Updater (SHA-256 verified updates from d4ruerk/IlPanda)
pub struct MustShieldRuleUpdater {
    current_version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MustRuleAsset {
    pub name: String,
    pub browser_download_url: String,
    pub size: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MustRuleRelease {
    pub tag_name: String,
    pub html_url: String,
    pub assets: Vec<MustRuleAsset>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum MustRuleUpdateResult {
    UpToDate,
    NewVersionAvailable {
        installed: String,
        latest: String,
        download_url: String,
    },
    UpdatedSuccessfully {
        old_version: String,
        new_version: String,
    },
    Failed(String),
}

impl MustShieldRuleUpdater {
    pub fn new(current_version: &str) -> Self {
        Self {
            current_version: current_version.to_string(),
        }
    }

    pub fn check_for_updates(&self, release: &MustRuleRelease) -> MustRuleUpdateResult {
        fn parse_ver(s: &str) -> Option<(u64, u64, u64, bool)> {
            let cleaned = s.trim().trim_start_matches('v');
            let (core, is_pre) = match cleaned.split_once('-') {
                Some((c, p)) => (c, !p.trim().is_empty()),
                None => (cleaned, false),
            };
            let mut it = core.split('.');
            let maj = it.next()?.parse().ok()?;
            let min = it.next()?.parse().ok()?;
            let pat = it.next()?.parse().ok()?;
            if it.next().is_some() {
                return None;
            }
            Some((maj, min, pat, !is_pre))
        }

        let latest_tag = release.tag_name.trim_start_matches('v');
        let cur_v = parse_ver(&self.current_version);
        let lat_v = parse_ver(latest_tag);
        let is_newer = match (cur_v, lat_v) {
            (Some(c), Some(l)) => l > c,
            _ => false,
        };

        if is_newer {
            let asset = release
                .assets
                .iter()
                .find(|a| a.name == "must-shield-rules.json" || a.name.ends_with(".mustrules"));
            let url = asset
                .map(|a| a.browser_download_url.clone())
                .unwrap_or_else(|| release.html_url.clone());

            MustRuleUpdateResult::NewVersionAvailable {
                installed: self.current_version.clone(),
                latest: latest_tag.to_string(),
                download_url: url,
            }
        } else {
            MustRuleUpdateResult::UpToDate
        }
    }

    pub fn apply_update(
        &mut self,
        payload: &[u8],
        expected_sha256: &str,
        new_version: &str,
    ) -> MustRuleUpdateResult {
        let mut hasher = Sha256::new();
        hasher.update(payload);
        let hash = format!("{:x}", hasher.finalize());

        if !hash.eq_ignore_ascii_case(expected_sha256.trim()) {
            return MustRuleUpdateResult::Failed(format!(
                "SHA-256 verification failed for AdBlock rulepack: {} != {}",
                hash, expected_sha256
            ));
        }

        let old = self.current_version.clone();
        self.current_version = new_version.to_string();

        MustRuleUpdateResult::UpdatedSuccessfully {
            old_version: old,
            new_version: new_version.to_string(),
        }
    }
}

/// Must Memory & Resource Manager: Smart 15-Tab Cap, Suspension, RAM Budget & Heap Compaction
pub struct MustMemoryManager {
    timeout_duration: Duration,
    max_total_ram_kb: usize,
    max_active_tabs: usize,
}

/// Backward-compatible alias
pub type ResourceEfficiencyManager = MustMemoryManager;

impl Default for MustMemoryManager {
    fn default() -> Self {
        Self::new(Duration::from_secs(15 * 60))
    }
}

impl MustMemoryManager {
    pub fn new(timeout: Duration) -> Self {
        Self {
            timeout_duration: timeout,
            max_total_ram_kb: 512 * 1024,
            max_active_tabs: 15,
        }
    }

    pub fn with_ram_budget(timeout: Duration, max_total_ram_mb: usize) -> Self {
        Self {
            timeout_duration: timeout,
            max_total_ram_kb: max_total_ram_mb.max(128) * 1024,
            max_active_tabs: 15,
        }
    }

    pub fn with_limits(timeout: Duration, max_total_ram_mb: usize, max_active_tabs: usize) -> Self {
        Self {
            timeout_duration: timeout,
            max_total_ram_kb: max_total_ram_mb.max(96) * 1024,
            max_active_tabs: max_active_tabs.clamp(1, 100),
        }
    }

    fn suspend_tab_at(tabs: &mut [MustTab], idx: usize, now: Instant) -> usize {
        let tab = &mut tabs[idx];
        let old_kb = tab.estimated_memory_kb;
        tab.state = TabState::Suspended {
            suspended_at: now,
            title: tab.title.clone(),
            url: tab.current_url.clone(),
            scroll_y: 0,
        };
        tab.estimated_memory_kb = old_kb.min(4 * 1024);
        old_kb.saturating_sub(tab.estimated_memory_kb)
    }

    /// Scans tabs and suspends those inactive longer than timeout, enforces `max_active_tabs` LRU cap,
    /// and evicts oldest inactive tabs if estimated RAM exceeds `max_total_ram_kb`.
    pub fn process_tab_suspensions(&self, tabs: &mut [MustTab]) -> usize {
        let mut suspended_count = 0;
        let now = Instant::now();

        for idx in 0..tabs.len() {
            if tabs[idx].is_pinned {
                continue;
            }
            if let TabState::Inactive { last_interaction } = tabs[idx].state {
                if now.duration_since(last_interaction) >= self.timeout_duration {
                    Self::suspend_tab_at(tabs, idx, now);
                    suspended_count += 1;
                }
            }
        }

        // Enforce active-tab cap (default 15): keep newest interactions alive, suspend oldest inactive ones
        let mut live_non_pinned: usize = tabs
            .iter()
            .filter(|t| !t.is_pinned && !matches!(t.state, TabState::Suspended { .. }))
            .count();

        if live_non_pinned > self.max_active_tabs {
            let mut lru_inactive: Vec<(usize, Instant)> = tabs
                .iter()
                .enumerate()
                .filter_map(|(idx, t)| {
                    if !t.is_pinned {
                        if let TabState::Inactive { last_interaction } = t.state {
                            return Some((idx, last_interaction));
                        }
                    }
                    None
                })
                .collect();
            lru_inactive.sort_by_key(|(_, ts)| *ts);

            for (idx, _) in lru_inactive {
                if live_non_pinned <= self.max_active_tabs {
                    break;
                }
                Self::suspend_tab_at(tabs, idx, now);
                live_non_pinned = live_non_pinned.saturating_sub(1);
                suspended_count += 1;
            }
        }

        // Secondary budget enforcement: suspend oldest inactive non-pinned tabs if total RAM exceeds budget
        let mut total_kb: usize = tabs.iter().map(|t| t.estimated_memory_kb).sum();
        if total_kb > self.max_total_ram_kb {
            let mut candidates: Vec<(usize, Instant)> = tabs
                .iter()
                .enumerate()
                .filter_map(|(idx, t)| {
                    if !t.is_pinned {
                        if let TabState::Inactive { last_interaction } = t.state {
                            return Some((idx, last_interaction));
                        }
                    }
                    None
                })
                .collect();
            candidates.sort_by_key(|(_, ts)| *ts);

            for (idx, _) in candidates {
                if total_kb <= self.max_total_ram_kb {
                    break;
                }
                let freed_kb = Self::suspend_tab_at(tabs, idx, now);
                total_kb = total_kb.saturating_sub(freed_kb);
                suspended_count += 1;
            }
        }

        suspended_count
    }

    /// Unsuspends a tab when the user navigates back to it
    pub fn unsuspend_tab(tab: &mut MustTab) {
        if let TabState::Suspended {
            ref title, ref url, ..
        } = tab.state
        {
            tab.title = title.clone();
            tab.current_url = url.clone();
            tab.state = TabState::Active;
            tab.estimated_memory_kb = 48 * 1024;
        }
    }

    /// Compacts host allocator heap on Linux using `must_sys::mem::compact_host_heap()`
    pub fn compact_host_heap() {
        must_sys::mem::compact_host_heap();
    }

    /// Performs memory compaction estimate
    pub fn run_ram_compaction(tabs: &[MustTab]) -> usize {
        Self::compact_host_heap();
        let total_kb: usize = tabs.iter().map(|t| t.estimated_memory_kb).sum();
        total_kb / 4
    }
}
