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
    #[serde(default)]
    pub is_playing_audio: bool,
    #[serde(default)]
    pub has_unsaved_form: bool,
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
            is_playing_audio: false,
            has_unsaved_form: false,
            container_id,
            tab_group: None,
            state: TabState::Active,
            estimated_memory_kb: 24 * 1024,
        }
    }

    /// Returns true if automatic RAM suspension must protect this tab (pinned, playing audio/video,
    /// or holding unsaved form edits).
    pub fn is_protected_from_suspension(&self) -> bool {
        self.is_pinned || self.is_playing_audio || self.has_unsaved_form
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
    /// Engine-native Linux x86_64 User-Agent (eliminates Blink/Chromium spoofing on WebKitGTK
    /// that triggered YouTube MSE/SABR auto-skip, BUG-113).
    pub const NORMALIZED_USER_AGENT: &'static str =
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Must/1.2.0";

    pub fn build_protection_script(anti_fingerprint: bool, block_webrtc_leak: bool) -> String {
        Self::build_fortress_script(anti_fingerprint, block_webrtc_leak, true, true)
    }

    pub fn build_fortress_script(
        anti_fingerprint: bool,
        block_webrtc_leak: bool,
        normalize_ua: bool,
        anti_audio_fp: bool,
    ) -> String {
        let mut js = String::with_capacity(6144);
        js.push_str("// Must Engine Fortress + Aether Audio Shield (v1.2.0)\n");

        // Fail-closed entropy derivation (BUG-145): combine OS CSPRNG with SHA-256 fallback mix
        let noise_seed = {
            let mut b = [0u8; 8];
            if must_sys::random::fill_os_random(&mut b).is_err() {
                let mut h = Sha256::new();
                h.update(b"must-aether-fallback-seed");
                h.update(std::process::id().to_le_bytes());
                let digest = h.finalize();
                b.copy_from_slice(&digest[..8]);
            }
            u64::from_le_bytes(b)
        };
        let audio_seed_u32 = (noise_seed & 0xFFFF_FFFF) as u32 | 1;
        let canvas_alpha = format!("0.00{:02}", ((noise_seed >> 32) % 89) + 11);
        let xor_mask = (((noise_seed >> 40) % 7) + 1) as u8;

        if normalize_ua {
            js.push_str(&format!(
                r#"(function(){{
  try {{
    const ua = "{ua}";
    Object.defineProperty(navigator, 'userAgent', {{ get: () => ua, configurable: true }});
    Object.defineProperty(navigator, 'appVersion', {{ get: () => ua.replace('Mozilla/', ''), configurable: true }});
    Object.defineProperty(navigator, 'platform', {{ get: () => 'Linux x86_64', configurable: true }});
    Object.defineProperty(navigator, 'vendor', {{ get: () => '', configurable: true }});
    Object.defineProperty(navigator, 'webdriver', {{ get: () => false, configurable: true }});
    if ('userAgentData' in navigator) {{
      const nativeUAData = {{
        brands: [{{ brand: 'Not:A-Brand', version: '24' }}, {{ brand: 'IlPanda Must', version: '1.2' }}],
        mobile: false,
        platform: 'Linux',
        getHighEntropyValues: async () => ({{
          brands: [{{ brand: 'Not:A-Brand', version: '24' }}, {{ brand: 'IlPanda Must', version: '1.2' }}],
          mobile: false,
          platform: 'Linux',
          architecture: 'x86',
          bitness: '64',
          platformVersion: '6.0.0',
          uaFullVersion: '1.2.0'
        }})
      }};
      try {{
        Object.defineProperty(navigator, 'userAgentData', {{ get: () => nativeUAData, configurable: true }});
      }} catch(_) {{}}
    }}
  }} catch(e) {{}}
}})();
"#,
                ua = Self::NORMALIZED_USER_AGENT
            ));
        }

        if anti_audio_fp {
            // Aether Audio Shield (BUG-135, BUG-136): deterministic session/origin farbling across
            // AudioBuffer, OfflineAudioContext, AnalyserNode, DynamicsCompressorNode & audio metadata
            // without exposing any detectable __mustProtected sentinel property.
            js.push_str(&format!(
                r#"(function(){{
  try {{
    const baseSeed = {audio_seed} >>> 0;
    const hostStr = (location && location.hostname) ? location.hostname : 'local';
    let originHash = baseSeed;
    for (let i = 0; i < hostStr.length; i++) {{
      originHash = Math.imul(originHash ^ hostStr.charCodeAt(i), 2654435761) >>> 0;
    }}
    const detNoise = (idx) => {{
      let x = (originHash ^ Math.imul((idx + 1) >>> 0, 2246822519)) >>> 0;
      x = Math.imul(x ^ (x >>> 15), 3266489917) >>> 0;
      return (((x ^ (x >>> 16)) >>> 0) / 4294967296.0 - 0.5) * 2e-6;
    }};
    const protectedBuffers = new WeakSet();

    if (window.AudioBuffer) {{
      if (AudioBuffer.prototype.getChannelData) {{
        const origGetChannel = AudioBuffer.prototype.getChannelData;
        AudioBuffer.prototype.getChannelData = function(channel) {{
          const arr = origGetChannel.apply(this, arguments);
          if (arr && arr.length > 0 && !protectedBuffers.has(arr)) {{
            protectedBuffers.add(arr);
            const step = Math.max(1, Math.floor(arr.length / 32));
            for (let i = 0; i < arr.length; i += step) {{
              arr[i] = arr[i] + detNoise(i + (channel | 0) * 97);
            }}
          }}
          return arr;
        }};
      }}
      if (AudioBuffer.prototype.copyFromChannel) {{
        const origCopyFrom = AudioBuffer.prototype.copyFromChannel;
        AudioBuffer.prototype.copyFromChannel = function(dest, channel, start) {{
          origCopyFrom.apply(this, arguments);
          if (dest && dest.length > 0) {{
            const step = Math.max(1, Math.floor(dest.length / 32));
            for (let i = 0; i < dest.length; i += step) {{
              dest[i] = dest[i] + detNoise(i + (channel | 0) * 97 + (start | 0));
            }}
          }}
        }};
      }}
    }}

    if (window.AnalyserNode && AnalyserNode.prototype) {{
      const wrapFloat = (fnName) => {{
        if (!AnalyserNode.prototype[fnName]) return;
        const orig = AnalyserNode.prototype[fnName];
        AnalyserNode.prototype[fnName] = function(array) {{
          orig.apply(this, arguments);
          if (array && array.length > 0) {{
            const step = Math.max(1, Math.floor(array.length / 16));
            for (let i = 0; i < array.length; i += step) {{
              array[i] += detNoise(i) * 10;
            }}
          }}
        }};
      }};
      const wrapByte = (fnName) => {{
        if (!AnalyserNode.prototype[fnName]) return;
        const orig = AnalyserNode.prototype[fnName];
        AnalyserNode.prototype[fnName] = function(array) {{
          orig.apply(this, arguments);
          if (array && array.length > 0) {{
            const delta = (originHash & 1) ? 1 : -1;
            const v = array[0] + delta;
            if (v >= 0 && v <= 255) array[0] = v;
          }}
        }};
      }};
      wrapFloat('getFloatFrequencyData');
      wrapFloat('getFloatTimeDomainData');
      wrapByte('getByteFrequencyData');
      wrapByte('getByteTimeDomainData');
    }}

    if (window.DynamicsCompressorNode && DynamicsCompressorNode.prototype) {{
      const desc = Object.getOwnPropertyDescriptor(DynamicsCompressorNode.prototype, 'reduction');
      if (desc && desc.get) {{
        Object.defineProperty(DynamicsCompressorNode.prototype, 'reduction', {{
          get: function() {{ return desc.get.call(this) + detNoise(7) * 0.01; }},
          configurable: true
        }});
      }}
    }}

    const normCtxProto = (ctor) => {{
      if (!ctor || !ctor.prototype) return;
      try {{ Object.defineProperty(ctor.prototype, 'baseLatency', {{ get: () => 0.01, configurable: true }}); }} catch(_) {{}}
      try {{ Object.defineProperty(ctor.prototype, 'outputLatency', {{ get: () => 0.01, configurable: true }}); }} catch(_) {{}}
    }};
    normCtxProto(window.AudioContext);
    normCtxProto(window.webkitAudioContext);
    if (window.AudioDestinationNode && AudioDestinationNode.prototype) {{
      try {{ Object.defineProperty(AudioDestinationNode.prototype, 'maxChannelCount', {{ get: () => 2, configurable: true }}); }} catch(_) {{}}
    }}
  }} catch(e) {{}}
}})();
"#,
                audio_seed = audio_seed_u32
            ));
        }

        if anti_fingerprint {
            js.push_str(&format!(
                r#"(function(){{
  try {{
    Object.defineProperty(navigator, 'deviceMemory', {{ get: () => 4, configurable: true }});
    Object.defineProperty(navigator, 'hardwareConcurrency', {{ get: () => 4, configurable: true }});
    Object.defineProperty(navigator, 'maxTouchPoints', {{ get: () => 0, configurable: true }});

    // Preserve native-like Function.prototype.toString for all wrapped APIs (BUG-137, BUG-150)
    const origToString = Function.prototype.toString;
    const maskedFns = new WeakSet();
    Function.prototype.toString = function() {{
      if (maskedFns.has(this)) {{
        const name = this.name ? this.name : '';
        return 'function ' + name + '() {{ [native code] }}';
      }}
      return origToString.apply(this, arguments);
    }};
    maskedFns.add(Function.prototype.toString);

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

    // WebGL unmasked GPU vendor/renderer normalization (masked in toString)
    const patchGL = (proto) => {{
      if (!proto || !proto.getParameter) return;
      const origGetParam = proto.getParameter;
      proto.getParameter = function(param) {{
        if (param === 37445) return 'Mesa';
        if (param === 37446) return 'Mesa OpenGL Renderer';
        return origGetParam.apply(this, arguments);
      }};
      maskedFns.add(proto.getParameter);
    }};
    if (window.WebGLRenderingContext) patchGL(WebGLRenderingContext.prototype);
    if (window.WebGL2RenderingContext) patchGL(WebGL2RenderingContext.prototype);

    // SpeechSynthesis voices standardization
    if (window.speechSynthesis && window.speechSynthesis.getVoices) {{
      window.speechSynthesis.getVoices = function getVoices() {{ return []; }};
      maskedFns.add(window.speechSynthesis.getVoices);
    }}

    // Battery Status API constant neutral profile
    if (navigator.getBattery) {{
      navigator.getBattery = async function getBattery() {{
        return {{
          charging: true, chargingTime: 0, dischargingTime: Infinity, level: 0.85,
          addEventListener: () => {{}}, removeEventListener: () => {{}}
        }};
      }};
      maskedFns.add(navigator.getBattery);
    }}

    // Performance.now timing quantization (0.1ms) against timing side-channels
    if (window.performance && performance.now) {{
      const origNow = performance.now.bind(performance);
      performance.now = function now() {{ return Math.round(origNow() * 10) / 10; }};
      maskedFns.add(performance.now);
    }}

    // MediaDevices scrubbing (BUG-146: return empty device list until explicit Capability Pass)
    if (navigator.mediaDevices && navigator.mediaDevices.enumerateDevices) {{
      navigator.mediaDevices.enumerateDevices = async function enumerateDevices() {{
        return [];
      }};
      maskedFns.add(navigator.mediaDevices.enumerateDevices);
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
      const WrappedRTC = function RTCPeerConnection(cfg) {
        const c = Object.assign({}, cfg || {}, { iceTransportPolicy: 'relay' });
        return new Orig(c);
      };
      WrappedRTC.prototype = Orig.prototype;
      Object.setPrototypeOf(WrappedRTC, Orig);
      window.RTCPeerConnection = WrappedRTC;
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
            shield: MustShieldEngine::new(env!("CARGO_PKG_VERSION")),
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
fn is_tracking_param_for_host(host: &str, k: &str) -> bool {
    if k.len() < 2 {
        return false;
    }
    // L-24: `si` is only a tracking share param on YouTube/Spotify; avoid breaking generic `?si=` params.
    if k.eq_ignore_ascii_case("si") {
        let hl = host.trim_end_matches('.').to_ascii_lowercase();
        return hl == "youtu.be"
            || hl == "youtube.com"
            || hl.ends_with(".youtube.com")
            || hl == "open.spotify.com";
    }
    k.get(..4).is_some_and(|p| p.eq_ignore_ascii_case("utm_"))
        || k.eq_ignore_ascii_case("fbclid")
        || k.eq_ignore_ascii_case("gclid")
        || k.eq_ignore_ascii_case("msclkid")
        || k.eq_ignore_ascii_case("mc_eid")
        || k.eq_ignore_ascii_case("igshid")
        || k.eq_ignore_ascii_case("spm")
        || k.eq_ignore_ascii_case("yclid")
        || k.eq_ignore_ascii_case("_hsenc")
        || k.eq_ignore_ascii_case("scm")
        || k.eq_ignore_ascii_case("pvid")
        || k.eq_ignore_ascii_case("algo_pvid")
        || k.eq_ignore_ascii_case("algo_exp_id")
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
    pub const ARCHITECTURE_VERSION: &'static str = env!("CARGO_PKG_VERSION");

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
            shield: MustShieldEngine::new(env!("CARGO_PKG_VERSION")),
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

    /// Reroutes internal/legacy schemes (case-insensitive) to IlPanda's `panda://` scheme (BUG-087).
    pub fn normalize_and_route_url(input_url: &str) -> String {
        let trimmed = input_url.trim();
        let lower = trimmed.to_ascii_lowercase();
        if let Some(rest) = lower.strip_prefix("must://") {
            format!("panda://{}", &trimmed[trimmed.len() - rest.len()..])
        } else if let Some(rest) = lower.strip_prefix("panda://") {
            format!("panda://{}", &trimmed[trimmed.len() - rest.len()..])
        } else if lower == "about:blank" || lower == "about:newtab" {
            "panda://newtab".to_string()
        } else if lower == "about:settings" || lower == "about:preferences" {
            "panda://settings".to_string()
        } else if lower == "about:addons" {
            "panda://extensions".to_string()
        } else if let Some(pos) = lower.find("://") {
            let scheme = &lower[..pos];
            if matches!(scheme, "browser" | "internal") {
                format!("panda://{}", &trimmed[pos + 3..])
            } else {
                trimmed.to_string()
            }
        } else {
            trimmed.to_string()
        }
    }

    /// Upgrades http:// URLs to https:// when HTTPS-Only policy is enabled
    /// (excluding loopback, RFC1918, CGNAT, link-local, ULA, IPv4-mapped local IPs & local domains, BUG-085).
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
                let is_v4_non_public = |v4: std::net::Ipv4Addr| {
                    let o = v4.octets();
                    let is_cgnat = o[0] == 100 && (o[1] & 0b1100_0000) == 64;
                    v4.is_loopback()
                        || v4.is_private()
                        || v4.is_link_local()
                        || v4.is_unspecified()
                        || is_cgnat
                };
                let is_local_ip = host.parse::<std::net::IpAddr>().is_ok_and(|ip| match ip {
                    std::net::IpAddr::V4(v4) => is_v4_non_public(v4),
                    std::net::IpAddr::V6(v6) => {
                        v6.is_loopback()
                            || v6.is_unique_local()
                            || v6.is_unicast_link_local()
                            || v6.is_unspecified()
                            || v6.to_ipv4_mapped().is_some_and(is_v4_non_public)
                    }
                });
                if !is_local_name && !is_local_ip {
                    if parsed.port() == Some(80) {
                        let _ = parsed.set_port(None);
                    }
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
            let host = parsed.host_str().unwrap_or("").to_string();
            let has_tracker = parsed
                .query_pairs()
                .any(|(k, _)| is_tracking_param_for_host(&host, &k));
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
                if !is_tracking_param_for_host(&host, &decoded_key) {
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
        let bounded = if request_url.len() > 8192 {
            let mut end = 8192;
            while !request_url.is_char_boundary(end) {
                end -= 1;
            }
            &request_url[..end]
        } else {
            request_url
        };
        if let Some((host, _)) = extract_http_host_and_path_fast(bounded) {
            return host_matches_domain_set(host, &self.tracker_domains);
        }
        if let Ok(parsed) = Url::parse(bounded) {
            if let Some(host) = parsed.host_str() {
                return host_matches_domain_set(host, &self.tracker_domains);
            }
        }
        false
    }

    /// Automatic Page Accelerator & RAM Minimizer script (runs at document_end on http/https pages).
    /// Non-blocking single idle sweep (zero forced reflows, zero MutationObserver) that sets lazy-loading
    /// and async decoding, plus optional passive DNS prefetch on link hover when Zero-Egress is off.
    pub fn generate_page_accelerator_script() -> &'static str {
        Self::generate_page_accelerator_script_with_prefetch(false)
    }

    pub fn generate_page_accelerator_script_with_prefetch(
        allow_dns_prefetch: bool,
    ) -> &'static str {
        if allow_dns_prefetch {
            r#"(function() {
  if (window.__mustPageAccel) return;
  window.__mustPageAccel = true;

  function sweepIdle() {
    try {
      var list = document.querySelectorAll('img');
      var len = Math.min(list.length, 200);
      for (var i = 0; i < len; i++) {
        var el = list[i];
        if (i >= 3 && !el.hasAttribute('loading')) el.setAttribute('loading', 'lazy');
        if (!el.hasAttribute('decoding')) el.setAttribute('decoding', 'async');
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
        } else {
            r#"(function() {
  if (window.__mustPageAccel) return;
  window.__mustPageAccel = true;

  function sweepIdle() {
    try {
      var list = document.querySelectorAll('img');
      var len = Math.min(list.length, 200);
      for (var i = 0; i < len; i++) {
        var el = list[i];
        if (i >= 3 && !el.hasAttribute('loading')) el.setAttribute('loading', 'lazy');
        if (!el.hasAttribute('decoding')) el.setAttribute('decoding', 'async');
      }
    } catch (_) {}
  }

  var schedule = window.requestIdleCallback || function(cb) { return setTimeout(cb, 0); };
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', function() { schedule(sweepIdle); }, { once: true });
  } else {
    schedule(sweepIdle);
  }
})();"#
        }
    }

    /// Improved Adaptive Night Mode script:
    /// - Multi-point surface luminance check (html, body, main, viewport center elementsFromPoint)
    /// - Respects native dark themes (`meta[name="color-scheme"]`, `colorScheme`, `data-theme`, `.dark`)
    /// - Injects `color-scheme: dark` first and re-checks post-hydration for SPAs (YouTube, GitHub, Reddit)
    /// - Double-inversion protects media, video, canvas, iframe, SVG icons, emojis, background images,
    ///   `:fullscreen`, and IlPanda overlays without breaking `position: fixed` or `backdrop-filter`.
    pub fn generate_smart_dark_mode_script() -> &'static str {
        r#"(function() {
  if (window.__mustSmartDarkApplied) return;
  window.__mustSmartDarkApplied = true;

  var STYLE_ID = '__must_smart_dark_css';

  function parseRgb(str) {
    if (!str || str === 'transparent') return null;
    var m = str.match(/rgba?\((\d+),\s*(\d+),\s*(\d+)(?:,\s*([\d.]+))?\)/);
    if (!m) return null;
    if (m[4] !== undefined && parseFloat(m[4]) < 0.25) return null;
    return [parseInt(m[1], 10), parseInt(m[2], 10), parseInt(m[3], 10)];
  }

  function luminance(rgb) {
    return (0.2126 * rgb[0] + 0.7152 * rgb[1] + 0.0722 * rgb[2]) / 255.0;
  }

  function hasDarkHints() {
    var host = (location && location.hostname ? location.hostname : '').toLowerCase();
    if (/(^|\.)(youtube\.com|youtu\.be|github\.com|reddit\.com)$/.test(host)) return true;
    var root = document.documentElement;
    var body = document.body;
    var meta = document.querySelector('meta[name="color-scheme"]');
    var metaVal = meta ? (meta.getAttribute('content') || '').toLowerCase() : '';
    if (metaVal.indexOf('dark') === 0 || (metaVal.indexOf('dark') !== -1 && metaVal.indexOf('light') === -1)) return true;
    var csRoot = root ? getComputedStyle(root) : null;
    if (csRoot && csRoot.colorScheme && csRoot.colorScheme.trim() === 'dark') return true;
    var darkAttr = function(el) {
      if (!el) return false;
      var t = (el.getAttribute('data-theme') || el.getAttribute('data-color-mode') || el.getAttribute('data-bs-theme') || '').toLowerCase();
      if (t.indexOf('dark') !== -1 || t.indexOf('night') !== -1 || t.indexOf('midnight') !== -1) return true;
      if (el.hasAttribute('dark')) return true;
      var cls = (typeof el.className === 'string' ? el.className : '').toLowerCase();
      return /(?:^|\s)(?:dark|dark-theme|theme-dark|dark-mode|night-mode)(?:\s|$)/.test(cls);
    };
    if (darkAttr(root) || darkAttr(body)) return true;
    return false;
  }

  function samplePageLuminance() {
    var samples = [];
    var pushEl = function(el) {
      if (!el || el.nodeType !== 1) return;
      try {
        var rgb = parseRgb(getComputedStyle(el).backgroundColor);
        if (rgb) samples.push(luminance(rgb));
      } catch (_) {}
    };
    pushEl(document.body);
    pushEl(document.documentElement);
    pushEl(document.querySelector('main, [role="main"], #content, #app'));
    try {
      var cx = Math.floor(window.innerWidth * 0.5);
      var cy = Math.floor(window.innerHeight * 0.4);
      var stack = document.elementsFromPoint ? document.elementsFromPoint(cx, cy) : [];
      for (var i = 0; i < Math.min(stack.length, 4); i++) {
        pushEl(stack[i]);
      }
    } catch (_) {}
    if (samples.length === 0) return null;
    var sum = 0;
    for (var j = 0; j < samples.length; j++) sum += samples[j];
    return sum / samples.length;
  }

  function removeFilter() {
    var root = document.documentElement;
    if (root) root.classList.remove('__must_dark_root');
    var el = document.getElementById(STYLE_ID);
    if (el && el.parentNode) el.parentNode.removeChild(el);
  }

  function evaluateAndApply() {
    try {
      var root = document.documentElement;
      if (!root) return;
      if (hasDarkHints()) { removeFilter(); return; }
      var lum = samplePageLuminance();
      if (lum !== null && lum < 0.36) { removeFilter(); return; }
      if (document.getElementById(STYLE_ID)) return;
      root.classList.add('__must_dark_root');
      var st = document.createElement('style');
      st.id = STYLE_ID;
      st.textContent =
        ':root { color-scheme: dark; }\n' +
        'html.__must_dark_root { filter: invert(0.91) hue-rotate(180deg) brightness(0.97) contrast(0.95); background: #111318 !important; }\n' +
        'html.__must_dark_root img, html.__must_dark_root picture, html.__must_dark_root video, ' +
        'html.__must_dark_root canvas, html.__must_dark_root iframe, html.__must_dark_root embed, ' +
        'html.__must_dark_root object, html.__must_dark_root svg[class*="logo"], html.__must_dark_root svg.emoji, ' +
        'html.__must_dark_root [style*="background-image"], html.__must_dark_root #__ilpanda_reader_host, ' +
        'html.__must_dark_root #__ilpanda_glass_band, html.__must_dark_root #__ilpanda_translate_bar, ' +
        'html.__must_dark_root #__ilpanda_drm_notice { filter: invert(1) hue-rotate(180deg) !important; }\n' +
        'html.__must_dark_root video:fullscreen, html.__must_dark_root :fullscreen { filter: none !important; }\n' +
        'html.__must_dark_root img[src$=".svg"] { filter: invert(1) hue-rotate(180deg) brightness(1.05) !important; }\n';
      (document.head || root).appendChild(st);
    } catch (_) {}
  }

  function bindThemeObserver() {
    try {
      var root = document.documentElement;
      if (!root || !window.MutationObserver) return;
      var timer = null;
      var obs = new MutationObserver(function() {
        if (timer) return;
        timer = setTimeout(function() { timer = null; evaluateAndApply(); }, 250);
      });
      var opts = { attributes: true, attributeFilter: ['class', 'data-theme', 'data-color-mode', 'data-bs-theme', 'dark'] };
      obs.observe(root, opts);
      if (document.body) obs.observe(document.body, opts);
    } catch (_) {}
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', function() {
      evaluateAndApply();
      bindThemeObserver();
      setTimeout(evaluateAndApply, 900);
    }, { once: true });
  } else {
    evaluateAndApply();
    bindThemeObserver();
    setTimeout(evaluateAndApply, 900);
  }
})();"#
    }

    /// Lightweight Liquid Glass frosted backdrop band rendered along the top edge behind the
    /// translucent GTK3 floating chrome, blurring live web page content in real time.
    pub fn generate_liquid_glass_band_script(height_px: u16) -> String {
        let h = height_px.clamp(56, 160);
        format!(
            r#"(function() {{
  try {{
    var ID = '__ilpanda_glass_band';
    var existing = document.getElementById(ID);
    if (existing) {{
      existing.style.height = '{h}px';
      return;
    }}
    var el = document.createElement('div');
    el.id = ID;
    el.setAttribute('aria-hidden', 'true');
    if (document.querySelector('video')) return;
    el.style.cssText = 'position:fixed;top:0;left:0;right:0;height:{h}px;pointer-events:none;z-index:2147483640;' +
      'backdrop-filter:blur(22px) saturate(175%);-webkit-backdrop-filter:blur(22px) saturate(175%);' +
      'background:linear-gradient(180deg, rgba(16,18,26,0.34) 0%, rgba(16,18,26,0.16) 72%, rgba(16,18,26,0.0) 100%);' +
      'border-bottom:1px solid rgba(255,255,255,0.08);transition:opacity 180ms ease;';
    (document.documentElement || document.body).appendChild(el);
  }} catch (_) {{}}
}})();"#,
            h = h
        )
    }

    /// Removes the injected Liquid Glass top band when the user disables Liquid Glass.
    pub fn generate_remove_liquid_glass_band_script() -> &'static str {
        "(function(){try{var e=document.getElementById('__ilpanda_glass_band');if(e&&e.parentNode)e.parentNode.removeChild(e);}catch(_){}})();"
    }

    /// Lightweight passive scroll/wheel script that notifies native chrome (`ilpandaChrome`)
    /// to smoothly hide on downward scroll and reveal immediately on upward wheel/scroll or top of page.
    /// Zero DOM mutation, zero layout reads beyond `scrollY`, safe at 1Hz–160Hz+ VRR.
    pub fn generate_chrome_autohide_script() -> &'static str {
        r#"(function() {
  if (window.__ilpandaChromeAutoHide) return;
  window.__ilpandaChromeAutoHide = true;
  var lastY = window.scrollY || 0;
  var accumDown = 0;
  var accumUp = 0;
  var lastSent = true;
  var lastToggleAt = 0;
  var pending = false;

  function send(visible) {
    if (visible === lastSent) return;
    var now = Date.now();
    if (now - lastToggleAt < 350) return;
    lastToggleAt = now;
    lastSent = visible;
    try {
      if (window.webkit && window.webkit.messageHandlers && window.webkit.messageHandlers.ilpandaChrome) {
        window.webkit.messageHandlers.ilpandaChrome.postMessage(JSON.stringify({ visible: visible }));
      }
    } catch (_) {}
  }

  window.addEventListener('wheel', function(ev) {
    if (ev.ctrlKey || ev.metaKey) return;
    if (ev.deltaY < -6) {
      accumDown = 0;
      accumUp += Math.abs(ev.deltaY);
      if (accumUp >= 36) {
        accumUp = 0;
        send(true);
      }
    } else if (ev.deltaY > 14 && (window.scrollY || 0) > 100) {
      accumUp = 0;
      accumDown += ev.deltaY;
      if (accumDown >= 140) {
        accumDown = 0;
        send(false);
      }
    }
  }, { passive: true });

  window.addEventListener('scroll', function() {
    if (pending) return;
    pending = true;
    requestAnimationFrame(function() {
      pending = false;
      var y = window.scrollY || 0;
      if (y <= 10) {
        accumDown = 0;
        accumUp = 0;
        send(true);
      } else if (y < lastY - 12) {
        accumDown = 0;
        accumUp += (lastY - y);
        if (accumUp >= 36) {
          accumUp = 0;
          send(true);
        }
      } else if (y > lastY + 12 && y > 120) {
        accumUp = 0;
        accumDown += (y - lastY);
        if (accumDown >= 140) {
          accumDown = 0;
          send(false);
        }
      }
      lastY = y;
    });
  }, { passive: true });
})();"#
    }

    /// Lightweight 4-corner radial mask overlay (zero backdrop-filter, zero GPU cost)
    /// giving web viewports crisp rounded corners matching the outer browser frame.
    pub fn generate_viewport_corner_mask_css(frame_hex: &str, radius_px: u8) -> String {
        let safe_hex = if frame_hex.starts_with('#')
            && frame_hex.len() == 7
            && frame_hex[1..].bytes().all(|b| b.is_ascii_hexdigit())
        {
            frame_hex
        } else {
            "#101219"
        };
        let r = radius_px.clamp(6, 16);
        format!(
            "html::before,html::after,body::before,body::after{{}}\n\
             html{{background-color:{safe_hex};}}\n\
             #__ilpanda_c_tl,#__ilpanda_c_tr,#__ilpanda_c_bl,#__ilpanda_c_br{{position:fixed;width:{r}px;height:{r}px;pointer-events:none;z-index:2147483646;}}\n\
             #__ilpanda_c_tl{{top:0;left:0;background:radial-gradient(circle at 100% 100%,transparent {r}px,{safe_hex} {r}.5px);}}\n\
             #__ilpanda_c_tr{{top:0;right:0;background:radial-gradient(circle at 0% 100%,transparent {r}px,{safe_hex} {r}.5px);}}\n\
             #__ilpanda_c_bl{{bottom:0;left:0;background:radial-gradient(circle at 100% 0%,transparent {r}px,{safe_hex} {r}.5px);}}\n\
             #__ilpanda_c_br{{bottom:0;right:0;background:radial-gradient(circle at 0% 0%,transparent {r}px,{safe_hex} {r}.5px);}}"
        )
    }

    pub fn generate_corner_mask_script(frame_hex: &str, radius_px: u8) -> String {
        let safe_hex = if frame_hex.starts_with('#')
            && frame_hex.len() == 7
            && frame_hex[1..].bytes().all(|b| b.is_ascii_hexdigit())
        {
            frame_hex
        } else {
            "#101219"
        };
        let r = radius_px.clamp(6, 16);
        format!(
            r#"(function(){{
  var col="{safe_hex}",r={r};
  var corners=[["tl","top:0;left:0","100% 100%"],["tr","top:0;right:0","0% 100%"],["bl","bottom:0;left:0","100% 0%"],["br","bottom:0;right:0","0% 0%"]];
  function ensure(){{
    var root=document.documentElement;if(!root)return;
    for(var i=0;i<corners.length;i++){{
      var c=corners[i],id="__ilpanda_c_"+c[0],el=document.getElementById(id);
      if(!el){{el=document.createElement("div");el.id=id;el.setAttribute("aria-hidden","true");root.appendChild(el);}}
      el.style.cssText="position:fixed;"+c[1]+";width:"+r+"px;height:"+r+"px;pointer-events:none;z-index:2147483646;background:radial-gradient(circle at "+c[2]+",transparent "+(r-0.5)+"px,"+col+" "+r+"px);";
    }}
  }}
  ensure();
}})();"#
        )
    }

    /// Extracts the active website's dominant theme color (`<meta name="theme-color">` or header/body bg)
    /// and posts it back to Rust via `ilpandaTheme` IPC for Dynamic Site Color chrome tinting.
    pub fn generate_theme_color_extractor_script() -> &'static str {
        r#"(function() {
  try {
    function rgbToHex(str) {
      if (!str || str === 'transparent') return '';
      var m = str.match(/rgba?\((\d+),\s*(\d+),\s*(\d+)(?:,\s*([\d.]+))?\)/);
      if (!m) return '';
      if (m[4] !== undefined && parseFloat(m[4]) < 0.3) return '';
      var h = function(n) { return ('0' + Math.max(0, Math.min(255, parseInt(n, 10))).toString(16)).slice(-2); };
      return '#' + h(m[1]) + h(m[2]) + h(m[3]);
    }
    function sendColor() {
      var color = '';
      var meta = document.querySelector('meta[name="theme-color"]');
      if (meta && meta.content && /^#[0-9a-fA-F]{3,8}$/.test(meta.content.trim())) {
        color = meta.content.trim();
      }
      if (!color) {
        var header = document.querySelector('header, nav, [role="banner"]');
        if (header) color = rgbToHex(getComputedStyle(header).backgroundColor);
      }
      if (!color && document.body) color = rgbToHex(getComputedStyle(document.body).backgroundColor);
      if (!color && document.documentElement) color = rgbToHex(getComputedStyle(document.documentElement).backgroundColor);
      if (color && window.webkit && window.webkit.messageHandlers && window.webkit.messageHandlers.ilpandaTheme) {
        window.webkit.messageHandlers.ilpandaTheme.postMessage(JSON.stringify({ color: color }));
      }
    }
    if (document.readyState === 'loading') {
      document.addEventListener('DOMContentLoaded', function() { setTimeout(sendColor, 180); }, { once: true });
    } else {
      setTimeout(sendColor, 180);
    }
  } catch (_) {}
})();"#
    }

    /// Probes EME/CDM readiness without injecting intrusive DOM banners into third-party sites (BUG-123).
    /// Posts a structured `ilpandaDrm` IPC event so the native shell can display an unobtrusive badge.
    pub fn generate_drm_probe_script() -> &'static str {
        r#"(function() {
  try {
    if (window.__ilpandaDrmChecked) return;
    window.__ilpandaDrmChecked = true;
    var notifyShell = function(available, reason) {
      try {
        if (window.webkit && window.webkit.messageHandlers && window.webkit.messageHandlers.ilpandaDrm) {
          window.webkit.messageHandlers.ilpandaDrm.postMessage(JSON.stringify({
            available: !!available,
            reason: reason || '',
            origin: location.origin || ''
          }));
        }
      } catch (_) {}
    };
    if (!navigator.requestMediaKeySystemAccess) { notifyShell(false, 'eme-unavailable'); return; }
    navigator.requestMediaKeySystemAccess('com.widevine.alpha', [{
      initDataTypes: ['cenc'],
      videoCapabilities: [{ contentType: 'video/mp4; codecs="avc1.42E01E"' }]
    }]).then(function() { notifyShell(true, 'cdm-ready'); })
      .catch(function() { notifyShell(false, 'cdm-missing'); });
  } catch (_) {}
})();"#
    }

    /// Non-destructive Readability-style Reader Mode overlay in isolated Shadow DOM (`#__ilpanda_reader_host`).
    /// Toggling a second time instantly removes the overlay and restores the exact original page.
    pub fn generate_reader_mode_toggle_script() -> &'static str {
        r##"(function() {
  var HOST_ID = '__ilpanda_reader_host';
  var existing = document.getElementById(HOST_ID);
  if (existing) {
    if (existing.parentNode) existing.parentNode.removeChild(existing);
    document.documentElement.style.overflow = existing.dataset.prevOverflow || '';
    if (existing.__ilpandaEsc) window.removeEventListener('keydown', existing.__ilpandaEsc, true);
    return;
  }

  function scoreNode(el) {
    var txt = (el.innerText || '').trim();
    if (txt.length < 180) return 0;
    var pCount = el.querySelectorAll('p').length;
    var linkLen = 0;
    var links = el.querySelectorAll('a');
    for (var i = 0; i < links.length; i++) linkLen += (links[i].innerText || '').length;
    var linkDensity = txt.length > 0 ? linkLen / txt.length : 1;
    var tagBonus = el.tagName === 'ARTICLE' ? 120 : (el.tagName === 'MAIN' ? 90 : 0);
    var cls = (el.className && typeof el.className === 'string' ? el.className : '').toLowerCase();
    var neg = /(nav|menu|sidebar|footer|header|comment|cookie|modal|popup|banner|related)/.test(cls) ? -200 : 0;
    return tagBonus + neg + (pCount * 35) + Math.min(txt.length, 4000) * (1 - Math.min(0.9, linkDensity));
  }

  var root = document.querySelector('article') || document.querySelector('main') || document.querySelector('[role="main"]');
  if (!root || (root.innerText || '').trim().length < 220) {
    var best = null, bestScore = 0;
    var cands = document.querySelectorAll('article, main, section, div');
    for (var i = 0; i < Math.min(cands.length, 400); i++) {
      var s = scoreNode(cands[i]);
      if (s > bestScore) { bestScore = s; best = cands[i]; }
    }
    root = best || document.body;
  }

  var title = (document.querySelector('h1') && document.querySelector('h1').innerText.trim())
    || document.title || 'Articolo';
  var metaAuthor = document.querySelector('meta[name="author"], [rel="author"]');
  var byline = metaAuthor ? (metaAuthor.content || metaAuthor.innerText || '').trim() : '';

  var clone = root.cloneNode(true);
  var junk = clone.querySelectorAll('script,style,noscript,iframe,svg,form,button,nav,aside,footer,header,.ad,.ads,.advertisement,[role="banner"],[role="navigation"],[aria-hidden="true"]');
  for (var j = 0; j < junk.length; j++) {
    if (junk[j].parentNode) junk[j].parentNode.removeChild(junk[j]);
  }
  var words = ((clone.innerText || '').trim().match(/\S+/g) || []).length;
  var readMins = Math.max(1, Math.round(words / 220));

  var host = document.createElement('div');
  host.id = HOST_ID;
  host.dataset.prevOverflow = document.documentElement.style.overflow || '';
  host.style.cssText = 'position:fixed;inset:0;z-index:2147483645;display:block;';
  document.documentElement.style.overflow = 'hidden';

  var shadow = host.attachShadow({ mode: 'open' });
  var state = { font: 'serif', size: 19, width: 720, theme: 'glass' };

  var style = document.createElement('style');
  var wrap = document.createElement('div');
  wrap.className = 'r-wrap theme-glass';

  var bar = document.createElement('div');
  bar.className = 'r-bar';
  var brandEl = document.createElement('div');
  brandEl.className = 'r-brand';
  brandEl.textContent = '📖 Modalità Lettura';
  var ctrlEl = document.createElement('div');
  ctrlEl.className = 'r-controls';
  var readerBtns = [
    ['font', '', 'Cambia font', 'Aa', ''],
    ['dec', '', 'Testo più piccolo', 'A-', ''],
    ['inc', '', 'Testo più grande', 'A+', ''],
    ['width', '', 'Larghezza colonna', '↔', ''],
    ['theme', 'glass', '', 'Glass', ''],
    ['theme', 'light', '', 'Chiaro', ''],
    ['theme', 'sepia', '', 'Seppia', ''],
    ['theme', 'dark', '', 'Scuro', ''],
    ['theme', 'oled', '', 'OLED', ''],
    ['close', '', 'Esci (Esc)', '✕', 'r-close']
  ];
  for (var bi = 0; bi < readerBtns.length; bi++) {
    var rb = document.createElement('button');
    rb.setAttribute('data-act', readerBtns[bi][0]);
    if (readerBtns[bi][1]) rb.setAttribute('data-val', readerBtns[bi][1]);
    if (readerBtns[bi][2]) rb.title = readerBtns[bi][2];
    if (readerBtns[bi][4]) rb.className = readerBtns[bi][4];
    rb.textContent = readerBtns[bi][3];
    ctrlEl.appendChild(rb);
  }
  bar.appendChild(brandEl);
  bar.appendChild(ctrlEl);

  var paper = document.createElement('article');
  paper.className = 'r-paper';

  var h1 = document.createElement('h1');
  h1.textContent = title;
  paper.appendChild(h1);

  var meta = document.createElement('div');
  meta.className = 'r-meta';
  meta.textContent = (byline ? byline + ' · ' : '') + readMins + ' min di lettura · ' + words + ' parole';
  paper.appendChild(meta);

  var allowedTags = { P:1,H2:1,H3:1,H4:1,H5:1,H6:1,UL:1,OL:1,LI:1,BLOCKQUOTE:1,PRE:1,CODE:1,EM:1,STRONG:1,B:1,I:1,A:1,IMG:1,FIGURE:1,FIGCAPTION:1,TABLE:1,THEAD:1,TBODY:1,TR:1,TH:1,TD:1,HR:1,BR:1,SPAN:1,DIV:1 };
  function sanitize(node, parent) {
    if (node.nodeType === 3) {
      parent.appendChild(document.createTextNode(node.nodeValue));
      return;
    }
    if (node.nodeType !== 1) return;
    if (!allowedTags[node.tagName]) {
      for (var k = 0; k < node.childNodes.length; k++) sanitize(node.childNodes[k], parent);
      return;
    }
    var el = document.createElement(node.tagName.toLowerCase());
    if (node.tagName === 'A' && /^https?:\/\//i.test(node.getAttribute('href') || '')) {
      el.setAttribute('href', node.getAttribute('href'));
      el.setAttribute('target', '_blank');
      el.setAttribute('rel', 'noopener noreferrer');
    } else if (node.tagName === 'IMG') {
      var src = node.getAttribute('src') || '';
      if (/^https?:\/\//i.test(src)) {
        el.setAttribute('src', src);
        el.setAttribute('alt', node.getAttribute('alt') || '');
        el.setAttribute('loading', 'lazy');
      } else {
        return;
      }
    }
    for (var m = 0; m < node.childNodes.length; m++) sanitize(node.childNodes[m], el);
    parent.appendChild(el);
  }
  var bodyDiv = document.createElement('div');
  bodyDiv.className = 'r-body';
  sanitize(clone, bodyDiv);
  paper.appendChild(bodyDiv);

  wrap.appendChild(bar);
  wrap.appendChild(paper);
  shadow.appendChild(style);
  shadow.appendChild(wrap);

  function renderCss() {
    var fontStack = state.font === 'serif'
      ? 'Georgia, "Liberation Serif", "Times New Roman", serif'
      : (state.font === 'mono' ? '"JetBrains Mono", ui-monospace, monospace' : 'system-ui, -apple-system, "Segoe UI", sans-serif');
    var palette = {
      glass: { bg: 'rgba(13,16,24,0.78)', blur: 'blur(28px) saturate(165%)', card: 'rgba(24,28,40,0.72)', fg: '#EEF1F8', muted: '#9BA5BE', border: 'rgba(255,255,255,0.14)', accent: '#8FA0FF' },
      light: { bg: '#F7F8FC', blur: 'none', card: '#FFFFFF', fg: '#1A1D26', muted: '#5A6275', border: 'rgba(0,0,0,0.08)', accent: '#4C5FD5' },
      sepia: { bg: '#F4ECDD', blur: 'none', card: '#FBF5E8', fg: '#3A2E20', muted: '#6F5D47', border: 'rgba(70,50,20,0.12)', accent: '#8C5A2B' },
      dark:  { bg: '#12151C', blur: 'none', card: '#1A1E28', fg: '#E6EAF2', muted: '#8E98B0', border: 'rgba(255,255,255,0.09)', accent: '#8FA0FF' },
      oled:  { bg: '#000000', blur: 'none', card: '#07080B', fg: '#E8ECF4', muted: '#8A93A8', border: 'rgba(255,255,255,0.10)', accent: '#98A8FF' }
    }[state.theme];
    wrap.style.background = palette.bg;
    wrap.style.backdropFilter = palette.blur;
    wrap.style.webkitBackdropFilter = palette.blur;
    wrap.style.color = palette.fg;
    style.textContent =
      '.r-wrap{position:fixed;inset:0;overflow-y:auto;padding:74px 20px 64px;font-family:' + fontStack + ';transition:background 180ms ease,color 180ms ease;}' +
      '.r-bar{position:fixed;top:16px;left:50%;transform:translateX(-50%);z-index:2;display:flex;align-items:center;gap:14px;padding:8px 14px;border-radius:999px;background:' + palette.card + ';backdrop-filter:blur(22px);border:1px solid ' + palette.border + ';box-shadow:0 12px 32px rgba(0,0,0,0.32);font-family:system-ui,-apple-system,sans-serif;font-size:13px;max-width:96vw;overflow-x:auto;}' +
      '.r-brand{font-weight:700;white-space:nowrap;color:' + palette.fg + ';}' +
      '.r-controls{display:flex;gap:6px;align-items:center;}' +
      '.r-controls button{border:1px solid ' + palette.border + ';background:rgba(255,255,255,0.06);color:' + palette.fg + ';border-radius:999px;padding:4px 10px;font-size:12px;font-weight:600;cursor:pointer;white-space:nowrap;}' +
      '.r-controls button:hover{border-color:' + palette.accent + ';color:' + palette.accent + ';}' +
      '.r-controls .r-close{background:rgba(235,87,87,0.22);border-color:rgba(235,87,87,0.45);color:#ffd5d5;}' +
      '.r-paper{max-width:' + state.width + 'px;margin:0 auto;padding:40px 44px;border-radius:24px;background:' + palette.card + ';border:1px solid ' + palette.border + ';box-shadow:0 20px 56px rgba(0,0,0,0.26);font-size:' + state.size + 'px;line-height:1.72;}' +
      '.r-paper h1{font-size:1.9em;line-height:1.22;margin:0 0 12px;letter-spacing:-0.02em;}' +
      '.r-meta{font-family:system-ui,sans-serif;font-size:13px;color:' + palette.muted + ';margin-bottom:28px;padding-bottom:18px;border-bottom:1px solid ' + palette.border + ';}' +
      '.r-body p{margin:0 0 1.15em;}' +
      '.r-body h2,.r-body h3{margin:1.5em 0 0.5em;line-height:1.3;}' +
      '.r-body a{color:' + palette.accent + ';text-decoration:underline;text-underline-offset:3px;}' +
      '.r-body img{max-width:100%;height:auto;border-radius:14px;margin:18px 0;display:block;}' +
      '.r-body blockquote{margin:1.2em 0;padding:12px 18px;border-left:3px solid ' + palette.accent + ';background:rgba(127,140,255,0.08);border-radius:0 12px 12px 0;}' +
      '.r-body pre,.r-body code{font-family:ui-monospace,monospace;font-size:0.88em;background:rgba(127,127,127,0.14);border-radius:6px;padding:2px 5px;}' +
      '.r-body pre{padding:14px;overflow-x:auto;}' +
      '@media(max-width:640px){.r-paper{padding:24px 20px;}}';
  }

  function closeReader() {
    if (host.parentNode) host.parentNode.removeChild(host);
    document.documentElement.style.overflow = host.dataset.prevOverflow || '';
    window.removeEventListener('keydown', onEsc, true);
  }
  function onEsc(e) {
    if (e.key === 'Escape') { e.preventDefault(); closeReader(); }
  }
  host.__ilpandaEsc = onEsc;
  window.addEventListener('keydown', onEsc, true);

  bar.addEventListener('click', function(ev) {
    var btn = ev.target && ev.target.closest('button');
    if (!btn) return;
    var act = btn.getAttribute('data-act');
    if (act === 'close') closeReader();
    else if (act === 'font') {
      state.font = state.font === 'serif' ? 'sans' : (state.font === 'sans' ? 'mono' : 'serif');
      renderCss();
    } else if (act === 'dec') { state.size = Math.max(14, state.size - 2); renderCss(); }
    else if (act === 'inc') { state.size = Math.min(30, state.size + 2); renderCss(); }
    else if (act === 'width') {
      state.width = state.width === 720 ? 900 : (state.width === 900 ? 600 : 720);
      renderCss();
    } else if (act === 'theme') { state.theme = btn.getAttribute('data-val') || 'glass'; renderCss(); }
  });

  renderCss();
  document.documentElement.appendChild(host);
})();"##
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
      var pipTitle = document.createElement('span'); pipTitle.textContent = 'IlPanda PiP'; hdr.appendChild(pipTitle);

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

  window.__mustMediaControl = function(rawCmd) {
    var cmd = String(rawCmd || '').toLowerCase();
    var v = findVideo();
    if (!v) return false;
    if (cmd === 'playpause') { if (v.paused) v.play(); else v.pause(); }
    else if (cmd === 'play') { v.play(); }
    else if (cmd === 'pause') { v.pause(); }
    else if (cmd === 'next') { v.currentTime = Math.min(v.duration || (v.currentTime + 10), v.currentTime + 10); }
    else if (cmd === 'prev' || cmd === 'previous') { v.currentTime = Math.max(0, v.currentTime - 10); }
    else if (cmd === 'mute') { v.muted = !v.muted; }
    else if (cmd === 'pip') { window.__mustTogglePiP(); }
    return true;
  };
})();"##
    }

    /// Advanced isolated-world HTML5 Video Player Controller (§10):
    /// - Closed Shadow DOM overlay (zero `window.__must*` globals exposed to page scripts)
    /// - Playback speed `0.25x..=5.0x` with `preservesPitch = true`, quick presets, fine slider & loop guard
    /// - Volume `0%..=500%` using lazy Web Audio `GainNode` + `DynamicsCompressorNode` limiter above 100%
    ///   with CORS safety check and automatic reset to 100% per video source
    /// - Direct `http(s)` video download trigger via isolated `ilpandaMedia` script message handler
    /// - Local/Zero-Cloud subtitles & `"CC"` quick language selector (native `<track>` priority,
    ///   local offline dictionary cue translation via sanitized `VTTCue`, or local `.vtt`/`.srt` file upload)
    #[allow(clippy::too_many_arguments)]
    pub fn generate_advanced_video_player_script(
        speed_min: f32,
        speed_max: f32,
        remember_speed_per_site: bool,
        volume_boost_max: u16,
        subtitles_enabled: bool,
        preferred_sub_lang: &str,
        download_enabled: bool,
        packs_json: &str,
    ) -> String {
        let s_min = speed_min.clamp(0.25, 1.0);
        let s_max = speed_max.clamp(1.0, 5.0);
        let v_max = volume_boost_max.clamp(100, 500);
        let pref_lang_json =
            serde_json::to_string(preferred_sub_lang).unwrap_or_else(|_| "\"auto\"".to_string());
        let remember_flag = if remember_speed_per_site {
            "true"
        } else {
            "false"
        };
        let subs_flag = if subtitles_enabled { "true" } else { "false" };
        let dl_flag = if download_enabled { "true" } else { "false" };
        let safe_packs = if packs_json.trim().is_empty() {
            "{}"
        } else {
            packs_json
        };

        format!(
            r##"(function() {{
  "use strict";
  const CFG = {{
    speedMin: {s_min},
    speedMax: {s_max},
    rememberPerSite: {remember_flag},
    volMax: {v_max},
    subsEnabled: {subs_flag},
    prefLang: {pref_lang_json},
    dlEnabled: {dl_flag}
  }};
  const PACKS = {safe_packs};
  const LANG_NAMES = {{
    off: "Off",
    auto: "Auto",
    it: "Italiano",
    en: "Inglese",
    es: "Spagnolo",
    fr: "Francese",
    de: "Tedesco",
    pt: "Portoghese"
  }};
  const attached = new WeakMap();
  const audioNodes = new WeakMap();
  const SITE_KEY = "__ilpanda_vp_rate_" + location.origin;
  let globalSpeed = 1.0;
  try {{
    if (CFG.rememberPerSite) {{
      const saved = parseFloat(sessionStorage.getItem(SITE_KEY) || "1");
      if (isFinite(saved) && saved >= CFG.speedMin && saved <= CFG.speedMax) globalSpeed = saved;
    }}
  }} catch (_) {{}}

  function normalizeLang(raw) {{
    if (!raw) return "en";
    if (raw === "auto") return (navigator.language || "it").toLowerCase().slice(0, 2);
    return String(raw).toLowerCase().slice(0, 2);
  }}

  function compileDict(srcLang) {{
    const dict = PACKS[srcLang] || PACKS.en || {{}};
    const keys = Object.keys(dict).sort((a, b) => b.length - a.length);
    return keys.map(k => ({{
      re: new RegExp("\\b" + k.replace(/[.*+?^${{}}()|[\]\\]/g, "\\$&") + "\\b", "gi"),
      rep: dict[k]
    }}));
  }}

  function translateText(text, compiled) {{
    if (!text || !compiled.length) return text;
    let out = String(text);
    for (let i = 0; i < compiled.length; i++) {{
      out = out.replace(compiled[i].re, compiled[i].rep);
    }}
    return out;
  }}

  function isCorsSafeForAudio(video) {{
    try {{
      const src = video.currentSrc || video.src || "";
      if (!src || src.startsWith("blob:") || src.startsWith("data:")) return true;
      const u = new URL(src, location.href);
      if (u.origin === location.origin) return true;
      return video.crossOrigin !== null && video.crossOrigin !== "";
    }} catch (_) {{
      return false;
    }}
  }}

  function ensureAudioBoost(video, pct) {{
    if (pct <= 100) {{
      video.volume = Math.max(0, Math.min(1, pct / 100));
      const st = audioNodes.get(video);
      if (st && st.gain) st.gain.gain.value = 1.0;
      return {{ ok: true, msg: "" }};
    }}
    if (!isCorsSafeForAudio(video)) {{
      video.volume = 1.0;
      return {{ ok: false, msg: "Boost >100% bloccato da policy CORS del sito" }};
    }}
    try {{
      let st = audioNodes.get(video);
      if (!st) {{
        const AC = window.AudioContext || window.webkitAudioContext;
        if (!AC) return {{ ok: false, msg: "Web Audio non disponibile" }};
        const ctx = new AC();
        const src = ctx.createMediaElementSource(video);
        const gain = ctx.createGain();
        const limiter = ctx.createDynamicsCompressor();
        limiter.threshold.value = -3;
        limiter.knee.value = 6;
        limiter.ratio.value = 12;
        limiter.attack.value = 0.003;
        limiter.release.value = 0.15;
        src.connect(gain);
        gain.connect(limiter);
        limiter.connect(ctx.destination);
        st = {{ ctx, src, gain, limiter }};
        audioNodes.set(video, st);
      }}
      if (st.ctx.state === "suspended") st.ctx.resume().catch(() => {{}});
      video.volume = 1.0;
      st.gain.gain.value = Math.max(1.0, Math.min(CFG.volMax / 100, pct / 100));
      return {{ ok: true, msg: "" }};
    }} catch (_) {{
      return {{ ok: false, msg: "Boost audio non supportato su questa sorgente" }};
    }}
  }}

  function parseSrtOrVtt(raw) {{
    const lines = String(raw || "").replace(/\r\n/g, "\n").replace(/\r/g, "\n").split("\n");
    const cues = [];
    const toSec = (t) => {{
      const m = t.trim().replace(",", ".").match(/(?:(\d+):)?(\d+):(\d+(?:\.\d+)?)/);
      if (!m) return 0;
      return (parseInt(m[1] || "0", 10) * 3600) + (parseInt(m[2], 10) * 60) + parseFloat(m[3]);
    }};
    for (let i = 0; i < lines.length; i++) {{
      const line = lines[i];
      if (!line.includes("-->")) continue;
      const parts = line.split("-->");
      const start = toSec(parts[0]);
      const end = toSec(parts[1].split(" ")[0]);
      const textLines = [];
      i++;
      while (i < lines.length && lines[i].trim() !== "") {{
        textLines.push(lines[i].replace(/<[^>]*>/g, ""));
        i++;
      }}
      if (end > start && textLines.length) cues.push({{ start, end, text: textLines.join("\n") }});
    }}
    return cues;
  }}

  function applySubtitleSelection(video, mode, statusEl) {{
    const tracks = video.textTracks || [];
    for (let i = 0; i < tracks.length; i++) {{
      tracks[i].mode = "disabled";
    }}
    if (mode === "off") {{
      statusEl.textContent = "Sottotitoli disattivati";
      return;
    }}
    const target = normalizeLang(mode);
    for (let i = 0; i < tracks.length; i++) {{
      const t = tracks[i];
      const tl = (t.language || "").toLowerCase().slice(0, 2);
      if ((t.kind === "subtitles" || t.kind === "captions") && tl === target) {{
        t.mode = "showing";
        statusEl.textContent = "Traccia nativa attiva (" + (t.label || target.toUpperCase()) + ")";
        return;
      }}
    }}
    let sourceTrack = null;
    for (let i = 0; i < tracks.length; i++) {{
      const t = tracks[i];
      if ((t.kind === "subtitles" || t.kind === "captions") && t.label && !t.label.startsWith("IlPanda Locale")) {{
        sourceTrack = t;
        break;
      }}
    }}
    if (sourceTrack) {{
      sourceTrack.mode = "hidden";
      const srcLang = (sourceTrack.language || "en").toLowerCase().slice(0, 2);
      const compiled = compileDict(srcLang);
      let localTrack = null;
      for (let i = 0; i < tracks.length; i++) {{
        if (tracks[i].label === "IlPanda Locale (" + target.toUpperCase() + ")") {{
          localTrack = tracks[i];
          break;
        }}
      }}
      if (!localTrack) {{
        localTrack = video.addTextTrack("subtitles", "IlPanda Locale (" + target.toUpperCase() + ")", target);
      }}
      const rebuild = () => {{
        try {{
          while (localTrack.cues && localTrack.cues.length) localTrack.removeCue(localTrack.cues[0]);
          const cues = sourceTrack.cues || [];
          for (let j = 0; j < cues.length; j++) {{
            const c = cues[j];
            const cleanText = translateText(String(c.text || "").replace(/<[^>]*>/g, ""), compiled);
            localTrack.addCue(new VTTCue(c.startTime, c.endTime, cleanText));
          }}
        }} catch (_) {{}}
      }};
      rebuild();
      localTrack.mode = "showing";
      statusEl.textContent = "Traduzione locale attiva (" + srcLang.toUpperCase() + " \u2192 " + target.toUpperCase() + ")";
      return;
    }}
    statusEl.textContent = "Nessuna traccia sottotitoli nel video (solo locale Zero-Cloud)";
  }}

  function attachController(video) {{
    if (attached.has(video)) return;
    const rect = video.getBoundingClientRect();
    if (rect.width > 0 && rect.width < 160 && rect.height > 0 && rect.height < 90) return;

    const host = document.createElement("div");
    host.setAttribute("data-ilpanda-vp", "1");
    host.style.cssText = "position:fixed;z-index:2147483640;pointer-events:none;opacity:0;transition:opacity 160ms ease;";
    const shadow = host.attachShadow({{ mode: "closed" }});

    const style = document.createElement("style");
    style.textContent = [
      ":host{{all:initial;font:600 11px/1.2 system-ui,-apple-system,sans-serif;color:#F3F4F6;}}",
      ".bar{{pointer-events:auto;display:flex;align-items:center;gap:5px;padding:4px 8px;border-radius:10px;",
      "background:rgba(19,20,27,0.92);border:1px solid rgba(255,255,255,0.14);",
      "box-shadow:0 8px 24px rgba(0,0,0,0.45);user-select:none;}}",
      "button{{all:unset;cursor:pointer;padding:3px 6px;border-radius:6px;background:rgba(255,255,255,0.08);",
      "color:#E5E7EB;font-weight:600;font-size:11px;transition:background 120ms;}}",
      "button:hover{{background:rgba(123,140,255,0.35);}}",
      "button:disabled{{opacity:0.4;cursor:not-allowed;}}",
      ".sep{{width:1px;height:14px;background:rgba(255,255,255,0.14);margin:0 1px;}}",
      ".panel{{pointer-events:auto;margin-top:4px;padding:8px 10px;border-radius:10px;background:rgba(19,20,27,0.95);",
      "border:1px solid rgba(255,255,255,0.14);box-shadow:0 12px 30px rgba(0,0,0,0.55);display:none;min-width:220px;}}",
      ".panel.open{{display:block;}}",
      ".row{{display:flex;align-items:center;justify-content:space-between;gap:8px;margin-bottom:6px;}}",
      ".row:last-child{{margin-bottom:0;}}",
      ".presets{{display:flex;flex-wrap:wrap;gap:4px;margin-top:4px;}}",
      "input[type=range]{{width:120px;accent-color:#7B8CFF;}}",
      "select{{background:#1F2230;color:#F3F4F6;border:1px solid rgba(255,255,255,0.18);border-radius:6px;padding:2px 6px;font-size:11px;}}",
      ".warn{{color:#F59E0B;font-size:10px;margin-top:3px;}}",
      ".danger{{color:#F87171;font-size:10px;margin-top:3px;}}",
      ".note{{color:#9CA3AF;font-size:10px;margin-top:4px;font-weight:500;}}"
    ].join("");
    shadow.appendChild(style);

    const bar = document.createElement("div");
    bar.className = "bar";
    const btnSpeed = document.createElement("button");
    btnSpeed.textContent = globalSpeed.toFixed(2).replace(/\.00$/, "") + "x";
    btnSpeed.title = "Velocit\u00e0 riproduzione (0.25x - " + CFG.speedMax + "x)";

    const btnVol = document.createElement("button");
    btnVol.textContent = "100%";
    btnVol.title = "Amplificazione volume (0% - " + CFG.volMax + "%)";

    const btnCC = document.createElement("button");
    btnCC.textContent = "CC";
    btnCC.title = "Sottotitoli locali e lingua";

    const btnDl = document.createElement("button");
    btnDl.textContent = "\u2193";
    btnDl.title = "Scarica video";

    bar.appendChild(btnSpeed);
    bar.appendChild(btnVol);
    bar.appendChild(btnCC);
    if (CFG.dlEnabled) {{
      const sep = document.createElement("span");
      sep.className = "sep";
      bar.appendChild(sep);
      bar.appendChild(btnDl);
    }}
    shadow.appendChild(bar);

    const speedPanel = document.createElement("div");
    speedPanel.className = "panel";
    const sRow = document.createElement("div");
    sRow.className = "row";
    const sLbl = document.createElement("span");
    sLbl.textContent = "Velocit\u00e0";
    const sRange = document.createElement("input");
    sRange.type = "range";
    sRange.min = String(CFG.speedMin);
    sRange.max = String(CFG.speedMax);
    sRange.step = "0.05";
    sRange.value = String(globalSpeed);
    sRow.appendChild(sLbl);
    sRow.appendChild(sRange);
    speedPanel.appendChild(sRow);
    const presetsDiv = document.createElement("div");
    presetsDiv.className = "presets";
    [0.5, 1, 1.25, 1.5, 2, 3, 5].filter(v => v >= CFG.speedMin && v <= CFG.speedMax).forEach(val => {{
      const b = document.createElement("button");
      b.textContent = val + "x";
      b.onclick = () => setRate(val);
      presetsDiv.appendChild(b);
    }});
    speedPanel.appendChild(presetsDiv);
    shadow.appendChild(speedPanel);

    const volPanel = document.createElement("div");
    volPanel.className = "panel";
    const vRow = document.createElement("div");
    vRow.className = "row";
    const vLbl = document.createElement("span");
    vLbl.textContent = "Volume";
    const vRange = document.createElement("input");
    vRange.type = "range";
    vRange.min = "0";
    vRange.max = String(CFG.volMax);
    vRange.step = "5";
    vRange.value = "100";
    vRow.appendChild(vLbl);
    vRow.appendChild(vRange);
    volPanel.appendChild(vRow);
    const vWarn = document.createElement("div");
    vWarn.className = "note";
    vWarn.textContent = "Limitatore anti-clipping attivo sopra 100%";
    volPanel.appendChild(vWarn);
    shadow.appendChild(volPanel);

    const ccPanel = document.createElement("div");
    ccPanel.className = "panel";
    const ccRow = document.createElement("div");
    ccRow.className = "row";
    const ccLbl = document.createElement("span");
    ccLbl.textContent = "Lingua CC";
    const ccSelect = document.createElement("select");
    Object.keys(LANG_NAMES).forEach(code => {{
      const opt = document.createElement("option");
      opt.value = code;
      opt.textContent = LANG_NAMES[code];
      ccSelect.appendChild(opt);
    }});
    ccSelect.value = CFG.subsEnabled ? (LANG_NAMES[CFG.prefLang] ? CFG.prefLang : "auto") : "off";
    ccRow.appendChild(ccLbl);
    ccRow.appendChild(ccSelect);
    ccPanel.appendChild(ccRow);
    const ccStatus = document.createElement("div");
    ccStatus.className = "note";
    ccStatus.textContent = "Modalit\u00e0 locale Zero-Cloud";
    const ccFileBtn = document.createElement("button");
    ccFileBtn.textContent = "Carica .vtt / .srt locale";
    ccFileBtn.style.marginTop = "6px";
    const ccFile = document.createElement("input");
    ccFile.type = "file";
    ccFile.accept = ".vtt,.srt";
    ccFile.style.display = "none";
    ccFileBtn.onclick = () => ccFile.click();
    ccFile.onchange = () => {{
      const f = ccFile.files && ccFile.files[0];
      if (!f) return;
      const reader = new FileReader();
      reader.onload = () => {{
        const cues = parseSrtOrVtt(reader.result);
        const tr = video.addTextTrack("subtitles", "Locale: " + f.name, "und");
        cues.forEach(c => {{
          try {{ tr.addCue(new VTTCue(c.start, c.end, c.text)); }} catch (_) {{}}
        }});
        for (let i = 0; i < video.textTracks.length; i++) video.textTracks[i].mode = "disabled";
        tr.mode = "showing";
        ccStatus.textContent = "Caricati " + cues.length + " sottotitoli da " + f.name;
      }};
      reader.readAsText(f);
    }};
    ccPanel.appendChild(ccStatus);
    ccPanel.appendChild(ccFileBtn);
    ccPanel.appendChild(ccFile);
    shadow.appendChild(ccPanel);

    let userSetSpeed = Math.abs(globalSpeed - 1.0) > 0.01;
    let lastRateGuard = [];
    let currentVol = 100;
    let lastSrc = video.currentSrc || video.src || "";
    const ac = (typeof AbortController !== "undefined") ? new AbortController() : null;
    const sigOpt = ac ? {{ passive: true, signal: ac.signal }} : {{ passive: true }};

    function setRate(val) {{
      const clamped = Math.max(CFG.speedMin, Math.min(CFG.speedMax, Number(val) || 1));
      globalSpeed = clamped;
      userSetSpeed = Math.abs(clamped - 1.0) > 0.01;
      try {{
        video.preservesPitch = true;
        if ("webkitPreservesPitch" in video) video.webkitPreservesPitch = true;
        video.playbackRate = clamped;
      }} catch (_) {{}}
      sRange.value = String(clamped);
      btnSpeed.textContent = clamped.toFixed(2).replace(/\.00$/, "") + "x";
      try {{
        if (CFG.rememberPerSite) sessionStorage.setItem(SITE_KEY, String(clamped));
      }} catch (_) {{}}
    }}

    function updateDownloadState() {{
      const src = video.currentSrc || video.src || "";
      const hasDrm = !!video.mediaKeys;
      const isDirect = /^https?:\/\//i.test(src) && !hasDrm;
      btnDl.disabled = !isDirect;
      btnDl.title = isDirect
        ? "Scarica video corrente"
        : (hasDrm
            ? "Contenuto protetto (DRM): download non disponibile"
            : "Flusso streaming segmentato (blob/MSE): download diretto non disponibile");
    }}

    function closeAllPanels(except) {{
      [speedPanel, volPanel, ccPanel].forEach(p => {{ if (p !== except) p.classList.remove("open"); }});
    }}

    btnSpeed.onclick = (e) => {{ e.stopPropagation(); const open = !speedPanel.classList.contains("open"); closeAllPanels(speedPanel); speedPanel.classList.toggle("open", open); }};
    btnVol.onclick = (e) => {{ e.stopPropagation(); const open = !volPanel.classList.contains("open"); closeAllPanels(volPanel); volPanel.classList.toggle("open", open); }};
    btnCC.onclick = (e) => {{ e.stopPropagation(); const open = !ccPanel.classList.contains("open"); closeAllPanels(ccPanel); ccPanel.classList.toggle("open", open); }};
    btnDl.onclick = (e) => {{
      e.stopPropagation();
      const src = video.currentSrc || video.src || "";
      if (!/^https?:\/\//i.test(src) || video.mediaKeys) return;
      try {{
        if (window.webkit && window.webkit.messageHandlers && window.webkit.messageHandlers.ilpandaMedia) {{
          window.webkit.messageHandlers.ilpandaMedia.postMessage(JSON.stringify({{ action: "download", url: src }}));
        }}
      }} catch (_) {{}}
    }};

    sRange.oninput = () => setRate(sRange.value);
    vRange.oninput = () => {{
      currentVol = Math.max(0, Math.min(CFG.volMax, parseInt(vRange.value, 10) || 100));
      const res = ensureAudioBoost(video, currentVol);
      if (!res.ok) {{
        currentVol = 100;
        vRange.value = "100";
        vWarn.className = "warn";
        vWarn.textContent = res.msg;
      }} else if (currentVol > 200) {{
        vWarn.className = "danger";
        vWarn.textContent = "\u26a0\ufe0f Volume molto elevato (" + currentVol + "%) — proteggi udito e casse";
      }} else {{
        vWarn.className = "note";
        vWarn.textContent = "Limitatore anti-clipping attivo sopra 100%";
      }}
      btnVol.textContent = currentVol + "%";
    }};
    ccSelect.onchange = () => applySubtitleSelection(video, ccSelect.value, ccStatus);

    video.addEventListener("ratechange", () => {{
      if (!userSetSpeed) return;
      const now = Date.now();
      lastRateGuard = lastRateGuard.filter(t => now - t < 1000);
      if (Math.abs(video.playbackRate - globalSpeed) > 0.01 && lastRateGuard.length < 2) {{
        lastRateGuard.push(now);
        try {{ video.playbackRate = globalSpeed; }} catch (_) {{}}
      }}
    }}, sigOpt);

    const resetOnSourceChange = () => {{
      const nextSrc = video.currentSrc || video.src || "";
      if (nextSrc !== lastSrc) {{
        lastSrc = nextSrc;
        currentVol = 100;
        vRange.value = "100";
        btnVol.textContent = "100%";
        if (audioNodes.has(video)) ensureAudioBoost(video, 100);
        updateDownloadState();
      }}
    }};
    video.addEventListener("emptied", resetOnSourceChange);
    video.addEventListener("loadedmetadata", () => {{
      resetOnSourceChange();
      updateDownloadState();
      if (CFG.subsEnabled && ccSelect.value !== "off") {{
        applySubtitleSelection(video, ccSelect.value, ccStatus);
      }}
    }});

    let hoverTimer = null;
    let posRaf = 0;
    const position = () => {{
      if (document.fullscreenElement || document.webkitFullscreenElement) {{
        host.style.opacity = "0";
        return;
      }}
      const r = video.getBoundingClientRect();
      if (r.width < 160 || r.height < 90 || r.bottom < 0 || r.top > window.innerHeight) {{
        host.style.opacity = "0";
        return;
      }}
      host.style.top = Math.max(8, r.top + 8) + "px";
      host.style.left = Math.max(8, Math.min(window.innerWidth - 240, r.right - 220)) + "px";
    }};
    const schedulePos = () => {{
      if (posRaf) return;
      posRaf = requestAnimationFrame(() => {{ posRaf = 0; position(); }});
    }};
    const show = () => {{
      if (document.fullscreenElement || document.webkitFullscreenElement) {{
        host.style.opacity = "0";
        return;
      }}
      updateDownloadState();
      schedulePos();
      host.style.opacity = "1";
      clearTimeout(hoverTimer);
      hoverTimer = setTimeout(() => {{
        if (!speedPanel.classList.contains("open") && !volPanel.classList.contains("open") && !ccPanel.classList.contains("open")) {{
          host.style.opacity = "0";
        }}
      }}, 2600);
    }};
    video.addEventListener("mousemove", show, {{ passive: true }});
    video.addEventListener("mouseenter", show, {{ passive: true }});
    video.addEventListener("mouseleave", () => {{
      clearTimeout(hoverTimer);
      hoverTimer = setTimeout(() => {{
        if (!speedPanel.classList.contains("open") && !volPanel.classList.contains("open") && !ccPanel.classList.contains("open")) {{
          host.style.opacity = "0";
        }}
      }}, 900);
    }}, {{ passive: true }});
    host.addEventListener("mousemove", show, {{ passive: true }});
    document.addEventListener("fullscreenchange", schedulePos, {{ passive: true }});
    video.addEventListener("keydown", (ev) => {{
      if (ev.key === "[") setRate(globalSpeed - 0.25);
      else if (ev.key === "]") setRate(globalSpeed + 0.25);
      else if (ev.key === "\\") setRate(1.0);
    }});

    document.documentElement.appendChild(host);
    const cleanup = () => {{
      if (ac) ac.abort();
      if (host.parentNode) host.parentNode.removeChild(host);
      attached.delete(video);
    }};
    attached.set(video, {{ host, cleanup }});
    if (userSetSpeed) setRate(globalSpeed);
    updateDownloadState();
    window.addEventListener("scroll", () => {{
      if (!video.isConnected) {{ cleanup(); return; }}
      if (host.style.opacity === "1") schedulePos();
    }}, sigOpt);
    window.addEventListener("resize", () => {{
      if (!video.isConnected) {{ cleanup(); return; }}
      if (host.style.opacity === "1") schedulePos();
    }}, sigOpt);
  }}

  const io = (typeof IntersectionObserver !== "undefined")
    ? new IntersectionObserver((entries) => {{
        for (let i = 0; i < entries.length; i++) {{
          const ent = entries[i];
          if (ent.isIntersecting && ent.target.tagName === "VIDEO") attachController(ent.target);
        }}
      }}, {{ threshold: 0.1 }})
    : null;

  function scan() {{
    const vids = document.querySelectorAll("video");
    for (let i = 0; i < vids.length; i++) {{
      if (io) io.observe(vids[i]);
      else attachController(vids[i]);
    }}
  }}
  if (document.readyState === "loading") {{
    document.addEventListener("DOMContentLoaded", scan, {{ once: true }});
  }} else {{
    scan();
  }}
  document.addEventListener("play", (ev) => {{
    if (ev.target && ev.target.tagName === "VIDEO") attachController(ev.target);
  }}, {{ capture: true, passive: true }});
}})();"##,
            s_min = s_min,
            s_max = s_max,
            remember_flag = remember_flag,
            v_max = v_max,
            subs_flag = subs_flag,
            pref_lang_json = pref_lang_json,
            dl_flag = dl_flag,
            safe_packs = safe_packs,
        )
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
        Self::new(env!("CARGO_PKG_VERSION"))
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

    /// Parses a rulepack payload (plain domains, hosts syntax `0.0.0.0 domain`, or ABP `||domain^`)
    /// and inserts valid domains into the active block set (M-18).
    pub fn load_custom_rulepack(&mut self, payload: &[u8]) -> usize {
        let text = String::from_utf8_lossy(payload);
        let mut added = 0usize;
        for raw_line in text.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with('!') {
                continue;
            }
            let candidate = if let Some(rest) = line.strip_prefix("||") {
                rest.trim_end_matches('^').split('/').next().unwrap_or("")
            } else if line.starts_with("0.0.0.0 ") || line.starts_with("127.0.0.1 ") {
                line.split_whitespace().nth(1).unwrap_or("")
            } else {
                line
            };
            let clean = candidate.trim().to_ascii_lowercase();
            if !clean.is_empty()
                && clean.contains('.')
                && clean
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
                && self.blocked_domains.insert(clean)
            {
                added += 1;
            }
        }
        added
    }

    /// Compiles blocked domains & tracker paths (plus optional extra WebExtension DNR rules)
    /// into a WebKit Content Blocker JSON ruleset for real subresource blocking (H-10).
    pub fn to_content_blocker_json(&self, extra_rules: &[serde_json::Value]) -> String {
        let mut rules = Vec::with_capacity(
            self.blocked_domains.len() + self.blocked_path_prefixes.len() + extra_rules.len(),
        );
        let mut domains: Vec<&String> = self.blocked_domains.iter().collect();
        domains.sort();
        for dom in domains {
            if dom.is_empty()
                || !dom
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
            {
                continue;
            }
            let esc = dom.replace('.', "\\.");
            rules.push(serde_json::json!({
                "trigger": {
                    "url-filter": format!("^https?://([a-z0-9-]+\\.)*{}[:/]", esc),
                    "load-type": ["third-party"]
                },
                "action": { "type": "block" }
            }));
        }
        for path in &self.blocked_path_prefixes {
            let mut esc = String::with_capacity(path.len() * 2);
            for ch in path.chars() {
                if matches!(
                    ch,
                    '.' | '+'
                        | '*'
                        | '?'
                        | '^'
                        | '$'
                        | '('
                        | ')'
                        | '['
                        | ']'
                        | '{'
                        | '}'
                        | '|'
                        | '\\'
                ) {
                    esc.push('\\');
                }
                esc.push(ch);
            }
            rules.push(serde_json::json!({
                "trigger": {
                    "url-filter": format!("^https?://[^/]+.*{}", esc),
                    "resource-type": ["script", "image", "xmlhttprequest", "ping", "raw"],
                    "load-type": ["third-party"],
                    "unless-domain": [
                        "*youtube.com",
                        "*googlevideo.com",
                        "*ytimg.com",
                        "*netflix.com",
                        "*nflxvideo.net",
                        "*nflxso.net",
                        "*nflximg.net",
                        "*primevideo.com",
                        "*disneyplus.com"
                    ]
                },
                "action": { "type": "block" }
            }));
        }
        // Apply extension DNR rules BEFORE streaming media allowlist (BUG-082)
        rules.extend(extra_rules.iter().cloned());
        // Explicitly allow media/manifest/DRM endpoints on major streaming services
        rules.push(serde_json::json!({
            "trigger": {
                "url-filter": "^https?://([a-z0-9-]+\\.)*(googlevideo\\.com|ytimg\\.com|nflxvideo\\.net|nflxso\\.net|nflximg\\.net)[:/]",
                "load-type": ["first-party", "third-party"]
            },
            "action": { "type": "ignore-previous-rules" }
        }));
        serde_json::to_string(&rules).unwrap_or_else(|_| "[]".to_string())
    }

    /// Tightened cosmetic CSS rules hiding ad containers without matching `download-container` / `thread-container` (M-26).
    pub fn cosmetic_css() -> &'static str {
        "[id^='google_ads_'], [id^='ad_banner_'], ins.adsbygoogle, .adsbygoogle, \
         .ad-banner, .ad-slot, .adsbox, .sponsored-post, [data-ad-slot], \
         [data-testid='ad'], iframe[src*='doubleclick.net'], iframe[src*='adservice.google.com'], \
         iframe[src*='googlesyndication.com'] { display: none !important; height: 0 !important; visibility: hidden !important; }"
    }

    /// Original Must Shield telemetry neutralizer script (prevents tracker SDK crashes)
    pub fn telemetry_neutralizer_js() -> &'static str {
        "window.ga = window.gtag = window.fbq = function() {}; \
         window.google_ad_client = null; \
         window._gaq = { push: function() {} };"
    }

    /// Domain-only check safe for top-level document navigations (avoids blocking `/ads/` or `/pixel/` articles).
    pub fn should_block_top_level(&self, request_url: &str) -> bool {
        let bounded = if request_url.len() > 8192 {
            let mut end = 8192;
            while !request_url.is_char_boundary(end) {
                end -= 1;
            }
            &request_url[..end]
        } else {
            request_url
        };
        if let Some((host, _)) = extract_http_host_and_path_fast(bounded) {
            if host_matches_domain_set(host, &self.blocked_domains) {
                self.total_blocked_requests
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                return true;
            }
            return false;
        }
        if let Ok(parsed) = Url::parse(bounded) {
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
        let bounded = if request_url.len() > 8192 {
            let mut end = 8192;
            while !request_url.is_char_boundary(end) {
                end -= 1;
            }
            &request_url[..end]
        } else {
            request_url
        };
        if let Some((host, path)) = extract_http_host_and_path_fast(bounded) {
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
        if let Ok(parsed) = Url::parse(bounded) {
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
            if tabs[idx].is_protected_from_suspension() {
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
            .filter(|t| {
                !t.is_protected_from_suspension() && !matches!(t.state, TabState::Suspended { .. })
            })
            .count();

        if live_non_pinned > self.max_active_tabs {
            let mut lru_inactive: Vec<(usize, Instant)> = tabs
                .iter()
                .enumerate()
                .filter_map(|(idx, t)| {
                    if !t.is_protected_from_suspension() {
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

        // Secondary budget enforcement: suspend oldest inactive non-protected tabs if total RAM exceeds budget
        let mut total_kb: usize = tabs.iter().map(|t| t.estimated_memory_kb).sum();
        if total_kb > self.max_total_ram_kb {
            let mut candidates: Vec<(usize, Instant)> = tabs
                .iter()
                .enumerate()
                .filter_map(|(idx, t)| {
                    if !t.is_protected_from_suspension() {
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

    /// Target PSS memory ceiling (MB) with YouTube 1080p60 active.
    pub const TARGET_PSS_LIMIT_MB: usize = 500;

    /// Reads real Proportional Set Size (`Pss` + `SwapPss`, in KiB) from Linux `/proc/<pid>/smaps_rollup` (BUG-084).
    pub fn read_process_pss_kb(pid: u32) -> Option<usize> {
        #[cfg(target_os = "linux")]
        {
            let content = std::fs::read_to_string(format!("/proc/{}/smaps_rollup", pid)).ok()?;
            let mut pss_kb = 0usize;
            let mut found = false;
            for line in content.lines() {
                if let Some(rest) = line
                    .strip_prefix("Pss:")
                    .or_else(|| line.strip_prefix("SwapPss:"))
                {
                    if let Some(val) = rest
                        .split_whitespace()
                        .next()
                        .and_then(|s| s.parse::<usize>().ok())
                    {
                        pss_kb = pss_kb.saturating_add(val);
                        found = true;
                    }
                }
            }
            if found {
                Some(pss_kb)
            } else {
                None
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = pid;
            None
        }
    }

    /// Reads the current browser process PSS in KiB when supported by the OS.
    pub fn current_process_pss_kb() -> Option<usize> {
        Self::read_process_pss_kb(std::process::id())
    }

    /// Compacts host allocator heap on Linux using `must_sys::mem::compact_host_heap()`
    pub fn compact_host_heap() {
        must_sys::mem::compact_host_heap();
    }

    /// Compacts host heap and returns measured PSS delta (or tab-estimate fallback if unavailable).
    pub fn run_ram_compaction(tabs: &[MustTab]) -> usize {
        let before = Self::current_process_pss_kb();
        Self::compact_host_heap();
        let after = Self::current_process_pss_kb();
        if let (Some(b), Some(a)) = (before, after) {
            return b.saturating_sub(a);
        }
        let total_kb: usize = tabs.iter().map(|t| t.estimated_memory_kb).sum();
        total_kb / 4
    }
}

// ============================================================================
// Smart ContextMenu Unblocker (v1.1.3 Spec Part I — Isolated World Stealth)
// ============================================================================

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum BlockTechnique {
    LegacyInline,        // L1
    EventPreventDefault, // L2
    PointerIntercept,    // L3
    CssOrOverlay,        // L4
    StrictAntiTamper,    // L5
}

impl BlockTechnique {
    pub fn as_tag(self) -> &'static str {
        match self {
            Self::LegacyInline => "L1",
            Self::EventPreventDefault => "L2",
            Self::PointerIntercept => "L3",
            Self::CssOrOverlay => "L4",
            Self::StrictAntiTamper => "L5",
        }
    }

    pub fn from_tag(tag: &str) -> Self {
        match tag.trim().to_ascii_uppercase().as_str() {
            "L1" => Self::LegacyInline,
            "L3" => Self::PointerIntercept,
            "L4" => Self::CssOrOverlay,
            "L5" => Self::StrictAntiTamper,
            _ => Self::EventPreventDefault,
        }
    }

    pub fn label_it(self) -> &'static str {
        match self {
            Self::LegacyInline => "L1 (Attributo inline / legacy)",
            Self::EventPreventDefault => "L2 (Event listener preventDefault)",
            Self::PointerIntercept => "L3 (Intercettazione mousedown/pointerdown)",
            Self::CssOrOverlay => "L4 (Overlay CSS trasparente)",
            Self::StrictAntiTamper => "L5 (Anti-tampering strict)",
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct ContextMenuGuardState {
    pub blocked_clicks: u8,
    pub active_origin: Option<String>,
    pub detected_level: Option<BlockTechnique>,
}

impl ContextMenuGuardState {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn reset(&mut self) {
        self.blocked_clicks = 0;
        self.active_origin = None;
        self.detected_level = None;
    }

    /// Records a single blocked right-click on `origin`.
    /// Resets automatically if the origin changed; returns `true` and resets
    /// counter to `0` once `blocked_clicks >= threshold`.
    pub fn record_blocked_click(
        &mut self,
        origin: &str,
        level: BlockTechnique,
        threshold: u8,
    ) -> bool {
        let thresh = threshold.max(1);
        if self.active_origin.as_deref() != Some(origin) {
            self.blocked_clicks = 0;
            self.active_origin = Some(origin.to_string());
        }
        self.detected_level = Some(level);
        self.blocked_clicks = self.blocked_clicks.saturating_add(1);
        if self.blocked_clicks >= thresh {
            self.blocked_clicks = 0;
            true
        } else {
            false
        }
    }
}

impl MustEngine {
    /// Generates the stealth Smart ContextMenu Guard script injected strictly
    /// into the isolated WebKit script world `ilpanda_ctx` (zero `window.__must*` globals).
    pub fn generate_context_menu_guard_script(
        origin_unlocked: bool,
        detected_level: Option<BlockTechnique>,
    ) -> String {
        let unlocked_js = if origin_unlocked { "true" } else { "false" };
        let level_num = match detected_level {
            Some(BlockTechnique::LegacyInline) => 1,
            Some(BlockTechnique::EventPreventDefault) => 2,
            Some(BlockTechnique::PointerIntercept) => 3,
            Some(BlockTechnique::CssOrOverlay) => 4,
            Some(BlockTechnique::StrictAntiTamper) => 5,
            None => 2,
        };
        format!(
            r##"(function() {{
  "use strict";
  const UNLOCKED = {unlocked_js};
  const LEVEL = {level_num};
  function sendBlocked(lvl) {{
    try {{
      if (window.webkit && window.webkit.messageHandlers && window.webkit.messageHandlers.ilpandaCtx) {{
        window.webkit.messageHandlers.ilpandaCtx.postMessage(JSON.stringify({{
          action: "blocked",
          level: lvl,
          is_top: window === window.top
        }}));
      }}
    }} catch (_) {{}}
  }}
  function hasInlineBlock(el) {{
    let cur = el;
    while (cur) {{
      if (typeof cur.getAttribute === "function") {{
        const attr = cur.getAttribute("oncontextmenu");
        if (attr && /return\s+false|preventDefault/i.test(attr)) return true;
      }}
      if (typeof cur.oncontextmenu === "function") return true;
      cur = cur.parentElement;
    }}
    return typeof document.oncontextmenu === "function" || typeof window.oncontextmenu === "function";
  }}
  function hasTransparentOverlay(x, y) {{
    try {{
      if (typeof document.elementsFromPoint !== "function") return false;
      const stack = document.elementsFromPoint(x, y);
      let sawOverlay = false;
      for (let i = 0; i < Math.min(stack.length, 6); i++) {{
        const el = stack[i];
        const tag = (el.tagName || "").toUpperCase();
        if (tag === "IMG" || tag === "VIDEO") return sawOverlay;
        const st = window.getComputedStyle(el);
        const op = parseFloat(st.opacity || "1");
        const bg = st.backgroundColor || "";
        if ((op < 0.05 || bg === "rgba(0, 0, 0, 0)" || bg === "transparent") &&
            (st.position === "absolute" || st.position === "fixed")) {{
          sawOverlay = true;
        }}
      }}
    }} catch (_) {{}}
    return false;
  }}

  if (!UNLOCKED) {{
    let ptrBlockedAt = 0;
    window.addEventListener("pointerdown", function(e) {{
      if (!e.isTrusted || e.button !== 2) return;
      queueMicrotask(() => {{
        if (e.defaultPrevented) {{
          ptrBlockedAt = Date.now();
          sendBlocked("L3");
        }}
      }});
    }}, {{ capture: false, passive: true }});
    window.addEventListener("contextmenu", function(e) {{
      if (!e.isTrusted) return;
      const inline = hasInlineBlock(e.target);
      const overlay = hasTransparentOverlay(e.clientX, e.clientY);
      queueMicrotask(() => {{
        if (Date.now() - ptrBlockedAt < 180) return;
        if (e.defaultPrevented) {{
          sendBlocked(inline ? "L1" : (overlay ? "L4" : "L2"));
        }} else if (inline && e.returnValue === false) {{
          sendBlocked("L1");
        }}
      }});
    }}, {{ capture: false }});
    return;
  }}

  // Adaptive surgical unblock according to detected level
  if (LEVEL >= 1) {{
    try {{
      document.oncontextmenu = null;
      window.oncontextmenu = null;
      if (document.body && document.body.hasAttribute("oncontextmenu")) {{
        document.body.removeAttribute("oncontextmenu");
      }}
    }} catch (_) {{}}
  }}
  if (LEVEL >= 2) {{
    window.addEventListener("contextmenu", function(e) {{
      if (!e.isTrusted) return;
      e.stopImmediatePropagation();
    }}, {{ capture: true }});
  }}
  if (LEVEL >= 3) {{
    const stopRightBtn = function(e) {{
      if (!e.isTrusted || e.button !== 2) return;
      e.stopImmediatePropagation();
    }};
    window.addEventListener("mousedown", stopRightBtn, {{ capture: true }});
    window.addEventListener("pointerdown", stopRightBtn, {{ capture: true }});
    window.addEventListener("mouseup", stopRightBtn, {{ capture: true }});
  }}
  if (LEVEL >= 4) {{
    try {{
      const s = document.createElement("style");
      s.textContent = "p,article,section{{-webkit-user-select:text !important;user-select:text !important;}}";
      (document.head || document.documentElement).appendChild(s);
      document.addEventListener("contextmenu", function(e) {{
        if (!e.isTrusted) return;
        const stack = document.elementsFromPoint ? document.elementsFromPoint(e.clientX, e.clientY) : [];
        if (stack.length > 1) {{
          const top = stack[0];
          const st = window.getComputedStyle(top);
          if (parseFloat(st.opacity || "1") < 0.05 && (st.position === "absolute" || st.position === "fixed")) {{
            top.style.pointerEvents = "none";
          }}
        }}
      }}, {{ capture: true }});
    }} catch (_) {{}}
  }}
  if (LEVEL >= 5) {{
    try {{
      const origPD = Event.prototype.preventDefault;
      Object.defineProperty(Event.prototype, "preventDefault", {{
        configurable: true,
        value: function() {{
          if (this && this.isTrusted && this.type === "contextmenu") return;
          return origPD.apply(this, arguments);
        }}
      }});
    }} catch (_) {{}}
  }}
}})();"##
        )
    }
}

/// Filter aggressiveness level for the native Must Shield per-site popover.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ShieldFilterLevel {
    Minimal,
    #[default]
    Optimal,
    Aggressive,
}

impl ShieldFilterLevel {
    pub fn as_key(self) -> &'static str {
        match self {
            Self::Minimal => "minimal",
            Self::Optimal => "optimal",
            Self::Aggressive => "aggressive",
        }
    }
    pub fn label_it(self) -> &'static str {
        match self {
            Self::Minimal => "Minima",
            Self::Optimal => "Ottimale",
            Self::Aggressive => "Aggressiva",
        }
    }
}

/// Native Rust memory budget calculated by `MustMemoryGovernor` combining
/// WebKit pressure thresholds, Chromium tab-cap discipline, and Gecko cache trimming.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct MustMemoryBudget {
    pub limit_mb: u32,
    pub conservative_threshold: f64,
    pub strict_threshold: f64,
    pub poll_interval_secs: f64,
    pub enable_page_cache: bool,
    pub cache_model: i32,
}

impl MustShieldEngine {
    /// Generates a lightweight, zero-DOM-breakage anti-adblock stealth script
    /// that prevents bait-variable/detector probes without interfering with video players.
    pub fn generate_stealth_anti_detect_script(
        level: ShieldFilterLevel,
        block_popups: bool,
    ) -> String {
        let aggressive_flag = if matches!(level, ShieldFilterLevel::Aggressive) {
            "true"
        } else {
            "false"
        };
        let popup_flag = if block_popups { "true" } else { "false" };
        format!(
            r#"(function(){{
  if (window.__ilpandaShieldStealth) return;
  window.__ilpandaShieldStealth = true;
  var AGGR = {aggressive_flag};
  var BLOCK_POP = {popup_flag};
  try {{
    Object.defineProperty(window, 'canRunAds', {{ get: function(){{ return true; }}, set: function(){{}}, configurable: true }});
    Object.defineProperty(window, 'isAdBlockActive', {{ get: function(){{ return false; }}, set: function(){{}}, configurable: true }});
    Object.defineProperty(window, 'adblockDetected', {{ get: function(){{ return false; }}, set: function(){{}}, configurable: true }});
    if (!window.blockAdBlock) {{
      var noop = function(){{ return this; }};
      window.blockAdBlock = {{ check: noop, emitEvent: noop, on: noop, onDetected: noop, onNotDetected: noop, setOption: noop }};
    }}
    if (!window.fuckAdBlock) window.fuckAdBlock = window.blockAdBlock;
  }} catch (_) {{}}
  // Network-level ad/tracker blocking is enforced by Must Shield Content Rule Lists (BUG-114: no fetch 204 patch)
  void AGGR;
  if (BLOCK_POP) {{
    try {{
      var origOpen = window.open;
      window.open = function(url, target, features) {{
        var ua = navigator.userActivation;
        if (ua && !ua.isActive) return null;
        return origOpen.call(this, url, target, features);
      }};
    }} catch (_) {{}}
  }}
}})();"#
        )
    }

    /// Generates an interactive element-picker overlay ("Rimuovi elemento").
    /// Hover highlights elements; click hides them for the current session; Esc cancels.
    pub fn generate_element_picker_script() -> &'static str {
        r#"(function(){
  if (window.__ilpandaPickerActive) return;
  window.__ilpandaPickerActive = true;
  var ov = document.createElement('div');
  ov.id = '__ilpanda_picker_ov';
  ov.style.cssText = 'position:fixed;pointer-events:none;z-index:2147483647;border:2px solid #7B8CFF;background:rgba(123,140,255,0.18);border-radius:4px;display:none;transition:all 60ms linear;';
  document.documentElement.appendChild(ov);
  var badge = document.createElement('div');
  badge.textContent = 'Clicca un elemento da nascondere • Esc per annullare';
  badge.style.cssText = 'position:fixed;top:12px;left:50%;transform:translateX(-50%);z-index:2147483647;background:#1A1B24;color:#F3F5FC;border:1px solid rgba(123,140,255,0.55);border-radius:999px;padding:6px 14px;font:600 12px/1.3 system-ui,sans-serif;box-shadow:0 8px 24px rgba(0,0,0,0.45);';
  document.documentElement.appendChild(badge);
  function cleanup() {
    window.__ilpandaPickerActive = false;
    document.removeEventListener('mousemove', onMove, true);
    document.removeEventListener('click', onClick, true);
    document.removeEventListener('keydown', onKey, true);
    if (ov.parentNode) ov.parentNode.removeChild(ov);
    if (badge.parentNode) badge.parentNode.removeChild(badge);
  }
  function onMove(e) {
    var t = e.target;
    if (!t || t === ov || t === badge || t === document.documentElement || t === document.body) { ov.style.display = 'none'; return; }
    var r = t.getBoundingClientRect();
    ov.style.display = 'block';
    ov.style.top = r.top + 'px'; ov.style.left = r.left + 'px';
    ov.style.width = r.width + 'px'; ov.style.height = r.height + 'px';
  }
  function onClick(e) {
    var t = e.target;
    if (!t || t === ov || t === badge || t === document.documentElement || t === document.body) return;
    e.preventDefault(); e.stopPropagation(); e.stopImmediatePropagation();
    t.style.setProperty('display', 'none', 'important');
    cleanup();
  }
  function onKey(e) { if (e.key === 'Escape') { e.preventDefault(); cleanup(); } }
  document.addEventListener('mousemove', onMove, true);
  document.addEventListener('click', onClick, true);
  document.addEventListener('keydown', onKey, true);
})();"#
    }
}

/// Computes tight, on-demand memory budgets so the rendering backend avoids
/// speculative over-allocation instead of allocating and discarding memory arbitrarily.
pub struct MustMemoryGovernor;

impl MustMemoryGovernor {
    pub fn budget_for_profile(ram_profile_key: &str, max_ram_mb: u32) -> MustMemoryBudget {
        match ram_profile_key.trim().to_ascii_lowercase().as_str() {
            "low_ram" | "eco" => MustMemoryBudget {
                limit_mb: max_ram_mb.clamp(384, 512),
                conservative_threshold: 0.65,
                strict_threshold: 0.88,
                poll_interval_secs: 8.0,
                enable_page_cache: false,
                cache_model: 0,
            },
            "performance" | "power" => MustMemoryBudget {
                limit_mb: max_ram_mb.clamp(768, 1024),
                conservative_threshold: 0.75,
                strict_threshold: 0.92,
                poll_interval_secs: 12.0,
                enable_page_cache: false,
                cache_model: 0,
            },
            _ => MustMemoryBudget {
                limit_mb: max_ram_mb.clamp(512, 640),
                conservative_threshold: 0.70,
                strict_threshold: 0.90,
                poll_interval_secs: 10.0,
                enable_page_cache: false,
                cache_model: 0,
            },
        }
    }

    /// Infers the active profile key from `max_active_tabs` when only numeric config is persisted.
    pub fn infer_profile_key(max_active_tabs: u32) -> &'static str {
        if max_active_tabs <= 6 {
            "low_ram"
        } else if max_active_tabs >= 25 {
            "performance"
        } else {
            "balanced"
        }
    }
}

#[cfg(test)]
mod context_menu_guard_tests {
    use super::*;

    #[test]
    fn memory_governor_computes_safe_ordered_budgets() {
        let low = MustMemoryGovernor::budget_for_profile("low_ram", 192);
        assert_eq!(low.limit_mb, 384);
        assert!(low.conservative_threshold < low.strict_threshold);
        assert!(!low.enable_page_cache);
        assert_eq!(low.cache_model, 0);

        let bal = MustMemoryGovernor::budget_for_profile("balanced", 320);
        assert_eq!(bal.limit_mb, 512);
        assert!(bal.conservative_threshold < bal.strict_threshold);

        let perf = MustMemoryGovernor::budget_for_profile("performance", 2048);
        assert_eq!(perf.limit_mb, 1024);
        assert!(perf.conservative_threshold < perf.strict_threshold);

        assert_eq!(MustMemoryGovernor::infer_profile_key(6), "low_ram");
        assert_eq!(MustMemoryGovernor::infer_profile_key(12), "balanced");
        assert_eq!(MustMemoryGovernor::infer_profile_key(25), "performance");
    }

    #[test]
    fn context_menu_counter_triggers_on_third_blocked_click_and_resets() {
        let mut st = ContextMenuGuardState::new();
        assert!(!st.record_blocked_click(
            "https://example.com",
            BlockTechnique::EventPreventDefault,
            3
        ));
        assert_eq!(st.blocked_clicks, 1);
        assert!(!st.record_blocked_click(
            "https://example.com",
            BlockTechnique::EventPreventDefault,
            3
        ));
        assert_eq!(st.blocked_clicks, 2);
        assert!(st.record_blocked_click(
            "https://example.com",
            BlockTechnique::EventPreventDefault,
            3
        ));
        assert_eq!(st.blocked_clicks, 0);
    }

    #[test]
    fn context_menu_counter_resets_on_origin_change_and_explicit_reset() {
        let mut st = ContextMenuGuardState::new();
        assert!(!st.record_blocked_click("https://a.example", BlockTechnique::LegacyInline, 3));
        assert!(!st.record_blocked_click("https://a.example", BlockTechnique::LegacyInline, 3));
        // Origin change resets prior count so this counts as 1, not 3
        assert!(!st.record_blocked_click("https://b.example", BlockTechnique::CssOrOverlay, 3));
        assert_eq!(st.blocked_clicks, 1);
        st.reset();
        assert_eq!(st.blocked_clicks, 0);
        assert!(st.active_origin.is_none());
    }

    #[test]
    fn context_menu_script_exposes_no_window_must_globals() {
        let detect_js = MustEngine::generate_context_menu_guard_script(false, None);
        let unblock_js = MustEngine::generate_context_menu_guard_script(
            true,
            Some(BlockTechnique::EventPreventDefault),
        );
        assert!(!detect_js.contains("window.__must"));
        assert!(!unblock_js.contains("window.__must"));
        assert!(detect_js.contains("ilpandaCtx"));
        assert!(unblock_js.contains("stopImmediatePropagation"));
    }
}
