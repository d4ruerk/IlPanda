//! 4-State Capability Permission Manager for Websites & Extensions
//!
//! Supports 4 coherent modes so neither websites nor extensions crash when denied:
//! 1. `AlwaysAllow`      - Consenti sempre
//! 2. `AllowOnce`        - Consenti solo una volta (revoked on navigation/tab close)
//! 3. `AlwaysDeny`       - Non consentire
//! 4. `SimulatedFake`    - Consenti simulato (pseudo-real synthetic data without breaking APIs)
//!
//! Copyright (C) 2026 d4ruerk <https://github.com/d4ruerk/IlPanda>
//! Licensed under the GNU General Public License v3.0.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};
use tokio::sync::RwLock;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PermissionType {
    Network,
    PageReadWrite,
    Clipboard,
    Notifications,
    FileSystem,
    CameraMicrophone,
    Camera,
    Microphone,
    Geolocation,
    Sensors,
    Midi,
    // 7 Extension Macro-Category & Hardware Capability Pass variants (BUG-138)
    Tabs,
    TabAudio,
    HostAccess,
    DomainScopedNetwork,
    WebUsb,
    WebHid,
    WebSerial,
    WebBluetooth,
}

impl PermissionType {
    pub fn all_user_facing() -> &'static [PermissionType] {
        &[
            PermissionType::Camera,
            PermissionType::Microphone,
            PermissionType::Geolocation,
            PermissionType::Clipboard,
            PermissionType::Notifications,
            PermissionType::Sensors,
            PermissionType::FileSystem,
            PermissionType::Midi,
            PermissionType::Tabs,
            PermissionType::TabAudio,
            PermissionType::HostAccess,
            PermissionType::DomainScopedNetwork,
            PermissionType::WebUsb,
            PermissionType::WebHid,
            PermissionType::WebSerial,
            PermissionType::WebBluetooth,
        ]
    }

    pub fn key(&self) -> &'static str {
        match self {
            Self::Network => "network",
            Self::PageReadWrite => "page_rw",
            Self::Clipboard => "clipboard",
            Self::Notifications => "notifications",
            Self::FileSystem => "filesystem",
            Self::CameraMicrophone => "camera_mic",
            Self::Camera => "camera",
            Self::Microphone => "microphone",
            Self::Geolocation => "geolocation",
            Self::Sensors => "sensors",
            Self::Midi => "midi",
            Self::Tabs => "tabs",
            Self::TabAudio => "tab_audio",
            Self::HostAccess => "host_access",
            Self::DomainScopedNetwork => "domain_network",
            Self::WebUsb => "web_usb",
            Self::WebHid => "web_hid",
            Self::WebSerial => "web_serial",
            Self::WebBluetooth => "web_bluetooth",
        }
    }

    pub fn from_key(k: &str) -> Option<Self> {
        match k.trim().to_lowercase().as_str() {
            "network" => Some(Self::Network),
            "page_rw" => Some(Self::PageReadWrite),
            "clipboard" => Some(Self::Clipboard),
            "notifications" => Some(Self::Notifications),
            "filesystem" => Some(Self::FileSystem),
            "camera_mic" => Some(Self::CameraMicrophone),
            "camera" => Some(Self::Camera),
            "microphone" => Some(Self::Microphone),
            "geolocation" => Some(Self::Geolocation),
            "sensors" => Some(Self::Sensors),
            "midi" => Some(Self::Midi),
            "tabs" => Some(Self::Tabs),
            "tab_audio" => Some(Self::TabAudio),
            "host_access" => Some(Self::HostAccess),
            "domain_network" => Some(Self::DomainScopedNetwork),
            "web_usb" => Some(Self::WebUsb),
            "web_hid" => Some(Self::WebHid),
            "web_serial" => Some(Self::WebSerial),
            "web_bluetooth" => Some(Self::WebBluetooth),
            _ => None,
        }
    }

    pub fn label_it(&self) -> &'static str {
        match self {
            Self::Network => "Accesso Rete",
            Self::PageReadWrite => "Lettura/Scrittura Pagina",
            Self::Clipboard => "Appunti (Clipboard)",
            Self::Notifications => "Notifiche",
            Self::FileSystem => "File Locali",
            Self::CameraMicrophone => "Fotocamera e Microfono",
            Self::Camera => "Fotocamera",
            Self::Microphone => "Microfono",
            Self::Geolocation => "Posizione (GPS)",
            Self::Sensors => "Sensori Movimento",
            Self::Midi => "Dispositivi MIDI",
            Self::Tabs => "Visibilità e Gestione Schede",
            Self::TabAudio => "Audio e Media della Scheda",
            Self::HostAccess => "Lettura e Modifica Pagine Web",
            Self::DomainScopedNetwork => "Pass Rete per Dominio",
            Self::WebUsb => "Dispositivi USB (WebUSB)",
            Self::WebHid => "Dispositivi HID (WebHID)",
            Self::WebSerial => "Porte Seriali (WebSerial)",
            Self::WebBluetooth => "Bluetooth (WebBluetooth)",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SubjectKind {
    Website,
    Extension,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum PermissionState {
    /// Consenti sempre
    AlwaysAllow,
    /// Consenti solo una volta (Capability Pass one-time grant)
    AllowOnce,
    /// Non consentire
    AlwaysDeny,
    /// Consenti simulato con dati pseudo-veri ma falsi (evita rotture di siti/estensioni)
    SimulatedFake,
    // Backward-compatible temporal variants
    TemporarySession,
    TemporaryOneHour,
    TemporaryActiveTabOnly(String),
    AskEveryTime,
}

impl PermissionState {
    pub fn key(&self) -> &'static str {
        match self {
            Self::AlwaysAllow => "always_allow",
            Self::AllowOnce => "allow_once",
            Self::AlwaysDeny => "always_deny",
            Self::SimulatedFake => "simulated_fake",
            Self::TemporarySession => "temp_session",
            Self::TemporaryOneHour => "temp_hour",
            Self::TemporaryActiveTabOnly(_) => "temp_tab",
            Self::AskEveryTime => "ask",
        }
    }

    pub fn from_key(k: &str) -> Self {
        match k.trim().to_lowercase().as_str() {
            "always_allow" => Self::AlwaysAllow,
            "allow_once" => Self::AllowOnce,
            "always_deny" => Self::AlwaysDeny,
            "simulated_fake" => Self::SimulatedFake,
            _ => Self::SimulatedFake,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum PermissionDecision {
    Allow,
    Deny,
    SimulateFake(MockResponse),
}

#[derive(Debug, Clone)]
struct ActivePermissionEntry {
    state: PermissionState,
    granted_at: Instant,
    active_tab_id: Option<String>,
    used_once: bool,
}

impl ActivePermissionEntry {
    pub fn get_active_tab_id(&self) -> Option<&str> {
        self.active_tab_id.as_deref()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PermissionAuditLog {
    pub timestamp_epoch_secs: u64,
    pub subject: String,
    pub permission: PermissionType,
    pub granted: bool,
    pub details: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct MockResponse {
    pub success: bool,
    pub data_type: String,
    pub mock_value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct DiskPermissionDb {
    subjects: HashMap<String, HashMap<PermissionType, PermissionState>>,
}

pub struct PermissionInterceptor {
    disk_store: Arc<RwLock<HashMap<String, HashMap<PermissionType, PermissionState>>>>,
    ram_store: Arc<RwLock<HashMap<String, HashMap<PermissionType, ActivePermissionEntry>>>>,
    audit_logs: Arc<RwLock<Vec<PermissionAuditLog>>>,
}

impl Default for PermissionInterceptor {
    fn default() -> Self {
        Self::new()
    }
}

impl PermissionInterceptor {
    pub fn new() -> Self {
        Self {
            disk_store: Arc::new(RwLock::new(HashMap::new())),
            ram_store: Arc::new(RwLock::new(HashMap::new())),
            audit_logs: Arc::new(RwLock::new(Vec::new())),
        }
    }

    pub fn load_disk_sync(
        path: &Path,
    ) -> HashMap<String, HashMap<PermissionType, PermissionState>> {
        if let Ok(raw) = std::fs::read_to_string(path) {
            if let Ok(db) = serde_json::from_str::<DiskPermissionDb>(&raw) {
                return db.subjects;
            }
        }
        HashMap::new()
    }

    pub fn save_disk_sync(
        path: &Path,
        subjects: &HashMap<String, HashMap<PermissionType, PermissionState>>,
    ) -> anyhow::Result<()> {
        if let Some(p) = path.parent() {
            let _ = std::fs::create_dir_all(p);
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o700));
            }
        }
        let json = serde_json::to_string_pretty(&DiskPermissionDb {
            subjects: subjects.clone(),
        })?;
        let tmp_name = format!(
            "{}.tmp.{}",
            path.file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("permissions.json"),
            std::process::id()
        );
        let tmp_path = path.with_file_name(tmp_name);
        {
            use std::io::Write;
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create(true).truncate(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut f = opts.open(&tmp_path)?;
            f.write_all(json.as_bytes())?;
            f.sync_all()?;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(0o600));
        }
        std::fs::rename(&tmp_path, path)?;
        Ok(())
    }

    pub async fn set_permission(
        &self,
        subject: &str,
        permission: PermissionType,
        state: PermissionState,
        active_tab_id: Option<String>,
    ) {
        match state {
            PermissionState::AlwaysAllow
            | PermissionState::AlwaysDeny
            | PermissionState::SimulatedFake
            | PermissionState::AskEveryTime => {
                let mut disk = self.disk_store.write().await;
                disk.entry(subject.to_string())
                    .or_default()
                    .insert(permission, state);

                let mut ram = self.ram_store.write().await;
                if let Some(map) = ram.get_mut(subject) {
                    map.remove(&permission);
                }
            }
            PermissionState::AllowOnce
            | PermissionState::TemporarySession
            | PermissionState::TemporaryOneHour
            | PermissionState::TemporaryActiveTabOnly(_) => {
                let mut ram = self.ram_store.write().await;
                ram.entry(subject.to_string()).or_default().insert(
                    permission,
                    ActivePermissionEntry {
                        state,
                        granted_at: Instant::now(),
                        active_tab_id,
                        used_once: false,
                    },
                );
            }
        }
    }

    pub async fn evaluate_permission(
        &self,
        subject: &str,
        permission: PermissionType,
        current_tab_id: Option<&str>,
    ) -> PermissionDecision {
        // 1. Check RAM overrides (AllowOnce / Temporary*)
        let ram_decision = {
            let mut ram = self.ram_store.write().await;
            if let Some(subject_map) = ram.get_mut(subject) {
                if let Some(entry) = subject_map.get_mut(&permission) {
                    match &entry.state {
                        PermissionState::AllowOnce => {
                            if !entry.used_once {
                                entry.used_once = true;
                                Some(PermissionDecision::Allow)
                            } else {
                                Some(PermissionDecision::SimulateFake(
                                    Self::generate_mock_response(permission),
                                ))
                            }
                        }
                        PermissionState::TemporarySession => Some(PermissionDecision::Allow),
                        PermissionState::TemporaryOneHour => {
                            if entry.granted_at.elapsed() < Duration::from_secs(3600) {
                                Some(PermissionDecision::Allow)
                            } else {
                                Some(PermissionDecision::Deny)
                            }
                        }
                        PermissionState::TemporaryActiveTabOnly(tab_id) => {
                            if current_tab_id == Some(tab_id.as_str()) {
                                Some(PermissionDecision::Allow)
                            } else {
                                Some(PermissionDecision::Deny)
                            }
                        }
                        _ => None,
                    }
                } else {
                    None
                }
            } else {
                None
            }
        };

        let decision = if let Some(d) = ram_decision {
            d
        } else {
            let disk = self.disk_store.read().await;
            match disk.get(subject).and_then(|m| m.get(&permission)) {
                Some(PermissionState::AlwaysAllow) => PermissionDecision::Allow,
                Some(PermissionState::AlwaysDeny) => PermissionDecision::Deny,
                Some(PermissionState::SimulatedFake) | None => {
                    PermissionDecision::SimulateFake(Self::generate_mock_response(permission))
                }
                _ => PermissionDecision::Deny,
            }
        };

        let now_epoch = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        let granted = matches!(decision, PermissionDecision::Allow);
        let details = match &decision {
            PermissionDecision::Allow => {
                format!("Permission {:?} allowed for {}", permission, subject)
            }
            PermissionDecision::Deny => {
                format!("Permission {:?} denied for {}", permission, subject)
            }
            PermissionDecision::SimulateFake(m) => format!(
                "Permission {:?} simulated with benign fake data ({}) for {}",
                permission, m.data_type, subject
            ),
        };

        let mut logs = self.audit_logs.write().await;
        logs.push(PermissionAuditLog {
            timestamp_epoch_secs: now_epoch,
            subject: subject.to_string(),
            permission,
            granted,
            details,
        });

        decision
    }

    pub async fn check_permission(
        &self,
        subject: &str,
        permission: PermissionType,
        current_tab_id: Option<&str>,
    ) -> bool {
        matches!(
            self.evaluate_permission(subject, permission, current_tab_id)
                .await,
            PermissionDecision::Allow
        )
    }

    pub async fn on_tab_closed(&self, tab_id: &str) {
        let mut ram = self.ram_store.write().await;
        for perm_map in ram.values_mut() {
            perm_map.retain(|_, entry| match &entry.state {
                PermissionState::TemporaryActiveTabOnly(tid) => tid != tab_id,
                PermissionState::AllowOnce => false,
                _ => true,
            });
        }
    }

    /// Generates harmless pseudo-real mock data so websites & extensions never crash on blocked permissions
    pub fn generate_mock_response(permission: PermissionType) -> MockResponse {
        match permission {
            PermissionType::Clipboard => MockResponse {
                success: true,
                data_type: "text".to_string(),
                mock_value: "".to_string(),
            },
            PermissionType::Notifications => MockResponse {
                success: false,
                data_type: "boolean".to_string(),
                mock_value: "false".to_string(),
            },
            PermissionType::FileSystem => MockResponse {
                success: true,
                data_type: "array".to_string(),
                mock_value: "[]".to_string(),
            },
            PermissionType::CameraMicrophone
            | PermissionType::Camera
            | PermissionType::Microphone => MockResponse {
                success: false,
                data_type: "boolean".to_string(),
                mock_value: "false".to_string(),
            },
            PermissionType::Geolocation => {
                // CSPRNG jitter around neutral 0,0 / varied region to prevent a fixed Rome browser fingerprint
                let mut rnd = [0u8; 4];
                let _ = must_sys::random::fill_os_random(&mut rnd);
                let lat = (((rnd[0] as i32) - 128) as f64) * 0.25;
                let lon = (((rnd[1] as i32) - 128) as f64) * 0.45;
                MockResponse {
                    success: true,
                    data_type: "coordinates".to_string(),
                    mock_value: format!(
                        "{{\"latitude\":{:.4},\"longitude\":{:.4},\"accuracy\":5000}}",
                        lat, lon
                    ),
                }
            }
            PermissionType::Sensors => MockResponse {
                success: true,
                data_type: "sensor".to_string(),
                mock_value: "{\"x\":0,\"y\":0,\"z\":9.81}".to_string(),
            },
            PermissionType::Midi => MockResponse {
                success: true,
                data_type: "array".to_string(),
                mock_value: "[]".to_string(),
            },
            PermissionType::Network => MockResponse {
                success: false,
                data_type: "network".to_string(),
                mock_value: "blocked".to_string(),
            },
            PermissionType::PageReadWrite | PermissionType::HostAccess => MockResponse {
                success: true,
                data_type: "noop".to_string(),
                mock_value: "{}".to_string(),
            },
            PermissionType::Tabs => MockResponse {
                success: true,
                data_type: "array".to_string(),
                mock_value: "[]".to_string(),
            },
            PermissionType::TabAudio
            | PermissionType::DomainScopedNetwork
            | PermissionType::WebUsb
            | PermissionType::WebHid
            | PermissionType::WebSerial
            | PermissionType::WebBluetooth => MockResponse {
                success: false,
                data_type: "capability_denied".to_string(),
                mock_value: "PermissionDeniedError".to_string(),
            },
        }
    }

    /// Generates non-breaking JS shim enforcing the subject's permission states inside WebKit
    pub fn generate_permission_enforcement_js(
        perms: &HashMap<PermissionType, PermissionState>,
    ) -> String {
        let state_of = |p: PermissionType| -> &str {
            perms.get(&p).map(|s| s.key()).unwrap_or("simulated_fake")
        };
        let geo = state_of(PermissionType::Geolocation);
        let clip = state_of(PermissionType::Clipboard);
        let notif = state_of(PermissionType::Notifications);
        let cam = state_of(PermissionType::Camera);
        let mic = state_of(PermissionType::Microphone);

        let mut rnd = [0u8; 2];
        let _ = must_sys::random::fill_os_random(&mut rnd);
        let jitter_lat = format!("{:.4}", (((rnd[0] as i32) - 128) as f64) * 0.25);
        let jitter_lon = format!("{:.4}", (((rnd[1] as i32) - 128) as f64) * 0.45);

        format!(
            r##"/* Must Android-Style 4-State Permission Guard */
(function() {{
  const modeGeo = "{geo}";
  const modeClip = "{clip}";
  const modeNotif = "{notif}";
  const modeCam = "{cam}";
  const modeMic = "{mic}";

  if (navigator.geolocation && modeGeo !== "always_allow" && modeGeo !== "allow_once") {{
    const fakePos = () => ({{
      coords: {{ latitude: {jitter_lat}, longitude: {jitter_lon}, accuracy: 5000, altitude: null, altitudeAccuracy: null, heading: null, speed: null }},
      timestamp: Date.now()
    }});
    const fakeGet = function(ok, err) {{
      if (modeGeo === "always_deny") {{ if (err) err({{ code: 1, message: "Permission denied by IlPanda" }}); }}
      else if (ok) {{ setTimeout(() => ok(fakePos()), 15); }}
    }};
    const fakeWatch = function(ok, err) {{
      if (modeGeo === "always_deny") {{ if (err) err({{ code: 1, message: "Permission denied by IlPanda" }}); return 0; }}
      if (ok) setTimeout(() => ok(fakePos()), 15);
      return 1;
    }};
    if (window.Geolocation && Geolocation.prototype) {{
      Geolocation.prototype.getCurrentPosition = fakeGet;
      Geolocation.prototype.watchPosition = fakeWatch;
    }}
    navigator.geolocation.getCurrentPosition = fakeGet;
    navigator.geolocation.watchPosition = fakeWatch;
  }}

  if (navigator.clipboard && modeClip !== "always_allow" && modeClip !== "allow_once") {{
    const fakeReadText = () => modeClip === "always_deny"
      ? Promise.reject(new DOMException("Clipboard denied", "NotAllowedError"))
      : Promise.resolve("");
    const fakeRead = () => Promise.resolve([]);
    if (window.Clipboard && Clipboard.prototype) {{
      Clipboard.prototype.readText = fakeReadText;
      Clipboard.prototype.read = fakeRead;
    }}
    navigator.clipboard.readText = fakeReadText;
    navigator.clipboard.read = fakeRead;
  }}

  if (window.Notification && modeNotif !== "always_allow" && modeNotif !== "allow_once") {{
    const permVal = modeNotif === "always_deny" ? "denied" : "granted";
    try {{
      Object.defineProperty(window.Notification, "permission", {{ get: () => permVal, configurable: true }});
    }} catch (_) {{}}
    window.Notification.requestPermission = (cb) => {{
      if (cb) cb(permVal);
      return Promise.resolve(permVal);
    }};
  }}

  if (navigator.permissions && typeof navigator.permissions.query === "function") {{
    const origQuery = navigator.permissions.query.bind(navigator.permissions);
    const mapState = (m) => m === "always_allow" || m === "allow_once" ? "granted" : (m === "always_deny" ? "denied" : "prompt");
    navigator.permissions.query = function(desc) {{
      const name = desc && desc.name;
      if (name === "geolocation") return Promise.resolve({{ name, state: mapState(modeGeo), onchange: null, addEventListener: () => {{}}, removeEventListener: () => {{}} }});
      if (name === "notifications") return Promise.resolve({{ name, state: mapState(modeNotif), onchange: null, addEventListener: () => {{}}, removeEventListener: () => {{}} }});
      if (name === "clipboard-read") return Promise.resolve({{ name, state: mapState(modeClip), onchange: null, addEventListener: () => {{}}, removeEventListener: () => {{}} }});
      if (name === "camera") return Promise.resolve({{ name, state: mapState(modeCam), onchange: null, addEventListener: () => {{}}, removeEventListener: () => {{}} }});
      if (name === "microphone") return Promise.resolve({{ name, state: mapState(modeMic), onchange: null, addEventListener: () => {{}}, removeEventListener: () => {{}} }});
      return origQuery(desc);
    }};
  }}

  if (navigator.mediaDevices && (modeCam === "simulated_fake" || modeMic === "simulated_fake")) {{
    const origGUM = navigator.mediaDevices.getUserMedia ? navigator.mediaDevices.getUserMedia.bind(navigator.mediaDevices) : null;
    navigator.mediaDevices.getUserMedia = async function(constraints) {{
      const wantsVideo = constraints && constraints.video;
      const wantsAudio = constraints && constraints.audio;
      if ((wantsVideo && modeCam === "always_deny") || (wantsAudio && modeMic === "always_deny")) {{
        throw new DOMException("Permission denied by IlPanda", "NotAllowedError");
      }}
      if ((wantsVideo && modeCam === "simulated_fake") || (wantsAudio && modeMic === "simulated_fake")) {{
        const stream = new MediaStream();
        if (wantsVideo) {{
          const c = document.createElement("canvas"); c.width = 320; c.height = 180;
          const ctx = c.getContext("2d"); if (ctx) {{ ctx.fillStyle = "#18181b"; ctx.fillRect(0,0,320,180); }}
          c.captureStream(5).getVideoTracks().forEach(t => stream.addTrack(t));
        }}
        if (wantsAudio && (window.AudioContext || window.webkitAudioContext)) {{
          const AC = window.AudioContext || window.webkitAudioContext;
          const ac = new AC();
          const dst = ac.createMediaStreamDestination();
          dst.stream.getAudioTracks().forEach(t => stream.addTrack(t));
        }}
        return stream;
      }}
      return origGUM ? origGUM(constraints) : Promise.reject(new Error("Unavailable"));
    }};
  }}
}})();
"##,
            geo = geo,
            clip = clip,
            notif = notif,
            cam = cam,
            mic = mic,
        )
    }

    pub async fn get_audit_logs(&self) -> Vec<PermissionAuditLog> {
        self.audit_logs.read().await.clone()
    }

    pub async fn get_all_permissions(&self) -> HashMap<String, HashMap<PermissionType, String>> {
        let mut result = HashMap::new();
        let disk = self.disk_store.read().await;
        for (subj, map) in disk.iter() {
            let mut sub_map = HashMap::new();
            for (p, s) in map.iter() {
                sub_map.insert(*p, format!("{:?}", s));
            }
            result.insert(subj.clone(), sub_map);
        }

        let ram = self.ram_store.read().await;
        for (subj, map) in ram.iter() {
            let entry = result.entry(subj.clone()).or_insert_with(HashMap::new);
            for (p, active) in map.iter() {
                let tab_info = active
                    .get_active_tab_id()
                    .map(|t| format!(" (tab {})", t))
                    .unwrap_or_default();
                entry.insert(*p, format!("{:?} (Temporary){}", active.state, tab_info));
            }
        }
        result
    }
}
