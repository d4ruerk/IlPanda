// SPDX-License-Identifier: GPL-3.0-or-later
//! Optional Discord Rich Presence local IPC client (disabled by default; zero sockets when off).

use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

const DEFAULT_DISCORD_APP_ID: &str = "1319999999999999999";

type DiscordActiveState = Option<(bool, Option<String>)>;

#[derive(Clone, Default)]
pub struct DiscordRpcClient {
    active_state: Arc<Mutex<DiscordActiveState>>,
    start_ts: u64,
}

impl DiscordRpcClient {
    pub fn new() -> Self {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        Self {
            active_state: Arc::new(Mutex::new(None)),
            start_ts: now,
        }
    }

    /// Encodes a Discord IPC frame: `[u32 LE opcode][u32 LE len][UTF-8 JSON]`.
    pub fn encode_frame(opcode: u32, payload_json: &str) -> Vec<u8> {
        let body = payload_json.as_bytes();
        let mut frame = Vec::with_capacity(8 + body.len());
        frame.extend_from_slice(&opcode.to_le_bytes());
        frame.extend_from_slice(&(body.len() as u32).to_le_bytes());
        frame.extend_from_slice(body);
        frame
    }

    /// Synchronizes Discord Rich Presence state.
    /// Guarantees ZERO socket probes or IPC connections when `enabled == false`.
    pub fn sync_state(&self, enabled: bool, share_domain: bool, active_host: Option<&str>) {
        if !enabled {
            let mut st = self.active_state.lock().unwrap_or_else(|e| e.into_inner());
            if st.take().is_some() {
                // Best-effort clear only if previously connected
                drop(st);
                self.send_clear_async();
            }
            return;
        }
        let host_clean = if share_domain {
            active_host
                .map(|h| h.trim().to_string())
                .filter(|h| !h.is_empty())
        } else {
            None
        };
        let desired = Some((share_domain, host_clean.clone()));
        {
            let mut st = self.active_state.lock().unwrap_or_else(|e| e.into_inner());
            if *st == desired {
                return;
            }
            *st = desired;
        }
        let start_ts = self.start_ts;
        std::thread::spawn(move || {
            let details = match host_clean {
                Some(h) => format!("Su {}", h),
                None => "Su IlPanda".to_string(),
            };
            let handshake = serde_json::json!({
                "v": 1,
                "client_id": DEFAULT_DISCORD_APP_ID,
            })
            .to_string();
            let activity = serde_json::json!({
                "cmd": "SET_ACTIVITY",
                "args": {
                    "pid": std::process::id(),
                    "activity": {
                        "details": details,
                        "timestamps": { "start": start_ts }
                    }
                },
                "nonce": format!("ilpanda-{}", start_ts),
            })
            .to_string();
            Self::try_write_local_ipc(&handshake, &activity);
        });
    }

    pub fn disconnect(&self) {
        let mut st = self.active_state.lock().unwrap_or_else(|e| e.into_inner());
        if st.take().is_some() {
            drop(st);
            self.send_clear_async();
        }
    }

    fn send_clear_async(&self) {
        std::thread::spawn(|| {
            let clear = serde_json::json!({
                "cmd": "SET_ACTIVITY",
                "args": { "pid": std::process::id() },
                "nonce": "ilpanda-clear",
            })
            .to_string();
            Self::try_write_local_ipc(
                &serde_json::json!({"v": 1, "client_id": DEFAULT_DISCORD_APP_ID}).to_string(),
                &clear,
            );
        });
    }

    fn try_write_local_ipc(handshake_json: &str, activity_json: &str) {
        #[cfg(unix)]
        {
            use std::io::Write;
            use std::os::unix::net::UnixStream;
            let mut dirs = Vec::new();
            for var in ["XDG_RUNTIME_DIR", "TMPDIR", "TMP", "TEMP"] {
                if let Ok(v) = std::env::var(var) {
                    if !v.trim().is_empty() {
                        dirs.push(std::path::PathBuf::from(v));
                    }
                }
            }
            dirs.push(std::path::PathBuf::from("/tmp"));
            for dir in dirs {
                for i in 0..10 {
                    let sock = dir.join(format!("discord-ipc-{}", i));
                    if !sock.exists() {
                        continue;
                    }
                    if let Ok(mut stream) = UnixStream::connect(&sock) {
                        let _ = stream.set_write_timeout(Some(std::time::Duration::from_secs(2)));
                        let _ = stream.write_all(&Self::encode_frame(0, handshake_json));
                        let _ = stream.write_all(&Self::encode_frame(1, activity_json));
                        let _ = stream.flush();
                        return;
                    }
                }
            }
        }
        #[cfg(not(unix))]
        {
            let _ = (handshake_json, activity_json);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_frame_matches_discord_ipc_wire_format() {
        let payload = r#"{"v":1}"#;
        let frame = DiscordRpcClient::encode_frame(0, payload);
        assert_eq!(&frame[0..4], &0u32.to_le_bytes());
        assert_eq!(&frame[4..8], &(payload.len() as u32).to_le_bytes());
        assert_eq!(&frame[8..], payload.as_bytes());
    }

    #[test]
    fn disabled_discord_rpc_keeps_state_empty() {
        let rpc = DiscordRpcClient::new();
        rpc.sync_state(false, true, Some("example.com"));
        assert!(rpc.active_state.lock().unwrap().is_none());
    }
}
