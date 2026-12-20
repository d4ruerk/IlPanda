// SPDX-License-Identifier: GPL-3.0-or-later
//! Non-blocking synthesized UI interaction click sound effects (enabled by default).

use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::time::Instant;

static LAST_CLICK_SOUND: Mutex<Option<Instant>> = Mutex::new(None);

/// Synthesizes a subtle ~18ms 16-bit PCM mono WAV click sound scaled by `volume` (`0.0..=1.0`).
pub fn synthesize_click_wav(volume: f32) -> Vec<u8> {
    let sample_rate: u32 = 22_050;
    let num_samples: usize = 396; // ~18ms
    let vol = volume.clamp(0.0, 1.0);
    let data_bytes = (num_samples * 2) as u32;

    let mut buf = Vec::with_capacity(44 + data_bytes as usize);
    buf.extend_from_slice(b"RIFF");
    buf.extend_from_slice(&(36 + data_bytes).to_le_bytes());
    buf.extend_from_slice(b"WAVE");
    buf.extend_from_slice(b"fmt ");
    buf.extend_from_slice(&16u32.to_le_bytes()); // PCM chunk size
    buf.extend_from_slice(&1u16.to_le_bytes()); // PCM format
    buf.extend_from_slice(&1u16.to_le_bytes()); // mono
    buf.extend_from_slice(&sample_rate.to_le_bytes());
    buf.extend_from_slice(&(sample_rate * 2).to_le_bytes()); // byte rate
    buf.extend_from_slice(&2u16.to_le_bytes()); // block align
    buf.extend_from_slice(&16u16.to_le_bytes()); // bits per sample
    buf.extend_from_slice(b"data");
    buf.extend_from_slice(&data_bytes.to_le_bytes());

    for i in 0..num_samples {
        let t = i as f32 / sample_rate as f32;
        let env = (-t * 220.0).exp();
        let freq = 920.0 - (t * 8000.0).min(380.0);
        let s = (2.0 * std::f32::consts::PI * freq * t).sin() * env * vol * 0.35;
        let pcm = (s.clamp(-1.0, 1.0) * i16::MAX as f32) as i16;
        buf.extend_from_slice(&pcm.to_le_bytes());
    }
    buf
}

/// Plays a subtle non-blocking UI click sound if `enabled` is true and rate limit allows.
pub fn play_ui_click(enabled: bool, volume: f32) {
    if !enabled || !volume.is_finite() || volume <= 0.01 {
        return;
    }
    let now = Instant::now();
    {
        let mut last = LAST_CLICK_SOUND.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(prev) = *last {
            if now.duration_since(prev).as_millis() < 45 {
                return;
            }
        }
        *last = Some(now);
    }
    let vol_pct = (volume.clamp(0.0, 1.0) * 100.0).round() as u32;
    let wav = synthesize_click_wav(volume);
    std::thread::spawn(move || {
        let base = std::env::var_os("XDG_RUNTIME_DIR")
            .filter(|v| !v.is_empty())
            .map(std::path::PathBuf::from)
            .or_else(|| {
                std::env::var_os("XDG_CACHE_HOME")
                    .filter(|v| !v.is_empty())
                    .map(std::path::PathBuf::from)
            })
            .unwrap_or_else(std::env::temp_dir);
        let dir = base.join("ilpanda-audio-cache");
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            if !dir.exists() {
                let mut b = std::fs::DirBuilder::new();
                b.recursive(true).mode(0o700);
                let _ = b.create(&dir);
            }
            if let Ok(sym) = std::fs::symlink_metadata(&dir) {
                if sym.file_type().is_symlink() || !sym.is_dir() {
                    return;
                }
            } else {
                return;
            }
        }
        #[cfg(not(unix))]
        {
            let _ = std::fs::create_dir_all(&dir);
        }
        let path = dir.join(format!("ui_click_{}.wav", vol_pct));
        if !path.is_file() {
            let _ = std::fs::write(&path, wav);
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
            }
        }
        #[cfg(target_os = "linux")]
        {
            for cmd in ["pw-play", "paplay", "aplay"] {
                let spawned = Command::new(cmd)
                    .arg(&path)
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn();
                if spawned.is_ok() {
                    break;
                }
            }
        }
        #[cfg(target_os = "macos")]
        {
            let _ = Command::new("afplay")
                .arg(&path)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn();
        }
        #[cfg(target_os = "windows")]
        {
            let escaped = path.to_string_lossy().replace('\'', "''");
            let script = format!("(New-Object Media.SoundPlayer '{}').PlaySync()", escaped);
            let _ = Command::new("powershell")
                .args(["-NoProfile", "-WindowStyle", "Hidden", "-Command", &script])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn();
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn synthesize_click_wav_produces_valid_header() {
        let wav = synthesize_click_wav(0.6);
        assert_eq!(&wav[0..4], b"RIFF");
        assert_eq!(&wav[8..12], b"WAVE");
        assert_eq!(&wav[12..16], b"fmt ");
        assert_eq!(&wav[36..40], b"data");
        assert!(wav.len() > 44);
    }

    #[test]
    fn disabled_audio_is_noop() {
        play_ui_click(false, 0.6);
        play_ui_click(true, 0.0);
    }
}
