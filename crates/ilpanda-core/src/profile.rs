use crate::config::{MasterConfig, ProfileSharingMode};
use crate::crypto::{
    decrypt_profile_data, encrypt_profile_data, generate_random_bytes, SecureKey, NONCE_LEN,
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::RwLock;

pub const MUST_SHIELD_ID: &str = "must-shield-native@ilpanda";

fn sanitize_identifier(input: &str) -> anyhow::Result<&str> {
    let trimmed = input.trim();
    if trimmed.is_empty()
        || trimmed.contains("..")
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains('\0')
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
    {
        anyhow::bail!("Unsafe or invalid profile/file identifier: '{}'", input);
    }
    Ok(trimmed)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExtensionMetadata {
    pub id: String,
    pub name: String,
    pub version: String,
    pub permissions: Vec<String>,
    pub is_system_immutable: bool,
    pub license: String,
    pub homepage: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProfileMetadata {
    pub id: String,
    pub name: String,
    pub created_at_utc: u64,
    pub is_locked: bool,
}

pub struct ProfileManager {
    base_dir: PathBuf,
    active_profile_id: Arc<RwLock<String>>,
    active_key: Arc<RwLock<Option<SecureKey>>>,
    profiles: Arc<RwLock<HashMap<String, ProfileMetadata>>>,
    installed_extensions: Arc<RwLock<HashMap<String, ExtensionMetadata>>>,
}

impl ProfileManager {
    pub fn new(base_dir: PathBuf) -> Self {
        fs::create_dir_all(&base_dir).unwrap_or_default();
        fs::create_dir_all(base_dir.join("Shared_Extensions")).unwrap_or_default();
        fs::create_dir_all(base_dir.join("profiles")).unwrap_or_default();

        let mut initial_extensions = HashMap::new();
        // Register first-party immutable AdBlock circuit (GNU GPL v3.0, authored by d4ruerk)
        initial_extensions.insert(
            MUST_SHIELD_ID.to_string(),
            ExtensionMetadata {
                id: MUST_SHIELD_ID.to_string(),
                name: "AdBlock (Nativo)".to_string(),
                version: "1.1.0".to_string(),
                permissions: vec![
                    "webRequest".to_string(),
                    "webRequestBlocking".to_string(),
                    "<all_urls>".to_string(),
                ],
                is_system_immutable: true,
                license: "GNU GPL-3.0-or-later".to_string(),
                homepage: "https://github.com/d4ruerk/IlPanda".to_string(),
            },
        );

        Self {
            base_dir,
            active_profile_id: Arc::new(RwLock::new("default".to_string())),
            active_key: Arc::new(RwLock::new(None)),
            profiles: Arc::new(RwLock::new(HashMap::new())),
            installed_extensions: Arc::new(RwLock::new(initial_extensions)),
        }
    }

    pub fn shared_extensions_dir(&self) -> PathBuf {
        self.base_dir.join("Shared_Extensions")
    }

    pub fn profile_dir(&self, profile_id: &str) -> PathBuf {
        let safe = sanitize_identifier(profile_id).unwrap_or("invalid");
        self.base_dir
            .join("profiles")
            .join(format!("profile_{}", safe))
    }

    pub fn profile_storage_dir(&self, profile_id: &str) -> PathBuf {
        self.profile_dir(profile_id).join("storage")
    }

    pub fn profile_extensions_dir(&self, profile_id: &str, mode: ProfileSharingMode) -> PathBuf {
        match mode {
            ProfileSharingMode::Shared => self.shared_extensions_dir(),
            ProfileSharingMode::IsolatedCopyOnWrite => {
                self.profile_dir(profile_id).join("extensions")
            }
        }
    }

    /// Rejects uninstallation if component is system-immutable
    pub async fn uninstall_extension(&self, extension_id: &str) -> anyhow::Result<()> {
        let mut exts = self.installed_extensions.write().await;
        if let Some(ext) = exts.get(extension_id) {
            if ext.is_system_immutable {
                anyhow::bail!(
                    "Security Constraint: Cannot remove native system component '{}' ({}). AdBlock is an immutable core circuit of IlPanda.",
                    ext.name, ext.id
                );
            }
            exts.remove(extension_id);
            Ok(())
        } else {
            anyhow::bail!("Extension not found");
        }
    }

    pub async fn get_installed_extensions(&self) -> Vec<ExtensionMetadata> {
        let exts = self.installed_extensions.read().await;
        exts.values().cloned().collect()
    }

    /// Unlock profile using CSPRNG-salted PBKDF2-HMAC-SHA256; old key is zeroized on drop.
    pub async fn unlock_profile(&self, profile_id: &str, passphrase: &str) -> anyhow::Result<()> {
        let safe_id = sanitize_identifier(profile_id)?;
        let prof_dir = self.profile_dir(safe_id);
        let effective_dir = if fs::create_dir_all(&prof_dir).is_ok()
            && fs::create_dir_all(self.profile_storage_dir(safe_id)).is_ok()
        {
            prof_dir
        } else {
            let fallback = std::env::temp_dir()
                .join("ilpanda")
                .join(format!("profile_{}", safe_id));
            let _ = fs::create_dir_all(&fallback);
            let _ = fs::create_dir_all(fallback.join("storage"));
            fallback
        };

        let salt_file = effective_dir.join(".salt");
        let salt = if salt_file.exists() {
            fs::read(&salt_file)?
        } else {
            let mut s = vec![0u8; 16];
            generate_random_bytes(&mut s);
            let _ = fs::write(&salt_file, &s);
            s
        };

        let key = SecureKey::derive(passphrase, &salt);

        let mut key_lock = self.active_key.write().await;
        if let Some(mut old) = key_lock.take() {
            let _ = &mut old;
        }

        *key_lock = Some(key);
        let mut active_id = self.active_profile_id.write().await;
        *active_id = safe_id.to_string();

        let mut profs = self.profiles.write().await;
        profs.insert(
            safe_id.to_string(),
            ProfileMetadata {
                id: safe_id.to_string(),
                name: format!("Profile {}", safe_id),
                created_at_utc: 0,
                is_locked: false,
            },
        );

        Ok(())
    }

    /// Lock active profile, wiping encryption key from memory (`zeroize`)
    pub async fn lock_active_profile(&self) {
        let mut key_lock = self.active_key.write().await;
        if let Some(mut key) = key_lock.take() {
            let _ = &mut key;
        }
    }

    /// Encrypt and save profile file with fresh CSPRNG 12-byte nonce + RFC 8439 ChaCha20-Poly1305 (`nonce || ciphertext || tag`)
    pub async fn save_encrypted_file(
        &self,
        profile_id: &str,
        filename: &str,
        data: &[u8],
    ) -> anyhow::Result<()> {
        let safe_id = sanitize_identifier(profile_id)?;
        let safe_file = sanitize_identifier(filename)?;

        let key_lock = self.active_key.read().await;
        let key = key_lock
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("Profile is locked"))?;

        let active_id = self.active_profile_id.read().await;
        if *active_id != safe_id {
            anyhow::bail!("Cannot write to inactive profile");
        }

        let mut nonce = [0u8; NONCE_LEN];
        generate_random_bytes(&mut nonce);
        let ciphertext = encrypt_profile_data(key, data, &nonce);

        let mut blob = Vec::with_capacity(NONCE_LEN + ciphertext.len());
        blob.extend_from_slice(&nonce);
        blob.extend_from_slice(&ciphertext);

        let target_path = self.profile_dir(safe_id).join(safe_file);
        if fs::write(&target_path, &blob).is_err() {
            let fallback_path = std::env::temp_dir()
                .join("ilpanda")
                .join(format!("profile_{}", safe_id))
                .join(safe_file);
            if let Some(parent) = fallback_path.parent() {
                let _ = fs::create_dir_all(parent);
            }
            fs::write(fallback_path, blob)?;
        }
        Ok(())
    }

    /// Read and decrypt profile file (`nonce || ciphertext || tag`)
    pub async fn read_decrypted_file(
        &self,
        profile_id: &str,
        filename: &str,
    ) -> anyhow::Result<Vec<u8>> {
        let safe_id = sanitize_identifier(profile_id)?;
        let safe_file = sanitize_identifier(filename)?;

        let key_lock = self.active_key.read().await;
        let key = key_lock
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("Profile is locked"))?;

        let active_id = self.active_profile_id.read().await;
        if *active_id != safe_id {
            anyhow::bail!(
                "Horizontal Isolation Violation: Target profile is inactive and cryptographically locked"
            );
        }

        let target_path = self.profile_dir(safe_id).join(safe_file);
        let fallback_path = std::env::temp_dir()
            .join("ilpanda")
            .join(format!("profile_{}", safe_id))
            .join(safe_file);
        let actual_path = if target_path.exists() {
            target_path
        } else if fallback_path.exists() {
            fallback_path
        } else {
            anyhow::bail!("File not found");
        };

        let blob = fs::read(actual_path)?;
        if blob.len() < NONCE_LEN {
            anyhow::bail!("Encrypted file truncated: missing nonce");
        }
        let mut nonce = [0u8; NONCE_LEN];
        nonce.copy_from_slice(&blob[..NONCE_LEN]);
        let plaintext = decrypt_profile_data(key, &blob[NONCE_LEN..], &nonce)?;
        Ok(plaintext)
    }

    pub fn get_profile_config(
        &self,
        profile_id: &str,
        mode: ProfileSharingMode,
        master_cfg: &MasterConfig,
    ) -> MasterConfig {
        let safe_id = match sanitize_identifier(profile_id) {
            Ok(id) => id,
            Err(_) => return master_cfg.clone(),
        };
        match mode {
            ProfileSharingMode::Shared => master_cfg.clone(),
            ProfileSharingMode::IsolatedCopyOnWrite => {
                let override_path = self.profile_dir(safe_id).join("config_override.toml");
                if override_path.exists() {
                    MasterConfig::load_or_default(&override_path)
                } else {
                    master_cfg.clone()
                }
            }
        }
    }

    pub fn save_profile_config_override(
        &self,
        profile_id: &str,
        config: &MasterConfig,
    ) -> anyhow::Result<()> {
        let safe_id = sanitize_identifier(profile_id)?;
        let prof_dir = self.profile_dir(safe_id);
        fs::create_dir_all(&prof_dir)?;
        let override_path = prof_dir.join("config_override.toml");
        config.save_to_file(&override_path)?;
        Ok(())
    }
}
