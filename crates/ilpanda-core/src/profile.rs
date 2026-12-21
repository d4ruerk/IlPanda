use crate::config::{MasterConfig, ProfileSharingMode};
use crate::crypto::{
    decrypt_aead, encrypt_aead, sha256_digest, try_generate_random_bytes, SecureKey, NONCE_LEN,
    PBKDF2_DEFAULT_ITERATIONS,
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

fn sanitize_file_identifier(input: &str) -> anyhow::Result<&str> {
    let safe = sanitize_identifier(input)?;
    if safe.starts_with('.')
        || matches!(
            safe.to_ascii_lowercase().as_str(),
            "config_override.toml" | "vault.enc" | "master_config.toml"
        )
    {
        anyhow::bail!(
            "Reserved internal filename cannot be overwritten: '{}'",
            input
        );
    }
    Ok(safe)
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
                version: env!("CARGO_PKG_VERSION").to_string(),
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

    pub fn try_profile_dir(&self, profile_id: &str) -> anyhow::Result<PathBuf> {
        let safe = sanitize_identifier(profile_id)?;
        Ok(self
            .base_dir
            .join("profiles")
            .join(format!("profile_{}", safe)))
    }

    pub fn profile_dir(&self, profile_id: &str) -> PathBuf {
        match self.try_profile_dir(profile_id) {
            Ok(dir) => dir,
            Err(_) => {
                let digest = sha256_digest(profile_id.as_bytes());
                let mut hex = String::with_capacity(16);
                for b in &digest[..8] {
                    hex.push_str(&format!("{:02x}", b));
                }
                self.base_dir
                    .join("profiles")
                    .join(format!("rejected_{}", hex))
            }
        }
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

    /// Unlock profile using CSPRNG-salted PBKDF2-HMAC-SHA256 + passphrase verifier; old key is zeroized on drop.
    pub async fn unlock_profile(&self, profile_id: &str, passphrase: &str) -> anyhow::Result<()> {
        let safe_id = sanitize_identifier(profile_id)?;
        let effective_dir = self.try_profile_dir(safe_id)?;
        let storage_dir = effective_dir.join("storage");
        fs::create_dir_all(&effective_dir)?;
        fs::create_dir_all(&storage_dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&effective_dir, fs::Permissions::from_mode(0o700));
            let _ = fs::set_permissions(&storage_dir, fs::Permissions::from_mode(0o700));
        }

        let verifier_file = effective_dir.join(".verifier");
        let salt_file = effective_dir.join(".salt");
        let aad_verify = format!("ilpanda-profile-verify:{}", safe_id);

        let key = if verifier_file.exists() {
            let vblob = fs::read(&verifier_file)?;
            if vblob.len() < 4 + 16 + NONCE_LEN + 16 {
                anyhow::bail!("Corrupted profile verifier");
            }
            let mut ib = [0u8; 4];
            ib.copy_from_slice(&vblob[..4]);
            let iters = u32::from_be_bytes(ib);
            if !(10_000..=5_000_000).contains(&iters) {
                anyhow::bail!("Invalid verifier KDF iteration count");
            }
            let salt = &vblob[4..20];
            let mut nonce = [0u8; NONCE_LEN];
            nonce.copy_from_slice(&vblob[20..20 + NONCE_LEN]);
            let ct = &vblob[20 + NONCE_LEN..];
            let derived = SecureKey::derive_with_iterations(passphrase, salt, iters);
            let pt = decrypt_aead(&derived, ct, &nonce, aad_verify.as_bytes())
                .map_err(|_| anyhow::anyhow!("Invalid profile passphrase"))?;
            if pt != b"ILPANDA_PROFILE_VERIFIED_V2" {
                anyhow::bail!("Invalid profile passphrase sentinel");
            }
            derived
        } else {
            let salt = if salt_file.exists() {
                fs::read(&salt_file)?
            } else {
                let mut s = vec![0u8; 16];
                try_generate_random_bytes(&mut s).map_err(|e| anyhow::anyhow!(e))?;
                {
                    use std::io::Write;
                    let mut opts = fs::OpenOptions::new();
                    opts.write(true).create(true).truncate(true);
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::OpenOptionsExt;
                        opts.mode(0o600);
                    }
                    let mut f = opts.open(&salt_file)?;
                    f.write_all(&s)?;
                }
                s
            };
            let iters = PBKDF2_DEFAULT_ITERATIONS;
            let derived = SecureKey::derive_with_iterations(passphrase, &salt, iters);
            if salt.len() == 16 {
                let mut nonce = [0u8; NONCE_LEN];
                try_generate_random_bytes(&mut nonce).map_err(|e| anyhow::anyhow!(e))?;
                let ct = encrypt_aead(
                    &derived,
                    b"ILPANDA_PROFILE_VERIFIED_V2",
                    &nonce,
                    aad_verify.as_bytes(),
                );
                let mut vblob = Vec::with_capacity(4 + 16 + NONCE_LEN + ct.len());
                vblob.extend_from_slice(&iters.to_be_bytes());
                vblob.extend_from_slice(&salt);
                vblob.extend_from_slice(&nonce);
                vblob.extend_from_slice(&ct);
                {
                    use std::io::Write;
                    let mut opts = fs::OpenOptions::new();
                    opts.write(true).create(true).truncate(true);
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::OpenOptionsExt;
                        opts.mode(0o600);
                    }
                    let mut f = opts.open(&verifier_file)?;
                    f.write_all(&vblob)?;
                }
            }
            derived
        };

        let mut key_lock = self.active_key.write().await;
        if let Some(mut old) = key_lock.take() {
            let _ = &mut old;
        }

        *key_lock = Some(key);
        let mut active_id = self.active_profile_id.write().await;
        *active_id = safe_id.to_string();

        let created_at_utc = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let mut profs = self.profiles.write().await;
        profs.insert(
            safe_id.to_string(),
            ProfileMetadata {
                id: safe_id.to_string(),
                name: format!("Profile {}", safe_id),
                created_at_utc,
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
        let active_id = self.active_profile_id.read().await.clone();
        let mut profs = self.profiles.write().await;
        if let Some(meta) = profs.get_mut(&active_id) {
            meta.is_locked = true;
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
        let safe_file = sanitize_file_identifier(filename)?;

        let key_lock = self.active_key.read().await;
        let key = key_lock
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("Profile is locked"))?;

        let active_id = self.active_profile_id.read().await;
        if *active_id != safe_id {
            anyhow::bail!("Cannot write to inactive profile");
        }

        let mut nonce = [0u8; NONCE_LEN];
        try_generate_random_bytes(&mut nonce).map_err(|e| anyhow::anyhow!(e))?;
        let aad = format!("ilpanda-profile-v2:{}:{}", safe_id, safe_file);
        let ciphertext = encrypt_aead(key, data, &nonce, aad.as_bytes());

        let mut blob = Vec::with_capacity(NONCE_LEN + ciphertext.len());
        blob.extend_from_slice(&nonce);
        blob.extend_from_slice(&ciphertext);

        let prof_dir = self.try_profile_dir(safe_id)?;
        fs::create_dir_all(&prof_dir)?;
        let target_path = prof_dir.join(safe_file);
        let tmp_path = prof_dir.join(format!("{}.tmp.{}", safe_file, std::process::id()));
        {
            use std::io::Write;
            let mut opts = fs::OpenOptions::new();
            opts.write(true).create(true).truncate(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut f = opts.open(&tmp_path)?;
            f.write_all(&blob)?;
            f.sync_all()?;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600));
        }
        fs::rename(&tmp_path, &target_path)?;
        Ok(())
    }

    /// Read and decrypt profile file (`nonce || ciphertext || tag`)
    pub async fn read_decrypted_file(
        &self,
        profile_id: &str,
        filename: &str,
    ) -> anyhow::Result<Vec<u8>> {
        let safe_id = sanitize_identifier(profile_id)?;
        let safe_file = sanitize_file_identifier(filename)?;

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

        let target_path = self.try_profile_dir(safe_id)?.join(safe_file);
        if !target_path.exists() {
            anyhow::bail!("File not found");
        }

        let blob = fs::read(target_path)?;
        if blob.len() < NONCE_LEN {
            anyhow::bail!("Encrypted file truncated: missing nonce");
        }
        let mut nonce = [0u8; NONCE_LEN];
        nonce.copy_from_slice(&blob[..NONCE_LEN]);
        let aad = format!("ilpanda-profile-v2:{}:{}", safe_id, safe_file);
        let plaintext = decrypt_aead(key, &blob[NONCE_LEN..], &nonce, aad.as_bytes())?;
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
