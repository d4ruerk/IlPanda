#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
#[cfg(not(unix))]
use tokio::net::{TcpListener, TcpStream};
#[cfg(unix)]
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::RwLock;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultCredential {
    pub id: String,
    pub domain: String,
    pub username: String,
    pub password: String,
    pub created_at_utc: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum VaultRequest {
    GenerateUserActionToken,
    StoreCredential {
        user_action_token: String,
        credential: VaultCredential,
    },
    GetCredential {
        user_action_token: String,
        domain: String,
    },
    ListDomains {
        user_action_token: String,
    },
    DeleteCredential {
        user_action_token: String,
        domain: String,
    },
    Ping,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum VaultResponse {
    TokenGenerated(String),
    Success,
    CredentialFound(Option<VaultCredential>),
    DomainList(Vec<String>),
    Pong,
    AccessDenied(String),
    RateLimited(String),
    Error(String),
}

fn hmac_sha256_v(key: &[u8], data: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut k = [0u8; 64];
    if key.len() > 64 {
        let d = Sha256::digest(key);
        k[..32].copy_from_slice(&d);
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k[i];
        opad[i] ^= k[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(data);
    let inner_d = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_d);
    let mut out = [0u8; 32];
    out.copy_from_slice(&outer.finalize());
    out
}

fn load_or_create_storage_key(storage_path: &Path) -> anyhow::Result<[u8; 32]> {
    let key_path = storage_path.with_extension("key");
    if key_path.exists() {
        let bytes = std::fs::read(&key_path)?;
        if bytes.len() == 32 {
            let mut key = [0u8; 32];
            key.copy_from_slice(&bytes);
            must_sys::vault::lock_memory_buffer(&key);
            return Ok(key);
        }
        anyhow::bail!("Corrupted vault key length at {:?}", key_path);
    }
    if let Some(parent) = key_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut key = [0u8; 32];
    must_sys::random::fill_os_random(&mut key).map_err(|e| anyhow::anyhow!(e))?;
    must_sys::vault::lock_memory_buffer(&key);
    std::fs::write(&key_path, key)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(key)
}

fn seal_vault_bytes(key: &[u8; 32], plaintext: &[u8]) -> anyhow::Result<Vec<u8>> {
    use sha2::{Digest, Sha256};
    let mut iv = [0u8; 16];
    must_sys::random::fill_os_random(&mut iv).map_err(|e| anyhow::anyhow!(e))?;
    let enc_key = hmac_sha256_v(key, b"vaultd-enc-v1");
    let mac_key = hmac_sha256_v(key, b"vaultd-mac-v1");
    let mut ct = Vec::with_capacity(plaintext.len());
    for (idx, chunk) in plaintext.chunks(32).enumerate() {
        let mut h = Sha256::new();
        h.update(enc_key);
        h.update(iv);
        h.update((idx as u64).to_be_bytes());
        let pad = h.finalize();
        for (b, p) in chunk.iter().zip(pad.iter()) {
            ct.push(b ^ p);
        }
    }
    let mut mac_input = Vec::with_capacity(4 + 16 + ct.len());
    mac_input.extend_from_slice(b"VLT1");
    mac_input.extend_from_slice(&iv);
    mac_input.extend_from_slice(&ct);
    let tag = hmac_sha256_v(&mac_key, &mac_input);
    mac_input.extend_from_slice(&tag);
    Ok(mac_input)
}

fn unseal_vault_bytes(key: &[u8; 32], blob: &[u8]) -> anyhow::Result<Vec<u8>> {
    use sha2::{Digest, Sha256};
    if blob.len() < 4 + 16 + 32 || &blob[..4] != b"VLT1" {
        anyhow::bail!("Invalid or corrupted vaultd container header");
    }
    let mac_key = hmac_sha256_v(key, b"vaultd-mac-v1");
    let body = &blob[..blob.len() - 32];
    let tag = &blob[blob.len() - 32..];
    let expected = hmac_sha256_v(&mac_key, body);
    let mut diff = 0u8;
    for (a, b) in tag.iter().zip(expected.iter()) {
        diff |= a ^ b;
    }
    if diff != 0 {
        anyhow::bail!("Vault authentication failed (MAC mismatch)");
    }
    let iv = &blob[4..20];
    let ct = &blob[20..blob.len() - 32];
    let enc_key = hmac_sha256_v(key, b"vaultd-enc-v1");
    let mut pt = Vec::with_capacity(ct.len());
    for (idx, chunk) in ct.chunks(32).enumerate() {
        let mut h = Sha256::new();
        h.update(enc_key);
        h.update(iv);
        h.update((idx as u64).to_be_bytes());
        let pad = h.finalize();
        for (b, p) in chunk.iter().zip(pad.iter()) {
            pt.push(b ^ p);
        }
    }
    Ok(pt)
}

fn write_atomic_private(path: &Path, data: &[u8]) -> anyhow::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp_path = path.with_extension(format!("tmp.{}", std::process::id()));
    std::fs::write(&tmp_path, data)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(0o600));
    }
    std::fs::rename(&tmp_path, path)?;
    Ok(())
}

/// Out-of-Process Vault Daemon Server with protected memory, SO_PEERCRED verification and rate limiting
pub struct VaultServer {
    socket_path: PathBuf,
    storage_path: PathBuf,
    credentials: Arc<RwLock<HashMap<String, VaultCredential>>>,
    valid_tokens: Arc<RwLock<HashMap<String, std::time::Instant>>>,
    failed_attempts: Arc<RwLock<u32>>,
    last_failure_time: Arc<RwLock<std::time::Instant>>,
}

impl VaultServer {
    pub fn new(socket_path: PathBuf, storage_path: PathBuf) -> Self {
        Self::apply_process_hardening();

        Self {
            socket_path,
            storage_path,
            credentials: Arc::new(RwLock::new(HashMap::new())),
            valid_tokens: Arc::new(RwLock::new(HashMap::new())),
            failed_attempts: Arc::new(RwLock::new(0)),
            last_failure_time: Arc::new(RwLock::new(std::time::Instant::now())),
        }
    }

    /// Hardens the daemon memory against ptrace, memory dumping and disk swap
    pub fn apply_process_hardening() {
        must_sys::vault::apply_process_hardening();
    }

    /// Lock memory buffer in RAM to prevent paging to swap space
    pub fn lock_memory_buffer(buffer: &[u8]) {
        must_sys::vault::lock_memory_buffer(buffer);
    }

    pub fn default_socket_path() -> PathBuf {
        #[cfg(unix)]
        {
            if let Ok(runtime_dir) = std::env::var("XDG_RUNTIME_DIR") {
                let clean = runtime_dir.trim();
                if !clean.is_empty() {
                    let dir = PathBuf::from(clean).join("ilpanda");
                    let _ = std::fs::create_dir_all(&dir);
                    {
                        use std::os::unix::fs::PermissionsExt;
                        let _ =
                            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
                    }
                    return dir.join("vault.sock");
                }
            }
            let base = std::env::var("XDG_DATA_HOME")
                .ok()
                .filter(|s| !s.trim().is_empty())
                .map(PathBuf::from)
                .or_else(|| {
                    std::env::var("HOME")
                        .ok()
                        .filter(|s| !s.trim().is_empty())
                        .map(|h| PathBuf::from(h).join(".local/share"))
                })
                .expect("XDG_RUNTIME_DIR, XDG_DATA_HOME, or HOME required for vault socket");
            let dir = base.join("ilpanda/run");
            let _ = std::fs::create_dir_all(&dir);
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
            }
            dir.join("vault.sock")
        }
        #[cfg(windows)]
        {
            let local_app = std::env::var("LOCALAPPDATA").unwrap_or_else(|_| {
                std::env::var("USERPROFILE").unwrap_or_else(|_| ".".to_string())
            });
            let dir = PathBuf::from(local_app).join("IlPanda\\run");
            let _ = std::fs::create_dir_all(&dir);
            dir.join("vault.port")
        }
    }

    pub async fn load_encrypted_storage(&self) -> anyhow::Result<()> {
        if self.storage_path.exists() {
            let data = std::fs::read(&self.storage_path)?;
            if !data.is_empty() {
                let key = load_or_create_storage_key(&self.storage_path)?;
                let pt = if data.starts_with(b"VLT1") {
                    unseal_vault_bytes(&key, &data)?
                } else {
                    // Preserve backup before failing or migrating if unauthenticated plaintext
                    let backup = self.storage_path.with_extension("db.corrupt.bak");
                    if !backup.exists() {
                        let _ = std::fs::copy(&self.storage_path, &backup);
                    }
                    return Err(anyhow::anyhow!(
                        "Unencrypted or corrupted vault database refused; backup saved"
                    ));
                };
                let map: HashMap<String, VaultCredential> = serde_json::from_slice(&pt)?;
                let mut lock = self.credentials.write().await;
                *lock = map;
            }
        }
        Ok(())
    }

    pub async fn persist_encrypted_storage(&self) -> anyhow::Result<()> {
        let key = load_or_create_storage_key(&self.storage_path)?;
        let lock = self.credentials.read().await;
        let plaintext = serde_json::to_vec(&*lock)?;
        let sealed = seal_vault_bytes(&key, &plaintext)?;
        write_atomic_private(&self.storage_path, &sealed)?;
        Ok(())
    }

    pub async fn run_server(&self) -> anyhow::Result<()> {
        if self.socket_path.exists() {
            let _ = std::fs::remove_file(&self.socket_path);
        }
        if let Some(parent) = self.socket_path.parent() {
            std::fs::create_dir_all(parent)?;
        }

        #[cfg(unix)]
        {
            let listener = UnixListener::bind(&self.socket_path)?;
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(
                    &self.socket_path,
                    std::fs::Permissions::from_mode(0o600),
                );
            }
            println!(
                "🔒 ilpanda-vaultd listening securely on {:?}",
                self.socket_path
            );

            loop {
                match listener.accept().await {
                    Ok((mut stream, _addr)) => {
                        use std::os::unix::io::AsRawFd;
                        let fd = stream.as_raw_fd();
                        if !must_sys::vault::verify_unix_peer_uid(fd) {
                            eprintln!("Vault Security Block: Rejected unauthorized socket peer (UID mismatch)");
                            continue;
                        }

                        let creds = self.credentials.clone();
                        let tokens = self.valid_tokens.clone();
                        let storage = self.storage_path.clone();
                        let failed = self.failed_attempts.clone();
                        let last_fail = self.last_failure_time.clone();

                        tokio::spawn(async move {
                            let mut buf = Vec::new();
                            if (&mut stream)
                                .take(1024 * 1024)
                                .read_to_end(&mut buf)
                                .await
                                .is_ok()
                                && !buf.is_empty()
                            {
                                let resp = Self::handle_client_request(
                                    &buf, creds, tokens, &storage, failed, last_fail,
                                )
                                .await;
                                if let Ok(resp_bytes) = serde_json::to_vec(&resp) {
                                    let _ = stream.write_all(&resp_bytes).await;
                                    let _ = stream.shutdown().await;
                                }
                            }
                        });
                    }
                    Err(e) => {
                        eprintln!("Vault transient accept error: {}", e);
                        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                    }
                }
            }
        }

        #[cfg(not(unix))]
        {
            let listener = TcpListener::bind("127.0.0.1:0").await?;
            let addr = listener.local_addr()?;
            std::fs::write(&self.socket_path, addr.to_string())?;
            println!("🔒 ilpanda-vaultd listening locally on {}", addr);

            loop {
                match listener.accept().await {
                    Ok((mut stream, peer_addr)) => {
                        if !peer_addr.ip().is_loopback() {
                            continue;
                        }
                        let creds = self.credentials.clone();
                        let tokens = self.valid_tokens.clone();
                        let storage = self.storage_path.clone();
                        let failed = self.failed_attempts.clone();
                        let last_fail = self.last_failure_time.clone();

                        tokio::spawn(async move {
                            let mut buf = Vec::new();
                            if (&mut stream)
                                .take(1024 * 1024)
                                .read_to_end(&mut buf)
                                .await
                                .is_ok()
                                && !buf.is_empty()
                            {
                                let resp = Self::handle_client_request(
                                    &buf, creds, tokens, &storage, failed, last_fail,
                                )
                                .await;
                                if let Ok(resp_bytes) = serde_json::to_vec(&resp) {
                                    let _ = stream.write_all(&resp_bytes).await;
                                    let _ = stream.shutdown().await;
                                }
                            }
                        });
                    }
                    Err(e) => {
                        eprintln!("Vault transient accept error: {}", e);
                        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                    }
                }
            }
        }
    }

    pub async fn handle_client_request(
        req_bytes: &[u8],
        credentials: Arc<RwLock<HashMap<String, VaultCredential>>>,
        valid_tokens: Arc<RwLock<HashMap<String, std::time::Instant>>>,
        storage_path: &Path,
        failed_attempts: Arc<RwLock<u32>>,
        last_failure_time: Arc<RwLock<std::time::Instant>>,
    ) -> VaultResponse {
        // Anti-Brute-Force Rate Limiting
        {
            let attempts = *failed_attempts.read().await;
            let last = *last_failure_time.read().await;
            if attempts >= 5 && last.elapsed() < std::time::Duration::from_secs(60) {
                return VaultResponse::RateLimited(
                    "Security Rate Limit: Too many unauthorized vault attempts. Cooldown in effect (60s).".to_string(),
                );
            }
        }

        let request: VaultRequest = match serde_json::from_slice(req_bytes) {
            Ok(r) => r,
            Err(e) => return VaultResponse::Error(format!("Malformed request: {}", e)),
        };

        match request {
            VaultRequest::Ping => VaultResponse::Pong,
            VaultRequest::GenerateUserActionToken => {
                let mut rnd = [0u8; 32];
                if let Err(e) = must_sys::random::fill_os_random(&mut rnd) {
                    return VaultResponse::Error(format!("CSPRNG unavailable: {}", e));
                }
                let mut token = String::with_capacity(64);
                for b in rnd {
                    token.push_str(&format!("{:02x}", b));
                }

                let mut tokens_lock = valid_tokens.write().await;
                tokens_lock
                    .retain(|_, instant| instant.elapsed() < std::time::Duration::from_secs(30));
                if tokens_lock.len() >= 1024 {
                    return VaultResponse::RateLimited("Active token capacity reached".to_string());
                }
                tokens_lock.insert(token.clone(), std::time::Instant::now());
                VaultResponse::TokenGenerated(token)
            }
            VaultRequest::StoreCredential {
                user_action_token,
                credential,
            } => {
                if !Self::verify_and_consume_token(&valid_tokens, &user_action_token).await {
                    Self::register_failure(&failed_attempts, &last_failure_time).await;
                    return VaultResponse::AccessDenied(
                        "Zero-Trust Security Block: Missing or invalid real-user physical click action token!".to_string(),
                    );
                }
                *failed_attempts.write().await = 0;

                let mut lock = credentials.write().await;
                let domain = credential.domain.clone();
                lock.insert(domain, credential);

                let key = match load_or_create_storage_key(storage_path) {
                    Ok(k) => k,
                    Err(e) => return VaultResponse::Error(e.to_string()),
                };
                if let Ok(pt) = serde_json::to_vec(&*lock) {
                    if let Ok(sealed) = seal_vault_bytes(&key, &pt) {
                        if let Err(e) = write_atomic_private(storage_path, &sealed) {
                            return VaultResponse::Error(e.to_string());
                        }
                    }
                }
                VaultResponse::Success
            }
            VaultRequest::GetCredential {
                user_action_token,
                domain,
            } => {
                if !Self::verify_and_consume_token(&valid_tokens, &user_action_token).await {
                    Self::register_failure(&failed_attempts, &last_failure_time).await;
                    return VaultResponse::AccessDenied(
                        "Zero-Trust Security Block: Missing or invalid real-user physical click action token!".to_string(),
                    );
                }
                *failed_attempts.write().await = 0;

                let lock = credentials.read().await;
                let cred = lock.get(&domain).cloned();
                VaultResponse::CredentialFound(cred)
            }
            VaultRequest::ListDomains { user_action_token } => {
                if !Self::verify_and_consume_token(&valid_tokens, &user_action_token).await {
                    Self::register_failure(&failed_attempts, &last_failure_time).await;
                    return VaultResponse::AccessDenied(
                        "Zero-Trust Security Block: Real user action token required to enumerate vault credentials!".to_string(),
                    );
                }
                *failed_attempts.write().await = 0;

                let lock = credentials.read().await;
                let domains: Vec<String> = lock.keys().cloned().collect();
                VaultResponse::DomainList(domains)
            }
            VaultRequest::DeleteCredential {
                user_action_token,
                domain,
            } => {
                if !Self::verify_and_consume_token(&valid_tokens, &user_action_token).await {
                    Self::register_failure(&failed_attempts, &last_failure_time).await;
                    return VaultResponse::AccessDenied(
                        "Zero-Trust Security Block: Real user action token required to modify vault!".to_string(),
                    );
                }
                *failed_attempts.write().await = 0;

                let mut lock = credentials.write().await;
                lock.remove(&domain);
                let key = match load_or_create_storage_key(storage_path) {
                    Ok(k) => k,
                    Err(e) => return VaultResponse::Error(e.to_string()),
                };
                if let Ok(pt) = serde_json::to_vec(&*lock) {
                    if let Ok(sealed) = seal_vault_bytes(&key, &pt) {
                        if let Err(e) = write_atomic_private(storage_path, &sealed) {
                            return VaultResponse::Error(e.to_string());
                        }
                    }
                }
                VaultResponse::Success
            }
        }
    }

    async fn register_failure(
        failed: &Arc<RwLock<u32>>,
        last_fail: &Arc<RwLock<std::time::Instant>>,
    ) {
        let mut count = failed.write().await;
        *count += 1;
        let mut time = last_fail.write().await;
        *time = std::time::Instant::now();
    }

    async fn verify_and_consume_token(
        tokens: &Arc<RwLock<HashMap<String, std::time::Instant>>>,
        token: &str,
    ) -> bool {
        let mut lock = tokens.write().await;
        // Purge expired tokens (> 30s)
        lock.retain(|_, instant| instant.elapsed() < std::time::Duration::from_secs(30));

        // Constant-time search to mitigate side-channel timing attacks
        let mut matched_key: Option<String> = None;
        for existing in lock.keys() {
            if Self::constant_time_compare(existing, token) {
                matched_key = Some(existing.clone());
                break;
            }
        }

        if let Some(key) = matched_key {
            lock.remove(&key).is_some()
        } else {
            false
        }
    }

    /// Constant-time string equality check to prevent timing analysis attacks
    pub fn constant_time_compare(a: &str, b: &str) -> bool {
        if a.len() != b.len() {
            return false;
        }
        let mut diff = 0u8;
        for (x, y) in a.as_bytes().iter().zip(b.as_bytes().iter()) {
            diff |= x ^ y;
        }
        diff == 0
    }
}

/// Client helper for browser and test harnesses to connect to `ilpanda-vaultd`
pub struct VaultClient {
    socket_path: PathBuf,
}

impl VaultClient {
    pub fn new(socket_path: PathBuf) -> Self {
        Self { socket_path }
    }

    pub async fn send_request(&self, request: &VaultRequest) -> anyhow::Result<VaultResponse> {
        let bytes = serde_json::to_vec(request)?;
        #[cfg(unix)]
        let mut stream = UnixStream::connect(&self.socket_path).await?;
        #[cfg(not(unix))]
        let mut stream = {
            let addr_str = std::fs::read_to_string(&self.socket_path)?;
            TcpStream::connect(addr_str.trim()).await?
        };
        stream.write_all(&bytes).await?;
        stream.shutdown().await?;

        let mut resp_buf = Vec::new();
        (&mut stream)
            .take(1024 * 1024)
            .read_to_end(&mut resp_buf)
            .await?;
        let resp: VaultResponse = serde_json::from_slice(&resp_buf)?;
        Ok(resp)
    }

    pub async fn ping(&self) -> bool {
        matches!(
            self.send_request(&VaultRequest::Ping).await,
            Ok(VaultResponse::Pong)
        )
    }

    pub async fn generate_action_token(&self) -> anyhow::Result<String> {
        match self
            .send_request(&VaultRequest::GenerateUserActionToken)
            .await?
        {
            VaultResponse::TokenGenerated(token) => Ok(token),
            other => anyhow::bail!("Unexpected response: {:?}", other),
        }
    }

    pub async fn store_credential(&self, token: &str, cred: VaultCredential) -> anyhow::Result<()> {
        match self
            .send_request(&VaultRequest::StoreCredential {
                user_action_token: token.to_string(),
                credential: cred,
            })
            .await?
        {
            VaultResponse::Success => Ok(()),
            VaultResponse::AccessDenied(msg) => anyhow::bail!("Access Denied: {}", msg),
            other => anyhow::bail!("Unexpected response: {:?}", other),
        }
    }

    pub async fn get_credential(
        &self,
        token: &str,
        domain: &str,
    ) -> anyhow::Result<Option<VaultCredential>> {
        match self
            .send_request(&VaultRequest::GetCredential {
                user_action_token: token.to_string(),
                domain: domain.to_string(),
            })
            .await?
        {
            VaultResponse::CredentialFound(c) => Ok(c),
            VaultResponse::AccessDenied(msg) => anyhow::bail!("Access Denied: {}", msg),
            other => anyhow::bail!("Unexpected response: {:?}", other),
        }
    }
}
