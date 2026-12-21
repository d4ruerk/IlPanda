// SPDX-License-Identifier: GPL-3.0-or-later
#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
#[cfg(not(unix))]
use tokio::net::{TcpListener, TcpStream};
#[cfg(unix)]
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{RwLock, Semaphore};
use zeroize::Zeroize;

#[cfg(not(debug_assertions))]
const VAULTD_PBKDF2_ITERS: u32 = 600_000;
#[cfg(debug_assertions)]
const VAULTD_PBKDF2_ITERS: u32 = 25_000;

const MAX_CONCURRENT_CONNS: usize = 32;
const IO_TIMEOUT: Duration = Duration::from_secs(5);
const VAULTD_MAGIC_V2: &[u8; 4] = b"VLT2";

#[derive(Clone, Serialize, Deserialize)]
pub struct VaultCredential {
    pub id: String,
    pub domain: String,
    pub username: String,
    pub password: String,
    pub created_at_utc: u64,
}

impl fmt::Debug for VaultCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultCredential")
            .field("id", &self.id)
            .field("domain", &self.domain)
            .field("username", &self.username)
            .field("password", &"[REDACTED]")
            .field("created_at_utc", &self.created_at_utc)
            .finish()
    }
}

impl Drop for VaultCredential {
    fn drop(&mut self) {
        self.password.zeroize();
    }
}

/// Key material held exclusively in RAM (never written in plaintext to disk, CR-01).
pub struct VaultSessionKey {
    key: [u8; 32],
    salt: [u8; 16],
    iters: u32,
}

impl Drop for VaultSessionKey {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum VaultRequest {
    GenerateUserActionToken {
        auth_secret: String,
    },
    Unlock {
        auth_secret: String,
        passphrase: String,
    },
    Lock,
    StoreCredential {
        user_action_token: String,
        credential: VaultCredential,
    },
    GetCredential {
        user_action_token: String,
        domain: String,
        username: Option<String>,
    },
    ListDomains {
        user_action_token: String,
    },
    DeleteCredential {
        user_action_token: String,
        domain: String,
        username: Option<String>,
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
    Locked(String),
    Error(String),
}

fn hmac_sha256_v(key: &[u8], data: &[u8]) -> [u8; 32] {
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
    k.zeroize();
    ipad.zeroize();
    opad.zeroize();
    out
}

fn derive_vaultd_key(passphrase: &str, salt: &[u8; 16], iters: u32) -> [u8; 32] {
    let n = iters.max(1);
    let mut key_block = [0u8; 64];
    let pb = passphrase.as_bytes();
    if pb.len() > 64 {
        let d = Sha256::digest(pb);
        key_block[..32].copy_from_slice(&d);
    } else {
        key_block[..pb.len()].copy_from_slice(pb);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }
    let mut inner_base = Sha256::new();
    inner_base.update(ipad);
    let mut outer_base = Sha256::new();
    outer_base.update(opad);
    key_block.zeroize();
    ipad.zeroize();
    opad.zeroize();

    let mut inner = inner_base.clone();
    inner.update(salt);
    inner.update(1u32.to_be_bytes());
    let ih = inner.finalize();
    let mut outer = outer_base.clone();
    outer.update(ih);
    let mut u = [0u8; 32];
    u.copy_from_slice(&outer.finalize());
    let mut t = u;
    for _ in 1..n {
        let mut ii = inner_base.clone();
        ii.update(u);
        let ih_i = ii.finalize();
        let mut oi = outer_base.clone();
        oi.update(ih_i);
        u.copy_from_slice(&oi.finalize());
        for (ti, ui) in t.iter_mut().zip(u.iter()) {
            *ti ^= *ui;
        }
    }
    u.zeroize();
    t
}

fn seal_vault_v2(session_key: &VaultSessionKey, plaintext: &[u8]) -> anyhow::Result<Vec<u8>> {
    let mut iv = [0u8; 16];
    must_sys::random::fill_os_random(&mut iv).map_err(|e| anyhow::anyhow!(e))?;
    let enc_key = hmac_sha256_v(&session_key.key, b"vaultd-enc-v2");
    let mac_key = hmac_sha256_v(&session_key.key, b"vaultd-mac-v2");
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
    let mut blob = Vec::with_capacity(4 + 4 + 16 + 16 + ct.len() + 32);
    blob.extend_from_slice(VAULTD_MAGIC_V2);
    blob.extend_from_slice(&session_key.iters.to_be_bytes());
    blob.extend_from_slice(&session_key.salt);
    blob.extend_from_slice(&iv);
    blob.extend_from_slice(&ct);
    let tag = hmac_sha256_v(&mac_key, &blob);
    blob.extend_from_slice(&tag);
    Ok(blob)
}

fn unseal_vault_v2(passphrase: &str, blob: &[u8]) -> anyhow::Result<(Vec<u8>, VaultSessionKey)> {
    if blob.len() < 4 + 4 + 16 + 16 + 32 || &blob[..4] != VAULTD_MAGIC_V2 {
        anyhow::bail!("Invalid or corrupted vaultd v2 container header");
    }
    let mut ib = [0u8; 4];
    ib.copy_from_slice(&blob[4..8]);
    let iters = u32::from_be_bytes(ib);
    if !(10_000..=1_200_000).contains(&iters) {
        anyhow::bail!("Out-of-range PBKDF2 iteration count in vaultd header");
    }
    let mut salt = [0u8; 16];
    salt.copy_from_slice(&blob[8..24]);
    let key = derive_vaultd_key(passphrase, &salt, iters);
    must_sys::vault::lock_memory_buffer(&key);

    let mut mac_key = hmac_sha256_v(&key, b"vaultd-mac-v2");
    let body = &blob[..blob.len() - 32];
    let tag = &blob[blob.len() - 32..];
    let expected = hmac_sha256_v(&mac_key, body);
    mac_key.zeroize();
    let mut diff = 0u8;
    for (a, b) in tag.iter().zip(expected.iter()) {
        diff |= std::hint::black_box(*a ^ *b);
    }
    if std::hint::black_box(diff) != 0 {
        anyhow::bail!("Vault authentication failed (invalid passphrase or tampered data)");
    }
    let iv = &blob[24..40];
    let ct = &blob[40..blob.len() - 32];
    let mut enc_key = hmac_sha256_v(&key, b"vaultd-enc-v2");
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
    enc_key.zeroize();
    Ok((pt, VaultSessionKey { key, salt, iters }))
}

fn write_atomic_private(path: &Path, data: &[u8]) -> anyhow::Result<()> {
    use std::io::Write;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut rand_suf = [0u8; 8];
    let _ = must_sys::random::fill_os_random(&mut rand_suf);
    let suf_hex: String = rand_suf.iter().map(|b| format!("{:02x}", b)).collect();
    let tmp_path = path.with_extension(format!("tmp.{}.{}", std::process::id(), suf_hex));
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(&tmp_path)?;
    f.write_all(data)?;
    f.sync_all()?;
    drop(f);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(0o600));
    }
    std::fs::rename(&tmp_path, path)?;
    Ok(())
}

/// Generates a random 32-byte hex auth secret and persists it with mode `0600`.
pub fn generate_and_persist_auth_secret(path: &Path) -> anyhow::Result<String> {
    let mut rnd = [0u8; 32];
    must_sys::random::fill_os_random(&mut rnd).map_err(|e| anyhow::anyhow!(e))?;
    let mut secret = String::with_capacity(64);
    for b in rnd {
        secret.push_str(&format!("{:02x}", b));
    }
    write_atomic_private(path, secret.as_bytes())?;
    Ok(secret)
}

pub type CredentialStore = HashMap<String, Vec<VaultCredential>>;

/// Out-of-Process Vault Daemon Server with protected RAM key, authenticated token minting,
/// SO_PEERCRED verification, connection cap, IO timeouts, and rate limiting.
pub struct VaultServer {
    socket_path: PathBuf,
    storage_path: PathBuf,
    auth_secret: String,
    session_key: Arc<RwLock<Option<VaultSessionKey>>>,
    credentials: Arc<RwLock<CredentialStore>>,
    valid_tokens: Arc<RwLock<HashMap<String, std::time::Instant>>>,
    failed_attempts: Arc<RwLock<u32>>,
    last_failure_time: Arc<RwLock<std::time::Instant>>,
}

impl VaultServer {
    pub fn new(socket_path: PathBuf, storage_path: PathBuf, auth_secret: String) -> Self {
        Self::apply_process_hardening();

        Self {
            socket_path,
            storage_path,
            auth_secret,
            session_key: Arc::new(RwLock::new(None)),
            credentials: Arc::new(RwLock::new(HashMap::new())),
            valid_tokens: Arc::new(RwLock::new(HashMap::new())),
            failed_attempts: Arc::new(RwLock::new(0)),
            last_failure_time: Arc::new(RwLock::new(std::time::Instant::now())),
        }
    }

    pub fn apply_process_hardening() {
        must_sys::vault::apply_process_hardening();
    }

    pub fn lock_memory_buffer(buffer: &[u8]) {
        must_sys::vault::lock_memory_buffer(buffer);
    }

    pub fn default_socket_path() -> anyhow::Result<PathBuf> {
        #[cfg(unix)]
        {
            if let Ok(runtime_dir) = std::env::var("XDG_RUNTIME_DIR") {
                let clean = runtime_dir.trim();
                if !clean.is_empty() {
                    let dir = PathBuf::from(clean).join("ilpanda");
                    let _ = std::fs::create_dir_all(&dir);
                    use std::os::unix::fs::PermissionsExt;
                    let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
                    return Ok(dir.join("vault.sock"));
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
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "XDG_RUNTIME_DIR, XDG_DATA_HOME, or HOME required for vault socket"
                    )
                })?;
            let dir = base.join("ilpanda/run");
            let _ = std::fs::create_dir_all(&dir);
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
            Ok(dir.join("vault.sock"))
        }
        #[cfg(windows)]
        {
            let local_app = std::env::var("LOCALAPPDATA").unwrap_or_else(|_| {
                std::env::var("USERPROFILE").unwrap_or_else(|_| ".".to_string())
            });
            let dir = PathBuf::from(local_app).join("IlPanda\\run");
            let _ = std::fs::create_dir_all(&dir);
            Ok(dir.join("vault.port"))
        }
    }

    pub async fn run_server(&self) -> anyhow::Result<()> {
        if self.socket_path.exists() {
            let _ = std::fs::remove_file(&self.socket_path);
        }
        if let Some(parent) = self.socket_path.parent() {
            std::fs::create_dir_all(parent)?;
        }

        let semaphore = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNS));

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
                            continue;
                        }
                        let Ok(permit) = semaphore.clone().try_acquire_owned() else {
                            continue;
                        };
                        let auth_secret = self.auth_secret.clone();
                        let session_key = self.session_key.clone();
                        let creds = self.credentials.clone();
                        let tokens = self.valid_tokens.clone();
                        let storage = self.storage_path.clone();
                        let failed = self.failed_attempts.clone();
                        let last_fail = self.last_failure_time.clone();

                        tokio::spawn(async move {
                            let _permit = permit;
                            let mut buf = Vec::new();
                            let read_res = tokio::time::timeout(
                                IO_TIMEOUT,
                                (&mut stream).take(1024 * 1024).read_to_end(&mut buf),
                            )
                            .await;
                            if matches!(read_res, Ok(Ok(_))) && !buf.is_empty() {
                                let resp = Self::handle_client_request(
                                    &buf,
                                    &auth_secret,
                                    session_key,
                                    creds,
                                    tokens,
                                    &storage,
                                    failed,
                                    last_fail,
                                )
                                .await;
                                if let Ok(resp_bytes) = serde_json::to_vec(&resp) {
                                    let _ = tokio::time::timeout(
                                        IO_TIMEOUT,
                                        stream.write_all(&resp_bytes),
                                    )
                                    .await;
                                    let _ = stream.shutdown().await;
                                }
                            }
                        });
                    }
                    Err(e) => {
                        eprintln!("Vault transient accept error: {}", e);
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                }
            }
        }

        #[cfg(not(unix))]
        {
            let listener = TcpListener::bind("127.0.0.1:0").await?;
            let addr = listener.local_addr()?;
            write_atomic_private(&self.socket_path, addr.to_string().as_bytes())?;
            println!("🔒 ilpanda-vaultd listening locally on {}", addr);

            loop {
                match listener.accept().await {
                    Ok((mut stream, peer_addr)) => {
                        if !peer_addr.ip().is_loopback() {
                            continue;
                        }
                        let Ok(permit) = semaphore.clone().try_acquire_owned() else {
                            continue;
                        };
                        let auth_secret = self.auth_secret.clone();
                        let session_key = self.session_key.clone();
                        let creds = self.credentials.clone();
                        let tokens = self.valid_tokens.clone();
                        let storage = self.storage_path.clone();
                        let failed = self.failed_attempts.clone();
                        let last_fail = self.last_failure_time.clone();

                        tokio::spawn(async move {
                            let _permit = permit;
                            let mut buf = Vec::new();
                            let read_res = tokio::time::timeout(
                                IO_TIMEOUT,
                                (&mut stream).take(1024 * 1024).read_to_end(&mut buf),
                            )
                            .await;
                            if matches!(read_res, Ok(Ok(_))) && !buf.is_empty() {
                                let resp = Self::handle_client_request(
                                    &buf,
                                    &auth_secret,
                                    session_key,
                                    creds,
                                    tokens,
                                    &storage,
                                    failed,
                                    last_fail,
                                )
                                .await;
                                if let Ok(resp_bytes) = serde_json::to_vec(&resp) {
                                    let _ = tokio::time::timeout(
                                        IO_TIMEOUT,
                                        stream.write_all(&resp_bytes),
                                    )
                                    .await;
                                    let _ = stream.shutdown().await;
                                }
                            }
                        });
                    }
                    Err(e) => {
                        eprintln!("Vault transient accept error: {}", e);
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn handle_client_request(
        req_bytes: &[u8],
        auth_secret: &str,
        session_key: Arc<RwLock<Option<VaultSessionKey>>>,
        credentials: Arc<RwLock<CredentialStore>>,
        valid_tokens: Arc<RwLock<HashMap<String, std::time::Instant>>>,
        storage_path: &Path,
        failed_attempts: Arc<RwLock<u32>>,
        last_failure_time: Arc<RwLock<std::time::Instant>>,
    ) -> VaultResponse {
        {
            let attempts = *failed_attempts.read().await;
            let last = *last_failure_time.read().await;
            if attempts >= 5 && last.elapsed() < Duration::from_secs(60) {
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
            VaultRequest::Lock => {
                *session_key.write().await = None;
                credentials.write().await.clear();
                valid_tokens.write().await.clear();
                VaultResponse::Success
            }
            VaultRequest::Unlock {
                auth_secret: supplied,
                passphrase,
            } => {
                if !Self::constant_time_compare(auth_secret, &supplied) {
                    Self::register_failure(&failed_attempts, &last_failure_time).await;
                    return VaultResponse::AccessDenied("Invalid vault auth secret".to_string());
                }
                if passphrase.len() < 10 {
                    return VaultResponse::Error(
                        "Passphrase must be at least 10 characters".to_string(),
                    );
                }
                if storage_path.exists() {
                    let data = match std::fs::read(storage_path) {
                        Ok(d) => d,
                        Err(e) => return VaultResponse::Error(e.to_string()),
                    };
                    match unseal_vault_v2(&passphrase, &data) {
                        Ok((pt, sk)) => {
                            let map: CredentialStore = match serde_json::from_slice(&pt) {
                                Ok(m) => m,
                                Err(e) => return VaultResponse::Error(e.to_string()),
                            };
                            *credentials.write().await = map;
                            *session_key.write().await = Some(sk);
                            *failed_attempts.write().await = 0;
                            VaultResponse::Success
                        }
                        Err(e) => {
                            Self::register_failure(&failed_attempts, &last_failure_time).await;
                            VaultResponse::AccessDenied(e.to_string())
                        }
                    }
                } else {
                    let mut salt = [0u8; 16];
                    if let Err(e) = must_sys::random::fill_os_random(&mut salt) {
                        return VaultResponse::Error(format!("CSPRNG unavailable: {}", e));
                    }
                    let key = derive_vaultd_key(&passphrase, &salt, VAULTD_PBKDF2_ITERS);
                    must_sys::vault::lock_memory_buffer(&key);
                    let sk = VaultSessionKey {
                        key,
                        salt,
                        iters: VAULTD_PBKDF2_ITERS,
                    };
                    let empty: CredentialStore = HashMap::new();
                    let pt = match serde_json::to_vec(&empty) {
                        Ok(b) => b,
                        Err(e) => return VaultResponse::Error(e.to_string()),
                    };
                    match seal_vault_v2(&sk, &pt)
                        .and_then(|sealed| write_atomic_private(storage_path, &sealed))
                    {
                        Ok(()) => {
                            *credentials.write().await = empty;
                            *session_key.write().await = Some(sk);
                            *failed_attempts.write().await = 0;
                            VaultResponse::Success
                        }
                        Err(e) => VaultResponse::Error(e.to_string()),
                    }
                }
            }
            VaultRequest::GenerateUserActionToken {
                auth_secret: supplied,
            } => {
                if !Self::constant_time_compare(auth_secret, &supplied) {
                    Self::register_failure(&failed_attempts, &last_failure_time).await;
                    return VaultResponse::AccessDenied(
                        "Invalid auth_secret for token generation".to_string(),
                    );
                }
                let mut rnd = [0u8; 32];
                if let Err(e) = must_sys::random::fill_os_random(&mut rnd) {
                    return VaultResponse::Error(format!("CSPRNG unavailable: {}", e));
                }
                let mut token = String::with_capacity(64);
                for b in rnd {
                    token.push_str(&format!("{:02x}", b));
                }

                let mut tokens_lock = valid_tokens.write().await;
                tokens_lock.retain(|_, instant| instant.elapsed() < Duration::from_secs(30));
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
                        "Zero-Trust Security Block: Missing or invalid action token!".to_string(),
                    );
                }
                let sk_guard = session_key.read().await;
                let Some(ref sk) = *sk_guard else {
                    return VaultResponse::Locked("Vault is locked".to_string());
                };
                *failed_attempts.write().await = 0;

                let mut lock = credentials.write().await;
                let norm_domain = credential.domain.trim().to_ascii_lowercase();
                let list = lock.entry(norm_domain).or_default();
                list.retain(|c| c.username != credential.username);
                list.push(credential);

                match serde_json::to_vec(&*lock)
                    .map_err(anyhow::Error::from)
                    .and_then(|pt| seal_vault_v2(sk, &pt))
                    .and_then(|sealed| write_atomic_private(storage_path, &sealed))
                {
                    Ok(()) => VaultResponse::Success,
                    Err(e) => VaultResponse::Error(e.to_string()),
                }
            }
            VaultRequest::GetCredential {
                user_action_token,
                domain,
                username,
            } => {
                if !Self::verify_and_consume_token(&valid_tokens, &user_action_token).await {
                    Self::register_failure(&failed_attempts, &last_failure_time).await;
                    return VaultResponse::AccessDenied(
                        "Zero-Trust Security Block: Missing or invalid action token!".to_string(),
                    );
                }
                if session_key.read().await.is_none() {
                    return VaultResponse::Locked("Vault is locked".to_string());
                }
                *failed_attempts.write().await = 0;

                let lock = credentials.read().await;
                let norm_domain = domain.trim().to_ascii_lowercase();
                let cred = lock
                    .get(&norm_domain)
                    .or_else(|| lock.get(&domain))
                    .and_then(|list| {
                        if let Some(ref u) = username {
                            list.iter().find(|c| &c.username == u).cloned()
                        } else {
                            list.first().cloned()
                        }
                    });
                VaultResponse::CredentialFound(cred)
            }
            VaultRequest::ListDomains { user_action_token } => {
                if !Self::verify_and_consume_token(&valid_tokens, &user_action_token).await {
                    Self::register_failure(&failed_attempts, &last_failure_time).await;
                    return VaultResponse::AccessDenied(
                        "Zero-Trust Security Block: Action token required!".to_string(),
                    );
                }
                if session_key.read().await.is_none() {
                    return VaultResponse::Locked("Vault is locked".to_string());
                }
                *failed_attempts.write().await = 0;

                let lock = credentials.read().await;
                VaultResponse::DomainList(lock.keys().cloned().collect())
            }
            VaultRequest::DeleteCredential {
                user_action_token,
                domain,
                username,
            } => {
                if !Self::verify_and_consume_token(&valid_tokens, &user_action_token).await {
                    Self::register_failure(&failed_attempts, &last_failure_time).await;
                    return VaultResponse::AccessDenied(
                        "Zero-Trust Security Block: Action token required!".to_string(),
                    );
                }
                let sk_guard = session_key.read().await;
                let Some(ref sk) = *sk_guard else {
                    return VaultResponse::Locked("Vault is locked".to_string());
                };
                *failed_attempts.write().await = 0;

                let mut lock = credentials.write().await;
                let norm_domain = domain.trim().to_ascii_lowercase();
                if let Some(ref u) = username {
                    if let Some(list) = lock.get_mut(&norm_domain) {
                        list.retain(|c| &c.username != u);
                        if list.is_empty() {
                            lock.remove(&norm_domain);
                        }
                    }
                } else {
                    lock.remove(&norm_domain);
                    lock.remove(&domain);
                }
                match serde_json::to_vec(&*lock)
                    .map_err(anyhow::Error::from)
                    .and_then(|pt| seal_vault_v2(sk, &pt))
                    .and_then(|sealed| write_atomic_private(storage_path, &sealed))
                {
                    Ok(()) => VaultResponse::Success,
                    Err(e) => VaultResponse::Error(e.to_string()),
                }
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
        lock.retain(|_, instant| instant.elapsed() < Duration::from_secs(30));

        // BUG-043: Scan all active tokens without early break to avoid timing side-channel
        let mut matched_key: Option<String> = None;
        for existing in lock.keys() {
            if Self::constant_time_compare(existing, token) {
                matched_key = Some(existing.clone());
            }
        }

        if let Some(key) = matched_key {
            lock.remove(&key).is_some()
        } else {
            false
        }
    }

    pub fn constant_time_compare(a: &str, b: &str) -> bool {
        if a.len() != b.len() {
            return false;
        }
        let mut diff = 0u8;
        for (x, y) in a.as_bytes().iter().zip(b.as_bytes().iter()) {
            diff |= std::hint::black_box(*x ^ *y);
        }
        std::hint::black_box(diff) == 0
    }
}

pub struct VaultClient {
    socket_path: PathBuf,
    auth_secret: String,
}

impl VaultClient {
    pub fn new(socket_path: PathBuf, auth_secret: String) -> Self {
        Self {
            socket_path,
            auth_secret,
        }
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
        tokio::time::timeout(
            IO_TIMEOUT,
            (&mut stream).take(1024 * 1024).read_to_end(&mut resp_buf),
        )
        .await??;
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
            .send_request(&VaultRequest::GenerateUserActionToken {
                auth_secret: self.auth_secret.clone(),
            })
            .await?
        {
            VaultResponse::TokenGenerated(token) => Ok(token),
            other => anyhow::bail!("Unexpected response: {:?}", other),
        }
    }
}
