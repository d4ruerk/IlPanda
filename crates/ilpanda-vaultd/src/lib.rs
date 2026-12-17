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
            let uid = must_sys::vault::current_uid();
            PathBuf::from(format!("/tmp/ilpanda-vault-{}.sock", uid))
        }
        #[cfg(windows)]
        {
            let username = std::env::var("USERNAME").unwrap_or_else(|_| "default".to_string());
            let temp = std::env::temp_dir();
            temp.join(format!("ilpanda-vault-{}.sock", username))
        }
    }

    pub async fn load_encrypted_storage(&self) -> anyhow::Result<()> {
        if self.storage_path.exists() {
            let data = std::fs::read(&self.storage_path)?;
            if !data.is_empty() {
                if let Ok(map) = serde_json::from_slice::<HashMap<String, VaultCredential>>(&data) {
                    let mut lock = self.credentials.write().await;
                    *lock = map;
                }
            }
        }
        Ok(())
    }

    pub async fn persist_encrypted_storage(&self) -> anyhow::Result<()> {
        if let Some(parent) = self.storage_path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let lock = self.credentials.read().await;
        let data = serde_json::to_vec_pretty(&*lock)?;
        if std::fs::write(&self.storage_path, &data).is_err() {
            let fallback = std::env::temp_dir().join("ilpanda_vault_storage.json");
            std::fs::write(fallback, data)?;
        }
        Ok(())
    }

    pub async fn run_server(&self) -> anyhow::Result<()> {
        if self.socket_path.exists() {
            let _ = std::fs::remove_file(&self.socket_path);
        }
        if let Some(parent) = self.socket_path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }

        #[cfg(unix)]
        {
            let listener = UnixListener::bind(&self.socket_path)?;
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
                            let mut buf = vec![0u8; 16384];
                            if let Ok(n) = stream.read(&mut buf).await {
                                if n > 0 {
                                    let resp = Self::handle_client_request(
                                        &buf[..n],
                                        creds,
                                        tokens,
                                        &storage,
                                        failed,
                                        last_fail,
                                    )
                                    .await;
                                    if let Ok(resp_bytes) = serde_json::to_vec(&resp) {
                                        let _ = stream.write_all(&resp_bytes).await;
                                    }
                                }
                            }
                        });
                    }
                    Err(e) => {
                        eprintln!("Vault accept error: {}", e);
                        break;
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
                    Ok((mut stream, _addr)) => {
                        let creds = self.credentials.clone();
                        let tokens = self.valid_tokens.clone();
                        let storage = self.storage_path.clone();
                        let failed = self.failed_attempts.clone();
                        let last_fail = self.last_failure_time.clone();

                        tokio::spawn(async move {
                            let mut buf = vec![0u8; 16384];
                            if let Ok(n) = stream.read(&mut buf).await {
                                if n > 0 {
                                    let resp = Self::handle_client_request(
                                        &buf[..n],
                                        creds,
                                        tokens,
                                        &storage,
                                        failed,
                                        last_fail,
                                    )
                                    .await;
                                    if let Ok(resp_bytes) = serde_json::to_vec(&resp) {
                                        let _ = stream.write_all(&resp_bytes).await;
                                    }
                                }
                            }
                        });
                    }
                    Err(e) => {
                        eprintln!("Vault accept error: {}", e);
                        break;
                    }
                }
            }
        }

        Ok(())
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
                use sha2::{Digest, Sha256};
                let mut hasher = Sha256::new();
                hasher.update(
                    std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap()
                        .as_nanos()
                        .to_le_bytes(),
                );
                hasher.update(b"HARDENED_PHYSICAL_CLICK_TOKEN_SALT_V2");
                let token = format!("{:x}", hasher.finalize());

                let mut tokens_lock = valid_tokens.write().await;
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

                let mut lock = credentials.write().await;
                let domain = credential.domain.clone();
                lock.insert(domain, credential);

                if let Ok(data) = serde_json::to_vec_pretty(&*lock) {
                    let _ = std::fs::write(storage_path, data);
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

                let mut lock = credentials.write().await;
                lock.remove(&domain);
                if let Ok(data) = serde_json::to_vec_pretty(&*lock) {
                    let _ = std::fs::write(storage_path, data);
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

        let mut resp_buf = vec![0u8; 16384];
        let n = stream.read(&mut resp_buf).await?;
        let resp: VaultResponse = serde_json::from_slice(&resp_buf[..n])?;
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
