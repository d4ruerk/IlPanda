#![forbid(unsafe_code)]

use ilpanda_vaultd::VaultServer;
use std::path::PathBuf;

#[tokio::main(flavor = "current_thread")]
async fn main() -> anyhow::Result<()> {
    println!("🐼 Starting IlPanda Out-of-Process Vault Daemon (ilpanda-vaultd)");

    let socket_path = VaultServer::default_socket_path();
    let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".to_string());
    let vault_dir = PathBuf::from(home).join(".local/share/ilpanda/vault");
    let _ = std::fs::create_dir_all(&vault_dir);
    let storage_path = vault_dir.join("credentials.db");

    VaultServer::apply_process_hardening();
    must_sys::sandbox::apply_daemon_confinement(Some(&vault_dir));

    let server = VaultServer::new(socket_path, storage_path);
    server.load_encrypted_storage().await?;
    server.run_server().await?;

    Ok(())
}
