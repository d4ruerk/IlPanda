#![forbid(unsafe_code)]

use ilpanda_vaultd::VaultServer;
use std::path::PathBuf;

#[tokio::main(flavor = "current_thread")]
async fn main() -> anyhow::Result<()> {
    println!("🐼 Starting IlPanda Out-of-Process Vault Daemon (ilpanda-vaultd)");

    let socket_path = VaultServer::default_socket_path();
    let vault_dir = if let Some(xdg) = std::env::var("XDG_DATA_HOME")
        .ok()
        .filter(|s| !s.trim().is_empty())
    {
        PathBuf::from(xdg).join("ilpanda/vault")
    } else {
        let home =
            std::env::var("HOME").map_err(|_| anyhow::anyhow!("HOME/XDG_DATA_HOME not set"))?;
        PathBuf::from(home).join(".local/share/ilpanda/vault")
    };
    let _ = std::fs::create_dir_all(&vault_dir);
    let storage_path = vault_dir.join("credentials.db");

    VaultServer::apply_process_hardening();
    must_sys::sandbox::apply_daemon_confinement(Some(&vault_dir));

    let server = VaultServer::new(socket_path, storage_path);
    server.load_encrypted_storage().await?;
    server.run_server().await?;

    Ok(())
}
