use ilpanda_vaultd::VaultServer;
use std::path::PathBuf;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    println!("🐼 Starting IlPanda Out-of-Process Vault Daemon (ilpanda-vaultd)");
    
    let socket_path = VaultServer::default_socket_path();
    let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".to_string());
    let storage_path = PathBuf::from(home)
        .join(".local/share/ilpanda/vault/credentials.db");

    let server = VaultServer::new(socket_path, storage_path);
    server.load_encrypted_storage().await?;
    server.run_server().await?;

    Ok(())
}
