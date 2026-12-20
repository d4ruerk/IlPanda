// SPDX-License-Identifier: GPL-3.0-or-later
#![forbid(unsafe_code)]

use ilpanda_vaultd::{generate_and_persist_auth_secret, VaultServer};
use std::path::PathBuf;

#[tokio::main(flavor = "current_thread")]
async fn main() -> anyhow::Result<()> {
    println!("🐼 Starting IlPanda Out-of-Process Vault Daemon (ilpanda-vaultd)");

    let socket_path = VaultServer::default_socket_path()?;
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
    let auth_path = vault_dir.join("vault.auth");
    let auth_secret = generate_and_persist_auth_secret(&auth_path)?;

    VaultServer::apply_process_hardening();
    if let Err(errno) = must_sys::sandbox::apply_daemon_confinement(Some(&vault_dir)) {
        anyhow::bail!("Landlock daemon confinement failed (errno {})", errno);
    }

    let server = VaultServer::new(socket_path, storage_path, auth_secret);
    server.run_server().await?;

    Ok(())
}
