#![forbid(unsafe_code)]

//! IlPanda MCP CLI Entrypoint
//!
//! Copyright (C) 2026 d4ruerk <https://github.com/d4ruerk/IlPanda>
//! Licensed under the GNU General Public License v3.0.

#[tokio::main(flavor = "current_thread")]
async fn main() -> anyhow::Result<()> {
    must_sys::sandbox::apply_daemon_confinement(None);
    ilpanda_mcp::run_mcp_stdio_server().await
}
