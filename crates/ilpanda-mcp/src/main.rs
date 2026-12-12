//! IlPanda MCP CLI Entrypoint
//!
//! Copyright (C) 2026 IlPanda Contributors
//! Licensed under the GNU General Public License v3.0.

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    ilpanda_mcp::run_mcp_stdio_server().await
}
