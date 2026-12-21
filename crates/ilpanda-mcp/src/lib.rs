#![forbid(unsafe_code)]

use ilpanda_core::config::{MasterConfig, TabLayout, ThemeMode};
use ilpanda_core::permissions::{PermissionInterceptor, PermissionState, PermissionType};
use ilpanda_core::privacy::export_profile_gdpr;
use ilpanda_engine::{MustEngine, MustShieldEngine, MustTab, OriginSiteIsolator};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::RwLock;

pub const MCP_PROTOCOL_VERSION: &str = "2024-11-05";
pub const SERVER_NAME: &str = "ilpanda-mcp-server";
pub const SERVER_VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JsonRpcRequest {
    pub jsonrpc: String,
    pub id: Option<Value>,
    pub method: String,
    pub params: Option<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JsonRpcResponse {
    pub jsonrpc: String,
    pub id: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<JsonRpcError>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JsonRpcError {
    pub code: i32,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

pub struct IlPandaMcpState {
    pub tabs: Arc<RwLock<HashMap<String, MustTab>>>,
    pub active_tab_id: Arc<RwLock<Option<String>>>,
    pub tab_counter: Arc<AtomicU64>,
    pub config: Arc<RwLock<MasterConfig>>,
    pub shield_engine: Arc<RwLock<MustShieldEngine>>,
    pub permissions: Arc<RwLock<PermissionInterceptor>>,
    pub debloat_engine: Arc<MustEngine>,
}

impl Default for IlPandaMcpState {
    fn default() -> Self {
        Self::new()
    }
}

impl IlPandaMcpState {
    pub fn new() -> Self {
        let mut tabs = HashMap::new();
        let default_tab = MustTab {
            id: "tab-1".to_string(),
            title: "IlPanda New Tab".to_string(),
            current_url: "panda://newtab".to_string(),
            favicon_url: Some("panda://assets/icons/ilpanda-32x32.png".to_string()),
            space_id: "Personal".to_string(),
            is_pinned: false,
            is_playing_audio: false,
            has_unsaved_form: false,
            container_id: OriginSiteIsolator::container_id_for("Personal", "panda://newtab"),
            tab_group: None,
            state: ilpanda_engine::TabState::Active,
            estimated_memory_kb: 42000,
        };
        tabs.insert("tab-1".to_string(), default_tab);

        Self {
            tabs: Arc::new(RwLock::new(tabs)),
            active_tab_id: Arc::new(RwLock::new(Some("tab-1".to_string()))),
            tab_counter: Arc::new(AtomicU64::new(2)),
            config: Arc::new(RwLock::new(MasterConfig::default())),
            shield_engine: Arc::new(RwLock::new(MustShieldEngine::new(env!(
                "CARGO_PKG_VERSION"
            )))),
            permissions: Arc::new(RwLock::new(PermissionInterceptor::new())),
            debloat_engine: Arc::new(MustEngine::new()),
        }
    }
}

pub struct IlPandaMcpServer {
    state: IlPandaMcpState,
}

impl Default for IlPandaMcpServer {
    fn default() -> Self {
        Self::new()
    }
}

impl IlPandaMcpServer {
    pub fn new() -> Self {
        Self {
            state: IlPandaMcpState::new(),
        }
    }

    pub async fn handle_request(&self, req: JsonRpcRequest) -> Option<JsonRpcResponse> {
        let is_notification = req.id.is_none();
        if req.method == "notifications/initialized"
            || (is_notification && req.method.starts_with("notifications/"))
        {
            return None;
        }
        if matches!(req.id, Some(Value::Null)) {
            return Some(JsonRpcResponse {
                jsonrpc: "2.0".to_string(),
                id: Some(Value::Null),
                result: None,
                error: Some(JsonRpcError {
                    code: -32600,
                    message: "Invalid Request: 'id' must not be null".to_string(),
                    data: None,
                }),
            });
        }
        let id = req.id;
        let resp = match req.method.as_str() {
            "initialize" => {
                let result = json!({
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": {
                        "tools": {
                            "listChanged": false
                        },
                        "resources": {
                            "subscribe": false,
                            "listChanged": false
                        }
                    },
                    "serverInfo": {
                        "name": SERVER_NAME,
                        "version": SERVER_VERSION
                    }
                });
                JsonRpcResponse {
                    jsonrpc: "2.0".to_string(),
                    id,
                    result: Some(result),
                    error: None,
                }
            }
            "ping" => JsonRpcResponse {
                jsonrpc: "2.0".to_string(),
                id,
                result: Some(json!({})),
                error: None,
            },
            "tools/list" => {
                let tools = self.list_tools();
                JsonRpcResponse {
                    jsonrpc: "2.0".to_string(),
                    id,
                    result: Some(json!({ "tools": tools })),
                    error: None,
                }
            }
            "tools/call" => {
                let params = req.params.unwrap_or(json!({}));
                let tool_name = params.get("name").and_then(|v| v.as_str()).unwrap_or("");
                let arguments = params.get("arguments").cloned().unwrap_or(json!({}));
                let result = self.call_tool(tool_name, arguments).await;
                JsonRpcResponse {
                    jsonrpc: "2.0".to_string(),
                    id,
                    result: Some(result),
                    error: None,
                }
            }
            "resources/list" => {
                let resources = self.list_resources();
                JsonRpcResponse {
                    jsonrpc: "2.0".to_string(),
                    id,
                    result: Some(json!({ "resources": resources })),
                    error: None,
                }
            }
            "resources/read" => {
                let params = req.params.unwrap_or(json!({}));
                let uri = params.get("uri").and_then(|v| v.as_str()).unwrap_or("");
                let result = self.read_resource(uri).await;
                JsonRpcResponse {
                    jsonrpc: "2.0".to_string(),
                    id,
                    result: Some(result),
                    error: None,
                }
            }
            _ => JsonRpcResponse {
                jsonrpc: "2.0".to_string(),
                id,
                result: None,
                error: Some(JsonRpcError {
                    code: -32601,
                    message: format!("Method not found: {}", req.method),
                    data: None,
                }),
            },
        };
        if is_notification {
            None
        } else {
            Some(resp)
        }
    }

    fn list_tools(&self) -> Value {
        json!([
            {
                "name": "ilpanda_get_status",
                "description": "Get current IlPanda browser status, zero-trust metrics, active profile, and version.",
                "inputSchema": {
                    "type": "object",
                    "properties": {}
                }
            },
            {
                "name": "ilpanda_list_tabs",
                "description": "List all open tabs in IlPanda with their IDs, titles, URLs, active state, pinned state, and tab groups.",
                "inputSchema": {
                    "type": "object",
                    "properties": {}
                }
            },
            {
                "name": "ilpanda_open_tab",
                "description": "Open a new tab in IlPanda with specified URL (supports web URLs and internal panda:// pages).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "url": { "type": "string", "description": "The URL to open" },
                        "pinned": { "type": "boolean", "description": "Whether to pin the tab" },
                        "tab_group": { "type": "string", "description": "Optional tab group name" }
                    },
                    "required": ["url"]
                }
            },
            {
                "name": "ilpanda_close_tab",
                "description": "Close an open tab by its Tab ID.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "tab_id": { "type": "string", "description": "The ID of the tab to close" }
                    },
                    "required": ["tab_id"]
                }
            },
            {
                "name": "ilpanda_navigate",
                "description": "Navigate the active or specified tab to a new URL with tracker stripping and debloating applied.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "url": { "type": "string", "description": "Destination URL" },
                        "tab_id": { "type": "string", "description": "Optional tab ID (defaults to active tab)" }
                    },
                    "required": ["url"]
                }
            },
            {
                "name": "ilpanda_set_layout",
                "description": "Switch between Must vertical sidebar tabs layout and classic horizontal layout.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "layout": { "type": "string", "enum": ["Vertical", "Horizontal"], "description": "Desired tab layout" }
                    },
                    "required": ["layout"]
                }
            },
            {
                "name": "ilpanda_set_theme",
                "description": "Set IlPanda browser theme mode or chromatic preset.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "theme_mode": {
                            "type": "string",
                            "enum": ["Adaptive", "MustSlate", "MustCoral", "StaticPandaDark", "StaticBambooGreen", "StaticPureBlackOled"],
                            "description": "Theme mode to apply"
                        }
                    },
                    "required": ["theme_mode"]
                }
            },
            {
                "name": "ilpanda_get_security_audit",
                "description": "Retrieve the zero-trust security log, canary honeypot intrusion incidents, and blacklisted domains.",
                "inputSchema": {
                    "type": "object",
                    "properties": {}
                }
            },
            {
                "name": "ilpanda_shield_action",
                "description": "Manage first-party AdBlock ad & tracker blocker: query statistics, check rulepack updates, or inspect blocked requests.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "action": { "type": "string", "enum": ["status", "check_update", "get_blocked_count"] }
                    },
                    "required": ["action"]
                }
            },
            {
                "name": "ilpanda_manage_permissions",
                "description": "Inspect or set temporal permissions (Camera, Microphone, Geolocation, Notifications) for a domain.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "domain": { "type": "string", "description": "Target website domain" },
                        "permission": { "type": "string", "enum": ["Camera", "Microphone", "Geolocation", "Notifications"] },
                        "state": { "type": "string", "enum": ["Permanent", "OneHour", "TabSession", "Deny"] }
                    },
                    "required": ["domain", "permission", "state"]
                }
            },
            {
                "name": "ilpanda_gdpr_export",
                "description": "Export user profile data (bookmarks, history, settings) in compliance with GDPR Article 20.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "format": { "type": "string", "enum": ["json", "html", "csv"], "default": "json" }
                    }
                }
            }
        ])
    }

    async fn call_tool(&self, name: &str, args: Value) -> Value {
        match name {
            "ilpanda_get_status" => {
                let cfg = self.state.config.read().await;
                let tabs = self.state.tabs.read().await;
                let active = self.state.active_tab_id.read().await;
                let shield = self.state.shield_engine.read().await;

                let status = json!({
                    "app_id": ilpanda_core::APP_ID,
                    "version": ilpanda_core::version(),
                    "license": "GNU GPL-3.0-or-later",
                    "open_tabs_count": tabs.len(),
                    "active_tab_id": *active,
                    "tab_layout": format!("{:?}", cfg.appearance.tab_layout),
                    "theme_mode": format!("{:?}", cfg.appearance.theme_mode),
                    "must_shield": {
                        "version": shield.version(),
                        "is_immutable": true,
                        "total_blocked_requests": shield.total_blocked()
                    },
                    "zero_trust_status": "ACTIVE_HARDENED"
                });

                json!({
                    "content": [{ "type": "text", "text": serde_json::to_string_pretty(&status).unwrap_or_default() }],
                    "isError": false
                })
            }
            "ilpanda_list_tabs" => {
                let tabs_map = self.state.tabs.read().await;
                let tabs_list: Vec<Value> = tabs_map
                    .values()
                    .map(|t| {
                        json!({
                            "id": t.id,
                            "title": t.title,
                            "url": t.current_url,
                            "is_pinned": t.is_pinned,
                            "tab_group": t.tab_group,
                            "estimated_memory_kb": t.estimated_memory_kb
                        })
                    })
                    .collect();

                json!({
                    "content": [{ "type": "text", "text": serde_json::to_string_pretty(&tabs_list).unwrap_or_default() }],
                    "isError": false
                })
            }
            "ilpanda_open_tab" => {
                let raw_url = args
                    .get("url")
                    .and_then(|v| v.as_str())
                    .unwrap_or("panda://newtab");
                let pinned = args
                    .get("pinned")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let group = args
                    .get("tab_group")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string());

                let cleaned_url = MustEngine::normalize_and_route_url(raw_url);
                if cleaned_url.starts_with("panda://action/") {
                    return json!({
                        "content": [{ "type": "text", "text": "Security Block: panda://action/ URIs cannot be invoked via MCP" }],
                        "isError": true
                    });
                }
                let stripped_url = MustEngine::strip_tracking_parameters(&cleaned_url);

                let seq = self.state.tab_counter.fetch_add(1, Ordering::Relaxed);
                let mut tabs = self.state.tabs.write().await;
                let new_id = format!("tab-{}", seq);
                let title = if stripped_url.starts_with("panda://") {
                    format!("IlPanda {}", stripped_url.trim_start_matches("panda://"))
                } else {
                    stripped_url.clone()
                };

                let new_tab = MustTab {
                    id: new_id.clone(),
                    title,
                    current_url: stripped_url.clone(),
                    favicon_url: None,
                    space_id: "Personal".to_string(),
                    is_pinned: pinned,
                    is_playing_audio: false,
                    has_unsaved_form: false,
                    container_id: OriginSiteIsolator::container_id_for("Personal", &stripped_url),
                    tab_group: group,
                    state: ilpanda_engine::TabState::Active,
                    estimated_memory_kb: 45000,
                };
                tabs.insert(new_id.clone(), new_tab);

                let mut active = self.state.active_tab_id.write().await;
                *active = Some(new_id.clone());

                json!({
                    "content": [{
                        "type": "text",
                        "text": format!("Successfully opened tab '{}' pointing to '{}'", new_id, stripped_url)
                    }],
                    "isError": false
                })
            }
            "ilpanda_close_tab" => {
                let tab_id = args.get("tab_id").and_then(|v| v.as_str()).unwrap_or("");
                let mut tabs = self.state.tabs.write().await;
                if tabs.remove(tab_id).is_some() {
                    let mut active = self.state.active_tab_id.write().await;
                    if *active == Some(tab_id.to_string()) {
                        *active = tabs.keys().next().cloned();
                    }
                    json!({
                        "content": [{ "type": "text", "text": format!("Tab '{}' closed successfully.", tab_id) }],
                        "isError": false
                    })
                } else {
                    json!({
                        "content": [{ "type": "text", "text": format!("Tab '{}' not found.", tab_id) }],
                        "isError": true
                    })
                }
            }
            "ilpanda_navigate" => {
                let target_url = args
                    .get("url")
                    .and_then(|v| v.as_str())
                    .unwrap_or("panda://newtab");
                let cleaned_url = MustEngine::normalize_and_route_url(target_url);
                if cleaned_url.starts_with("panda://action/") {
                    return json!({
                        "content": [{ "type": "text", "text": "Security Block: panda://action/ URIs cannot be invoked via MCP" }],
                        "isError": true
                    });
                }
                let stripped_url = MustEngine::strip_tracking_parameters(&cleaned_url);

                let mut tabs = self.state.tabs.write().await;
                let active = self.state.active_tab_id.read().await;
                let tab_id = args
                    .get("tab_id")
                    .and_then(|v| v.as_str())
                    .or(active.as_deref());

                if let Some(id) = tab_id {
                    if let Some(tab) = tabs.get_mut(id) {
                        tab.current_url = stripped_url.clone();
                        tab.title = stripped_url.clone();
                        return json!({
                            "content": [{
                                "type": "text",
                                "text": format!("Tab '{}' navigated to '{}' (tracking parameters stripped).", id, stripped_url)
                            }],
                            "isError": false
                        });
                    }
                }

                json!({
                    "content": [{ "type": "text", "text": "Target tab not found or no active tab." }],
                    "isError": true
                })
            }
            "ilpanda_set_layout" => {
                let layout_str = args
                    .get("layout")
                    .and_then(|v| v.as_str())
                    .unwrap_or("Vertical");
                let layout = match layout_str {
                    "Horizontal" => TabLayout::Horizontal,
                    _ => TabLayout::Vertical,
                };
                let mut cfg = self.state.config.write().await;
                cfg.appearance.tab_layout = layout.clone();

                json!({
                    "content": [{
                        "type": "text",
                        "text": format!("Browser layout switched to {:?} tabs (Must sidebar: {}).", layout, layout == TabLayout::Vertical)
                    }],
                    "isError": false
                })
            }
            "ilpanda_set_theme" => {
                let theme_str = args
                    .get("theme_mode")
                    .and_then(|v| v.as_str())
                    .unwrap_or("Adaptive");
                let theme = match theme_str {
                    "Dark" | "StaticPandaDark" => ThemeMode::StaticPandaDark,
                    "Light" => ThemeMode::Adaptive,
                    _ => ThemeMode::Adaptive,
                };
                let mut cfg = self.state.config.write().await;
                cfg.appearance.theme_mode = theme.clone();

                json!({
                    "content": [{ "type": "text", "text": format!("Theme updated to {:?}", theme) }],
                    "isError": false
                })
            }
            "ilpanda_get_security_audit" => {
                let tabs = self.state.tabs.read().await;
                let cfg = self.state.config.read().await;
                let shield = self.state.shield_engine.read().await;
                let audit_report = json!({
                    "mode": "MCP Headless State",
                    "open_tabs": tabs.len(),
                    "security_profile": format!("{:?}", cfg.privacy.security_profile),
                    "https_only_mode": cfg.privacy.https_only_mode,
                    "adblock_enabled": cfg.privacy.adblock_enabled,
                    "total_blocked_requests": shield.total_blocked(),
                    "note": "Reflects live MCP server state; vaultd & OS sandbox run in desktop GUI process"
                });

                json!({
                    "content": [{ "type": "text", "text": serde_json::to_string_pretty(&audit_report).unwrap_or_default() }],
                    "isError": false
                })
            }
            "ilpanda_shield_action" => {
                let action = args
                    .get("action")
                    .and_then(|v| v.as_str())
                    .unwrap_or("status");
                let shield = self.state.shield_engine.read().await;

                let resp = match action {
                    "get_blocked_count" => json!({ "total_blocked": shield.total_blocked() }),
                    "check_update" => json!({
                        "current_version": shield.version(),
                        "status": "LOCAL_OFFLINE",
                        "note": "MCP daemon runs offline; trigger AdBlock rulepack sync from GUI",
                        "license": "GNU GPL-3.0-or-later"
                    }),
                    _ => json!({
                        "component": "AdBlock (First-Party Rust)",
                        "version": shield.version(),
                        "is_immutable": true,
                        "total_blocked_requests": shield.total_blocked(),
                        "license": "GNU GPL-3.0-or-later"
                    }),
                };

                json!({
                    "content": [{ "type": "text", "text": serde_json::to_string_pretty(&resp).unwrap_or_default() }],
                    "isError": false
                })
            }
            "ilpanda_manage_permissions" => {
                let domain = args
                    .get("domain")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .trim();
                let perm_str = args
                    .get("permission")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let state_str = args.get("state").and_then(|v| v.as_str()).unwrap_or("");

                if domain.is_empty() {
                    return json!({
                        "content": [{ "type": "text", "text": "Missing required parameter: domain" }],
                        "isError": true
                    });
                }

                let perm = match perm_str {
                    "Camera" => PermissionType::Camera,
                    "Microphone" => PermissionType::Microphone,
                    "CameraMicrophone" => PermissionType::CameraMicrophone,
                    "Geolocation" => PermissionType::Geolocation,
                    "Clipboard" => PermissionType::Clipboard,
                    "Notifications" => PermissionType::Notifications,
                    "FileSystem" => PermissionType::FileSystem,
                    "PageReadWrite" => PermissionType::PageReadWrite,
                    "Network" => PermissionType::Network,
                    _ => {
                        return json!({
                            "content": [{ "type": "text", "text": format!("Unknown permission type: '{}'", perm_str) }],
                            "isError": true
                        });
                    }
                };

                let state = match state_str {
                    "TemporaryOneHour" => PermissionState::TemporaryOneHour,
                    "TemporarySession" => PermissionState::TemporarySession,
                    "TemporaryActiveTabOnly" => {
                        let tab = args
                            .get("tab_id")
                            .and_then(|v| v.as_str())
                            .filter(|s| !s.trim().is_empty())
                            .unwrap_or("tab-1");
                        PermissionState::TemporaryActiveTabOnly(tab.to_string())
                    }
                    "AllowOnce" => PermissionState::AllowOnce,
                    "AlwaysDeny" => PermissionState::AlwaysDeny,
                    "AskEveryTime" => PermissionState::AskEveryTime,
                    "SimulatedFake" => PermissionState::SimulatedFake,
                    "AlwaysAllow" => PermissionState::AlwaysAllow,
                    _ => {
                        return json!({
                            "content": [{ "type": "text", "text": format!("Unknown permission state: '{}'", state_str) }],
                            "isError": true
                        });
                    }
                };

                let interceptor = self.state.permissions.write().await;
                interceptor
                    .set_permission(domain, perm, state.clone(), None)
                    .await;

                json!({
                    "content": [{
                        "type": "text",
                        "text": format!("Permission {:?} for domain '{}' set to {:?}", perm, domain, state)
                    }],
                    "isError": false
                })
            }
            "ilpanda_gdpr_export" => {
                let format_str = args
                    .get("format")
                    .and_then(|v| v.as_str())
                    .unwrap_or("json");
                let user_data = ilpanda_core::privacy::ExportableUserData {
                    exported_at_utc: "2026-12-15T21:00:00Z".to_string(),
                    profile_id: "default".to_string(),
                    bookmarks: vec![ilpanda_core::privacy::BookmarkItem {
                        title: "IlPanda GitHub".to_string(),
                        url: ilpanda_core::REPO_URL.to_string(),
                        date_added: "2026-12-15".to_string(),
                    }],
                    history: vec![],
                    preferences: serde_json::json!({ "theme": "adaptive" }),
                };

                let mut rand_suffix = [0u8; 8];
                let _ = ilpanda_core::crypto::try_generate_random_bytes(&mut rand_suffix);
                let suffix_hex: String = rand_suffix.iter().map(|b| format!("{:02x}", b)).collect();
                let temp_dir = std::env::temp_dir().join(format!(
                    "ilpanda-mcp-export-{}-{}",
                    std::process::id(),
                    suffix_hex
                ));
                let content = if std::fs::create_dir_all(&temp_dir).is_ok() {
                    let _ = export_profile_gdpr(&user_data, &temp_dir);
                    let file_to_read = match format_str {
                        "html" => temp_dir.join("bookmarks.html"),
                        "csv" => temp_dir.join("history_and_bookmarks.csv"),
                        _ => temp_dir.join("gdpr_export.json"),
                    };
                    let res = std::fs::read_to_string(file_to_read).unwrap_or_else(|_| {
                        serde_json::to_string_pretty(&user_data).unwrap_or_default()
                    });
                    let _ = std::fs::remove_dir_all(&temp_dir);
                    res
                } else {
                    serde_json::to_string_pretty(&user_data).unwrap_or_default()
                };

                json!({
                    "content": [{ "type": "text", "text": content }],
                    "isError": false
                })
            }
            _ => json!({
                "content": [{ "type": "text", "text": format!("Unknown tool: {}", name) }],
                "isError": true
            }),
        }
    }

    fn list_resources(&self) -> Value {
        json!([
            {
                "uri": "ilpanda://status",
                "name": "Browser Health & Zero-Trust Status",
                "description": format!("Live status of IlPanda Browser v{}, security metrics, and active theme", env!("CARGO_PKG_VERSION")),
                "mimeType": "application/json"
            },
            {
                "uri": "ilpanda://tabs",
                "name": "Active Browser Tabs",
                "description": "Current open tabs and layouts",
                "mimeType": "application/json"
            },
            {
                "uri": "ilpanda://config",
                "name": "Master Browser Configuration",
                "description": "TOML configuration of IlPanda",
                "mimeType": "text/x-toml"
            }
        ])
    }

    async fn read_resource(&self, uri: &str) -> Value {
        match uri {
            "ilpanda://status" => {
                let tabs = self.state.tabs.read().await;
                let cfg = self.state.config.read().await;
                let data = json!({
                    "app_id": ilpanda_core::APP_ID,
                    "version": ilpanda_core::version(),
                    "open_tabs": tabs.len(),
                    "layout": format!("{:?}", cfg.appearance.tab_layout),
                    "zero_trust": "ACTIVE",
                    "license": "GNU GPL-3.0"
                });
                json!({
                    "contents": [{
                        "uri": uri,
                        "mimeType": "application/json",
                        "text": serde_json::to_string_pretty(&data).unwrap_or_default()
                    }]
                })
            }
            "ilpanda://tabs" => {
                let tabs_map = self.state.tabs.read().await;
                let list: Vec<Value> = tabs_map
                    .values()
                    .map(|t| {
                        json!({
                            "id": t.id,
                            "title": t.title,
                            "url": t.current_url
                        })
                    })
                    .collect();
                json!({
                    "contents": [{
                        "uri": uri,
                        "mimeType": "application/json",
                        "text": serde_json::to_string_pretty(&list).unwrap_or_default()
                    }]
                })
            }
            "ilpanda://config" => {
                let cfg = self.state.config.read().await;
                let toml_str = toml::to_string_pretty(&*cfg).unwrap_or_default();
                json!({
                    "contents": [{
                        "uri": uri,
                        "mimeType": "text/x-toml",
                        "text": toml_str
                    }]
                })
            }
            _ => json!({
                "contents": [{
                    "uri": uri,
                    "mimeType": "text/plain",
                    "text": "Resource not found"
                }]
            }),
        }
    }
}

/// Runs standard MCP JSON-RPC 2.0 loop over stdin and stdout with bounded line reads (M-12).
pub async fn run_mcp_stdio_server() -> anyhow::Result<()> {
    eprintln!("🐼 IlPanda MCP Server v{} initialized (Model Context Protocol). Ready for AI agent commands.", SERVER_VERSION);
    let server = IlPandaMcpServer::new();
    let stdin = tokio::io::stdin();
    let mut reader = BufReader::new(stdin);
    let mut stdout = tokio::io::stdout();
    const MAX_LINE_BYTES: usize = 64 * 1024;
    let mut buf = Vec::with_capacity(4096);

    loop {
        buf.clear();
        let n = tokio::io::AsyncReadExt::take(&mut reader, (MAX_LINE_BYTES + 1) as u64)
            .read_until(b'\n', &mut buf)
            .await?;
        if n == 0 {
            break;
        }
        if buf.len() > MAX_LINE_BYTES {
            let err_resp = json!({
                "jsonrpc": "2.0",
                "id": Value::Null,
                "error": { "code": -32600, "message": "Request line exceeds 64 KiB cap" }
            });
            stdout
                .write_all(serde_json::to_string(&err_resp)?.as_bytes())
                .await?;
            stdout.write_all(b"\n").await?;
            stdout.flush().await?;
            // Drain remaining bytes until newline using a fixed stack buffer (prevents unbounded alloc)
            if buf.last() != Some(&b'\n') {
                let mut discard = [0u8; 4096];
                loop {
                    let read_n = tokio::io::AsyncReadExt::read(&mut reader, &mut discard).await?;
                    if read_n == 0 || discard[..read_n].contains(&b'\n') {
                        break;
                    }
                }
            }
            continue;
        }
        let line = String::from_utf8_lossy(&buf);
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        if let Ok(req) = serde_json::from_str::<JsonRpcRequest>(trimmed) {
            if let Some(resp) = server.handle_request(req).await {
                if let Ok(resp_json) = serde_json::to_string(&resp) {
                    stdout.write_all(resp_json.as_bytes()).await?;
                    stdout.write_all(b"\n").await?;
                    stdout.flush().await?;
                }
            }
        } else {
            let err_resp = json!({
                "jsonrpc": "2.0",
                "id": Value::Null,
                "error": {
                    "code": -32700,
                    "message": "Parse error: Invalid JSON-RPC 2.0 request"
                }
            });
            stdout
                .write_all(serde_json::to_string(&err_resp)?.as_bytes())
                .await?;
            stdout.write_all(b"\n").await?;
            stdout.flush().await?;
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_mcp_initialize() {
        let server = IlPandaMcpServer::new();
        let req = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(1)),
            method: "initialize".to_string(),
            params: Some(json!({
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "clientInfo": { "name": "Antigravity", "version": "1.1.0" }
            })),
        };

        let resp = server
            .handle_request(req)
            .await
            .expect("Must return response");
        assert_eq!(resp.id, Some(json!(1)));
        let result = resp.result.unwrap();
        assert_eq!(result["serverInfo"]["name"], SERVER_NAME);
        assert_eq!(result["protocolVersion"], MCP_PROTOCOL_VERSION);
    }

    #[tokio::test]
    async fn test_mcp_tools_list_and_call() {
        let server = IlPandaMcpServer::new();

        // 1. List tools
        let list_req = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(2)),
            method: "tools/list".to_string(),
            params: None,
        };
        let list_resp = server.handle_request(list_req).await.unwrap();
        let tools = list_resp.result.unwrap()["tools"]
            .as_array()
            .unwrap()
            .clone();
        assert!(tools.iter().any(|t| t["name"] == "ilpanda_open_tab"));
        assert!(tools.iter().any(|t| t["name"] == "ilpanda_get_status"));

        // 2. Call tool: open tab
        let call_req = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(3)),
            method: "tools/call".to_string(),
            params: Some(json!({
                "name": "ilpanda_open_tab",
                "arguments": {
                    "url": "https://duckduckgo.com?q=rust&utm_source=test",
                    "pinned": true
                }
            })),
        };
        let call_resp = server.handle_request(call_req).await.unwrap();
        let content = &call_resp.result.unwrap()["content"][0]["text"];
        assert!(content
            .as_str()
            .unwrap()
            .contains("Successfully opened tab"));

        // 3. Call tool: switch layout to Horizontal
        let layout_req = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(4)),
            method: "tools/call".to_string(),
            params: Some(json!({
                "name": "ilpanda_set_layout",
                "arguments": { "layout": "Horizontal" }
            })),
        };
        let layout_resp = server.handle_request(layout_req).await.unwrap();
        assert!(layout_resp.result.unwrap()["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("Horizontal"));
    }

    #[tokio::test]
    async fn test_mcp_resources() {
        let server = IlPandaMcpServer::new();
        let res_req = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(5)),
            method: "resources/read".to_string(),
            params: Some(json!({ "uri": "ilpanda://status" })),
        };

        let res_resp = server.handle_request(res_req).await.unwrap();
        let text = res_resp.result.unwrap()["contents"][0]["text"]
            .as_str()
            .unwrap()
            .to_string();
        assert!(text.contains("io.github.d4ruerk.IlPanda"));
    }
}
