use crate::config::AppConfig;
use clip_store::{ClipItem, ClipStore, looks_like_secret};
use serde_json::{Value, json};
use std::io::{self, BufRead, Write};
use std::path::Path;

const MCP_PROTOCOL_VERSION: &str = "2024-11-05";

/// Handle a single JSON-RPC 2.0 MCP request against a read-only `ClipStore`.
///
/// Security invariants:
/// - ALWAYS blocks encrypted Vault items (`include_vault = false`)
/// - Excludes sensitive secrets by default (`cfg.mcp_include_sensitive`)
/// - Redacts any secret-like text before returning over stdio
pub fn handle_mcp_request(store: &ClipStore, cfg: &AppConfig, req: &Value) -> Option<Value> {
    let method = req.get("method").and_then(|m| m.as_str()).unwrap_or("");
    let id = req.get("id").cloned();

    // JSON-RPC notifications (no `id`) receive no response.
    let id = match id {
        Some(v) if !v.is_null() => v,
        _ => return None,
    };

    match method {
        "initialize" => Some(json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {
                    "tools": {}
                },
                "serverInfo": {
                    "name": "rust-clip-mcp",
                    "version": env!("CARGO_PKG_VERSION")
                }
            }
        })),
        "ping" => Some(json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {}
        })),
        "tools/list" => Some(json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "tools": [
                    {
                        "name": "search_clipboard",
                        "description": "Read-only search of local RustClip clipboard history (supports app:, type:, pinned:, tag:, Chinese/English text). Encrypted vault and sensitive secrets are automatically excluded.",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "query": { "type": "string", "description": "Search query (supports app:chrome, type:image, type:file, pinned:true, keywords)" },
                                "limit": { "type": "integer", "minimum": 1, "maximum": 50, "default": 15 }
                            },
                            "required": ["query"]
                        }
                    },
                    {
                        "name": "recent_clipboard",
                        "description": "List recent non-sensitive clipboard items.",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "limit": { "type": "integer", "minimum": 1, "maximum": 50, "default": 15 }
                            }
                        }
                    },
                    {
                        "name": "get_clipboard_item",
                        "description": "Retrieve full text/file details of a specific non-vault clipboard item by ID.",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "id": { "type": "integer", "description": "Clipboard item ID" }
                            },
                            "required": ["id"]
                        }
                    },
                    {
                        "name": "clipboard_stats",
                        "description": "Get storage, deduplication, and item count statistics for RustClip.",
                        "inputSchema": {
                            "type": "object",
                            "properties": {}
                        }
                    }
                ]
            }
        })),
        "tools/call" => {
            let params = req.get("params").cloned().unwrap_or(Value::Null);
            let name = params.get("name").and_then(|v| v.as_str()).unwrap_or("");
            let args = params.get("arguments").cloned().unwrap_or(json!({}));
            let tool_result = dispatch_tool(store, cfg, name, &args);
            Some(json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": tool_result
            }))
        }
        _ => Some(json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": {
                "code": -32601,
                "message": format!("Method not found: {method}")
            }
        })),
    }
}

fn dispatch_tool(store: &ClipStore, cfg: &AppConfig, name: &str, args: &Value) -> Value {
    let include_sensitive = cfg.mcp_include_sensitive;

    match name {
        "search_clipboard" => {
            let query = args.get("query").and_then(|v| v.as_str()).unwrap_or("");
            let limit = args
                .get("limit")
                .and_then(|v| v.as_u64())
                .unwrap_or(15)
                .clamp(1, 50) as usize;
            match store.search(query, limit, false, include_sensitive) {
                Ok(items) => {
                    let payload: Vec<Value> = items
                        .iter()
                        .map(|it| sanitize_item_summary(it, include_sensitive))
                        .collect();
                    ok_text_result(&json!({ "count": payload.len(), "items": payload }))
                }
                Err(e) => err_text_result(format!("search failed: {e}")),
            }
        }
        "recent_clipboard" => {
            let limit = args
                .get("limit")
                .and_then(|v| v.as_u64())
                .unwrap_or(15)
                .clamp(1, 50) as usize;
            match store.search("", limit, false, include_sensitive) {
                Ok(items) => {
                    let payload: Vec<Value> = items
                        .iter()
                        .map(|it| sanitize_item_summary(it, include_sensitive))
                        .collect();
                    ok_text_result(&json!({ "count": payload.len(), "items": payload }))
                }
                Err(e) => err_text_result(format!("recent query failed: {e}")),
            }
        }
        "get_clipboard_item" => {
            let Some(item_id) = args.get("id").and_then(|v| v.as_i64()) else {
                return err_text_result("missing integer 'id'".into());
            };
            match store.get_item(item_id) {
                Ok(item) => {
                    if item.is_encrypted
                        || clip_store::auth_preview::is_auth_link(&item.preview_text)
                        || (item.is_sensitive && !include_sensitive)
                    {
                        return err_text_result(
                            "Access denied: item belongs to encrypted vault or sensitive category."
                                .into(),
                        );
                    }
                    let full_text = item
                        .formats
                        .iter()
                        .find(|f| f.format_kind == "text")
                        .and_then(|f| store.load_payload_bytes(&item, f).ok())
                        .map(|b| String::from_utf8_lossy(&b).into_owned())
                        .unwrap_or_else(|| item.preview_text.clone());

                    let safe_text = if clip_store::auth_preview::is_auth_link(&full_text)
                        || (!include_sensitive && looks_like_secret(&full_text))
                    {
                        "[REDACTED_SECRET]".to_string()
                    } else {
                        full_text
                    };

                    ok_text_result(&json!({
                        "id": item.id,
                        "kind": item.kind,
                        "source_app": item.source_app,
                        "window_title": item.window_title,
                        "pinned": item.pinned,
                        "tags": item.tags,
                        "text": safe_text,
                        "files": store.original_paths(&item).unwrap_or_default(),
                        "created_at": item.created_at,
                        "last_used_at": item.last_used_at,
                    }))
                }
                Err(e) => err_text_result(format!("item fetch failed: {e}")),
            }
        }
        "clipboard_stats" => match store.stats() {
            Ok(st) => ok_text_result(&json!(st)),
            Err(e) => err_text_result(format!("stats failed: {e}")),
        },
        _ => err_text_result(format!("unknown tool: {name}")),
    }
}

fn sanitize_item_summary(item: &ClipItem, include_sensitive: bool) -> Value {
    let preview = if clip_store::auth_preview::is_auth_link(&item.preview_text)
        || (!include_sensitive && looks_like_secret(&item.preview_text))
    {
        "[REDACTED_SECRET]".to_string()
    } else {
        item.preview_text.clone()
    };
    json!({
        "id": item.id,
        "kind": item.kind,
        "preview": preview,
        "source_app": item.source_app,
        "pinned": item.pinned,
        "tags": item.tags,
        "last_used_at": item.last_used_at,
    })
}

fn ok_text_result(val: &Value) -> Value {
    json!({
        "content": [{
            "type": "text",
            "text": serde_json::to_string_pretty(val).unwrap_or_default()
        }],
        "isError": false
    })
}

fn err_text_result(msg: String) -> Value {
    json!({
        "content": [{
            "type": "text",
            "text": msg
        }],
        "isError": true
    })
}

/// Run the read-only MCP stdio loop (spawned on-demand via `rust-clip mcp`).
pub fn run_mcp_stdio(data_dir: &Path, force_enable: bool) -> std::io::Result<()> {
    let cfg = AppConfig::load_or_default(data_dir);
    if !cfg.mcp_enabled && !force_enable {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "RustClip MCP Server is disabled by default. Enable `mcp_enabled: true` in config.json or pass `--allow-mcp`.",
        ));
    }

    // Open store read-only (falls back to normal open if DB doesn't exist yet).
    let store = match ClipStore::open_readonly(data_dir) {
        Ok(s) => s,
        Err(_) => ClipStore::open(data_dir, None)
            .map_err(|e| io::Error::other(format!("store open failed: {e}")))?,
    };

    let stdin = io::stdin();
    let mut stdout = io::stdout().lock();
    for line in stdin.lock().lines() {
        let line = line?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(req) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };
        if let Some(resp) = handle_mcp_request(&store, &cfg, &req) {
            let encoded = serde_json::to_string(&resp)?;
            writeln!(stdout, "{encoded}")?;
            stdout.flush()?;
        }
    }
    Ok(())
}
