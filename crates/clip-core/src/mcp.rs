use crate::config::AppConfig;
use clip_store::{ClipItem, ClipStore, looks_like_secret};
use serde_json::{Value, json};
use std::io::{self, BufRead, Write};
use std::path::Path;

const MCP_PROTOCOL_VERSION: &str = "2024-11-05";

fn rpc_ok(id: Value, result: Value) -> Option<Value> {
    Some(json!({ "jsonrpc": "2.0", "id": id, "result": result }))
}

fn tool_def(name: &str, description: &str, properties: Value, required: &[&str]) -> Value {
    let mut schema = json!({ "type": "object", "properties": properties });
    if !required.is_empty() { schema["required"] = json!(required); }
    json!({ "name": name, "description": description, "inputSchema": schema })
}

fn text_result(text: String, is_error: bool) -> Value {
    json!({ "content": [{ "type": "text", "text": text }], "isError": is_error })
}

fn ok_text_result(val: &Value) -> Value {
    text_result(serde_json::to_string_pretty(val).unwrap_or_default(), false)
}

fn err_text_result(msg: String) -> Value {
    text_result(msg, true)
}

fn redact_if_sensitive(text: &str, include_sensitive: bool) -> String {
    if clip_store::auth_preview::is_auth_link(text) || (!include_sensitive && looks_like_secret(text)) {
        "[REDACTED_SECRET]".to_string()
    } else {
        text.to_string()
    }
}

/// Handle a single JSON-RPC 2.0 MCP request against a read-only `ClipStore`.
///
/// Security invariants:
/// - ALWAYS blocks encrypted Vault items (`include_vault = false`)
/// - Excludes sensitive secrets by default (`cfg.mcp_include_sensitive`)
/// - Redacts any secret-like text before returning over stdio
pub fn handle_mcp_request(store: &ClipStore, cfg: &AppConfig, req: &Value) -> Option<Value> {
    let method = req.get("method").and_then(Value::as_str).unwrap_or("");
    // JSON-RPC notifications (no `id` or null `id`) receive no response.
    let id = req.get("id").filter(|v| !v.is_null()).cloned()?;
    match method {
        "initialize" => rpc_ok(id, json!({
            "protocolVersion": MCP_PROTOCOL_VERSION,
            "capabilities": { "tools": {} },
            "serverInfo": { "name": "rust-clip-mcp", "version": env!("CARGO_PKG_VERSION") }
        })),
        "ping" => rpc_ok(id, json!({})),
        "tools/list" => {
            let limit_prop = json!({ "type": "integer", "minimum": 1, "maximum": 50, "default": 15 });
            rpc_ok(id, json!({ "tools": [
                tool_def(
                    "search_clipboard",
                    "Read-only search of local RustClip clipboard history (supports app:, type:, pinned:, tag:, Chinese/English text). Encrypted vault and sensitive secrets are automatically excluded.",
                    json!({
                        "query": { "type": "string", "description": "Search query (supports app:chrome, type:image, type:file, pinned:true, keywords)" },
                        "limit": limit_prop.clone()
                    }),
                    &["query"],
                ),
                tool_def("recent_clipboard", "List recent non-sensitive clipboard items.", json!({ "limit": limit_prop }), &[]),
                tool_def(
                    "get_clipboard_item",
                    "Retrieve full text/file details of a specific non-vault clipboard item by ID.",
                    json!({ "id": { "type": "integer", "description": "Clipboard item ID" } }),
                    &["id"],
                ),
                tool_def("clipboard_stats", "Get storage, deduplication, and item count statistics for RustClip.", json!({}), &[]),
            ]}))
        }
        "tools/call" => {
            let params = req.get("params").unwrap_or(&Value::Null);
            let name = params.get("name").and_then(Value::as_str).unwrap_or("");
            let args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
            rpc_ok(id, dispatch_tool(store, cfg, name, &args))
        }
        _ => Some(json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": { "code": -32601, "message": format!("Method not found: {method}") }
        })),
    }
}

fn dispatch_tool(store: &ClipStore, cfg: &AppConfig, name: &str, args: &Value) -> Value {
    let inc = cfg.mcp_include_sensitive;
    match name {
        "search_clipboard" | "recent_clipboard" => {
            let (query, err_label) = if name == "search_clipboard" {
                (args.get("query").and_then(Value::as_str).unwrap_or(""), "search failed")
            } else {
                ("", "recent query failed")
            };
            let limit = args.get("limit").and_then(Value::as_u64).unwrap_or(15).clamp(1, 50) as usize;
            match store.search(query, limit, false, inc) {
                Ok(items) => {
                    let payload: Vec<Value> = items.iter().map(|it| sanitize_item_summary(it, inc)).collect();
                    ok_text_result(&json!({ "count": payload.len(), "items": payload }))
                }
                Err(e) => err_text_result(format!("{err_label}: {e}")),
            }
        }
        "get_clipboard_item" => {
            let Some(item_id) = args.get("id").and_then(Value::as_i64) else {
                return err_text_result("missing integer 'id'".into());
            };
            match store.get_item(item_id) {
                Ok(item) if item.is_encrypted
                    || clip_store::auth_preview::is_auth_link(&item.preview_text)
                    || (item.is_sensitive && !inc) => err_text_result(
                        "Access denied: item belongs to encrypted vault or sensitive category.".into(),
                    ),
                Ok(item) => {
                    let full_text = item.formats.iter()
                        .find(|f| f.format_kind == "text")
                        .and_then(|f| store.load_payload_bytes(&item, f).ok())
                        .map(|b| String::from_utf8_lossy(&b).into_owned())
                        .unwrap_or_else(|| item.preview_text.clone());
                    ok_text_result(&json!({
                        "id": item.id, "kind": item.kind, "source_app": item.source_app,
                        "window_title": item.window_title, "pinned": item.pinned, "tags": item.tags,
                        "text": redact_if_sensitive(&full_text, inc),
                        "files": store.original_paths(&item).unwrap_or_default(),
                        "created_at": item.created_at, "last_used_at": item.last_used_at,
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
    json!({
        "id": item.id, "kind": item.kind,
        "preview": redact_if_sensitive(&item.preview_text, include_sensitive),
        "source_app": item.source_app, "pinned": item.pinned, "tags": item.tags,
        "last_used_at": item.last_used_at,
    })
}

/// Run the read-only MCP stdio loop (spawned on-demand via `rust-clip mcp`).
pub fn run_mcp_stdio(data_dir: &Path, force_enable: bool) -> io::Result<()> {
    let cfg = AppConfig::load_or_default(data_dir);
    if !cfg.mcp_enabled && !force_enable {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "RustClip MCP Server is disabled by default. Enable `mcp_enabled: true` in config.json or pass `--allow-mcp`.",
        ));
    }
    // Open store read-only (falls back to normal open if DB doesn't exist yet).
    let store = ClipStore::open_readonly(data_dir)
        .or_else(|_| ClipStore::open(data_dir, None))
        .map_err(|e| io::Error::other(format!("store open failed: {e}")))?;

    let mut stdout = io::stdout().lock();
    for line in io::stdin().lock().lines() {
        let trimmed = line?.trim().to_string();
        let Ok(req) = serde_json::from_str::<Value>(&trimmed) else { continue; };
        if let Some(resp) = handle_mcp_request(&store, &cfg, &req) {
            writeln!(stdout, "{}", serde_json::to_string(&resp)?)?;
            stdout.flush()?;
        }
    }
    Ok(())
}
