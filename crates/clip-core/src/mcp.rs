use crate::accounts::AccountsVault;
use crate::config::AppConfig;
use crate::engine::CoreEngine;
use crate::ipc::{CONTROL_PIPE_NAME, IpcCommand, try_send_command_sync};
use crate::quota_plugins::{
    QuotaAccountCard, QuotaDashboard, format_beijing_time_ms, load_quota_dashboard,
    refresh_quota_plugins,
};
use clip_store::{ClipItem, ClipStore, looks_like_secret};
use serde_json::{Value, json};
use std::collections::HashSet;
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
/// - Quota & account-switch tools NEVER return passwords, tokens, 2FA secrets, or OTP links
pub fn handle_mcp_request(store: &ClipStore, cfg: &AppConfig, req: &Value) -> Option<Value> {
    let fallback_dir = AppConfig::default_data_dir();
    handle_mcp_request_with_options(store, cfg, &fallback_dir, false, req)
}

/// Handle a single JSON-RPC 2.0 MCP request with explicit data dir & switch permission.
pub fn handle_mcp_request_with_options(
    store: &ClipStore,
    cfg: &AppConfig,
    data_dir: &Path,
    allow_switch: bool,
    req: &Value,
) -> Option<Value> {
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
                tool_def(
                    "list_quota_accounts",
                    "List Codex / Antigravity multi-account quota panels from RustClip (remaining 5h/1w percentages, reset times, recommended account, and boolean can_auto_switch). Never exposes passwords, tokens, or 2FA codes.",
                    json!({
                        "provider": { "type": "string", "description": "Optional filter: 'codex' or 'antigravity'" },
                        "available_only": { "type": "boolean", "description": "Only include accounts with remaining 5h & 1w quota", "default": false },
                        "include_limited": { "type": "boolean", "description": "Also include weekly-locked / limited accounts", "default": false }
                    }),
                    &[],
                ),
                tool_def(
                    "refresh_quota",
                    "Refresh live quota telemetry plugins in RustClip and return the sanitized dashboard (zero secrets).",
                    json!({}),
                    &[],
                ),
                tool_def(
                    "get_switch_status",
                    "Query the running RustClip daemon for the current Codex auto-switch login stage/progress (zero secrets).",
                    json!({}),
                    &[],
                ),
                tool_def(
                    "switch_codex_account",
                    "Trigger RustClip's native anti-bot-safe Codex Desktop auto-switch login inside the running daemon using the encrypted vault in-memory (credentials never leave RustClip). Requires `mcp_allow_account_switch: true` or `--allow-switch`.",
                    json!({
                        "account": { "type": "string", "description": "Account display name or 'recommended' (default: recommended available account)" },
                        "browser_mode": { "type": "string", "enum": ["chrome_profile", "chrome", "edge"], "description": "Optional browser mode override" },
                        "auto_submit": { "type": "boolean", "description": "Auto-submit login steps (default true)", "default": true },
                        "window_corner": { "type": "string", "enum": ["top_right", "top_left", "off"], "description": "Compact corner placement for the dedicated login browser window (default top_right)" }
                    }),
                    &[],
                ),
                tool_def(
                    "cancel_codex_switch",
                    "Cancel an active Codex auto-switch login inside the running RustClip daemon. Requires `mcp_allow_account_switch: true` or `--allow-switch`.",
                    json!({}),
                    &[],
                ),
            ]}))
        }
        "tools/call" => {
            let params = req.get("params").unwrap_or(&Value::Null);
            let name = params.get("name").and_then(Value::as_str).unwrap_or("");
            let args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
            rpc_ok(id, dispatch_tool(store, cfg, data_dir, allow_switch, name, &args))
        }
        _ => Some(json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": { "code": -32601, "message": format!("Method not found: {method}") }
        })),
    }
}

fn codex_switch_capable_names(data_dir: &Path, cards: &[&QuotaAccountCard]) -> HashSet<String> {
    let mut out = HashSet::new();
    let Ok(mut vault) = AccountsVault::new(&AccountsVault::open_dir(data_dir)) else {
        return out;
    };
    if vault.auto_open().is_err() {
        return out;
    }
    for card in cards {
        if CoreEngine::find_codex_entry_matches(&vault.items, card)
            .is_some_and(|i| !vault.items[i].password.is_empty())
        {
            out.insert(card.display_name.to_ascii_lowercase());
        }
    }
    out
}

fn serialize_quota_dashboard_sanitized(
    data_dir: &Path,
    dash: &QuotaDashboard,
    provider_filter: Option<&str>,
    available_only: bool,
    include_limited: bool,
) -> Value {
    let pf = provider_filter.map(|s| s.trim().to_ascii_lowercase()).filter(|s| !s.is_empty());
    let panels: Vec<Value> = dash
        .panels
        .iter()
        .filter(|p| {
            pf.as_deref().is_none_or(|f| {
                p.plugin_id.eq_ignore_ascii_case(f) || p.provider.eq_ignore_ascii_case(f)
            })
        })
        .map(|p| {
            let is_codex = p.plugin_id == "codex" || p.provider.eq_ignore_ascii_case("Codex");
            let all_refs: Vec<&QuotaAccountCard> = p
                .active_accounts
                .iter()
                .chain(p.limited_accounts.iter())
                .collect();
            let switchable = if is_codex {
                codex_switch_capable_names(data_dir, &all_refs)
            } else {
                HashSet::new()
            };
            let map_card = |a: &QuotaAccountCard, is_limited: bool| -> Value {
                let h5_pct = a.win_5h.as_ref().map(|w| w.remaining_pct.round());
                let w1_pct = a.win_1w.as_ref().map(|w| w.remaining_pct.round());
                let h5_reset_ms = a.win_5h.as_ref().map(|w| w.reset_at_ms).filter(|&t| t > 0);
                let w1_reset_ms = a.win_1w.as_ref().map(|w| w.reset_at_ms).filter(|&t| t > 0);
                json!({
                    "name": a.display_name,
                    "is_current": a.is_current,
                    "is_online": a.is_online,
                    "is_limited": is_limited,
                    "plan": a.plan,
                    "status": a.status,
                    "h5_pct": h5_pct,
                    "h5_reset": h5_reset_ms.map(|t| format_beijing_time_ms(t, false)),
                    "h5_reset_ms": h5_reset_ms,
                    "w1_pct": w1_pct,
                    "w1_reset": w1_reset_ms.map(|t| format_beijing_time_ms(t, false)),
                    "w1_reset_ms": w1_reset_ms,
                    "note": a.status_note,
                    "can_auto_switch": is_codex && switchable.contains(&a.display_name.to_ascii_lowercase()),
                })
            };
            let is_avail = |a: &QuotaAccountCard| -> bool {
                a.win_5h.as_ref().is_some_and(|w| w.remaining_pct > 0.5)
                    && a.win_1w.as_ref().is_none_or(|w| w.remaining_pct > 0.5)
            };
            let active: Vec<Value> = p
                .active_accounts
                .iter()
                .filter(|a| !available_only || is_avail(a))
                .map(|a| map_card(a, false))
                .collect();
            let limited: Vec<Value> = if include_limited && !available_only {
                p.limited_accounts.iter().map(|a| map_card(a, true)).collect()
            } else {
                Vec::new()
            };
            json!({
                "plugin_id": p.plugin_id,
                "provider": p.provider,
                "available": p.available_count,
                "total": p.total_count,
                "recommended": p.recommended,
                "earliest_unlock": p.earliest_unlock_ms.filter(|&t| t > 0).map(|t| format_beijing_time_ms(t, false)),
                "last_synced_ms": p.last_synced_ms,
                "last_error": p.last_error,
                "active": active,
                "limited": limited,
            })
        })
        .collect();
    json!({
        "total_available": dash.total_available,
        "total_accounts": dash.total_accounts,
        "panels": panels,
    })
}

fn dispatch_tool(
    store: &ClipStore,
    cfg: &AppConfig,
    data_dir: &Path,
    allow_switch: bool,
    name: &str,
    args: &Value,
) -> Value {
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
        "list_quota_accounts" => {
            let qdir = AccountsVault::quota_dir(data_dir);
            let dash = load_quota_dashboard(&qdir);
            let provider = args.get("provider").and_then(Value::as_str);
            let available_only = args.get("available_only").and_then(Value::as_bool).unwrap_or(false);
            let include_limited = args.get("include_limited").and_then(Value::as_bool).unwrap_or(false);
            ok_text_result(&serialize_quota_dashboard_sanitized(
                data_dir,
                &dash,
                provider,
                available_only,
                include_limited,
            ))
        }
        "refresh_quota" => {
            let qdir = AccountsVault::quota_dir(data_dir);
            let dash = refresh_quota_plugins(&qdir);
            ok_text_result(&serialize_quota_dashboard_sanitized(data_dir, &dash, None, false, false))
        }
        "get_switch_status" => match try_send_command_sync(&IpcCommand::AutoLoginStatus) {
            Some(resp) if resp.ok => ok_text_result(&resp.data.unwrap_or_else(|| json!({}))),
            Some(resp) => err_text_result(resp.message),
            None => err_text_result(format!("RustClip 后台进程未运行（无法连接 {CONTROL_PIPE_NAME}）")),
        },
        "switch_codex_account" => {
            if !cfg.mcp_allow_account_switch && !allow_switch {
                return err_text_result(
                    "Account switching over MCP is disabled by default. Enable `mcp_allow_account_switch: true` in config.json or pass `--allow-switch`.".into(),
                );
            }
            let cmd = IpcCommand::StartCodexSwitch {
                account: args.get("account").and_then(Value::as_str).map(str::to_string),
                browser_mode: args.get("browser_mode").and_then(Value::as_str).map(str::to_string),
                auto_submit: args.get("auto_submit").and_then(Value::as_bool),
                window_corner: args.get("window_corner").and_then(Value::as_str).map(str::to_string),
            };
            match try_send_command_sync(&cmd) {
                Some(resp) if resp.ok => ok_text_result(&resp.data.unwrap_or_else(|| json!({ "ok": true }))),
                Some(resp) => err_text_result(resp.message),
                None => err_text_result(format!("RustClip 后台进程未运行或响应超时（无法连接 {CONTROL_PIPE_NAME}）")),
            }
        }
        "cancel_codex_switch" => {
            if !cfg.mcp_allow_account_switch && !allow_switch {
                return err_text_result(
                    "Account switching over MCP is disabled by default. Enable `mcp_allow_account_switch: true` in config.json or pass `--allow-switch`.".into(),
                );
            }
            match try_send_command_sync(&IpcCommand::CancelCodexSwitch) {
                Some(resp) if resp.ok => ok_text_result(&resp.data.unwrap_or_else(|| json!({ "ok": true }))),
                Some(resp) => err_text_result(resp.message),
                None => err_text_result(format!("RustClip 后台进程未运行（无法连接 {CONTROL_PIPE_NAME}）")),
            }
        }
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

/// Run the MCP stdio loop (spawned on-demand via `rust-clip mcp [--allow-mcp] [--allow-switch]`).
pub fn run_mcp_stdio(data_dir: &Path, force_enable: bool) -> io::Result<()> {
    run_mcp_stdio_with_options(data_dir, force_enable, false)
}

/// Run the MCP stdio loop with explicit permission flag for guarded account switching.
pub fn run_mcp_stdio_with_options(
    data_dir: &Path,
    force_enable: bool,
    allow_switch: bool,
) -> io::Result<()> {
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
        if let Some(resp) = handle_mcp_request_with_options(&store, &cfg, data_dir, allow_switch, &req) {
            writeln!(stdout, "{}", serde_json::to_string(&resp)?)?;
            stdout.flush()?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mcp_lists_quota_tools_and_guards_account_switch() {
        let dir = tempfile::tempdir().unwrap();
        let store = ClipStore::open(dir.path(), None).unwrap();
        let cfg = AppConfig::default();

        let list = handle_mcp_request_with_options(
            &store,
            &cfg,
            dir.path(),
            false,
            &json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}),
        )
        .unwrap();
        let names: Vec<&str> = list["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|t| t["name"].as_str())
            .collect();
        for expected in [
            "search_clipboard",
            "recent_clipboard",
            "get_clipboard_item",
            "clipboard_stats",
            "list_quota_accounts",
            "refresh_quota",
            "get_switch_status",
            "switch_codex_account",
            "cancel_codex_switch",
        ] {
            assert!(names.contains(&expected), "missing tool {expected}");
        }

        let denied = handle_mcp_request_with_options(
            &store,
            &cfg,
            dir.path(),
            false,
            &json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"switch_codex_account","arguments":{}}}),
        )
        .unwrap();
        assert_eq!(denied["result"]["isError"], true);
        let msg = denied["result"]["content"][0]["text"].as_str().unwrap();
        assert!(msg.contains("disabled by default"));

        let quota = handle_mcp_request_with_options(
            &store,
            &cfg,
            dir.path(),
            false,
            &json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"list_quota_accounts","arguments":{"provider":"codex"}}}),
        )
        .unwrap();
        assert_eq!(quota["result"]["isError"], false);
        let raw = quota["result"]["content"][0]["text"].as_str().unwrap();
        for forbidden in ["\"password\"", "\"totp\"", "\"second\"", "\"extra_link\"", "\"email\""] {
            assert!(!raw.contains(forbidden), "unexpected key {forbidden} in {raw}");
        }
    }
}
