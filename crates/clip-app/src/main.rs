#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
//! RustClip — Native Rust + GPUI Windows Clipboard Manager & Win+V Replacement.

use clip_core::{
    AccountsVault, AppConfig, ApplyUpdateOptions, CoreEngine, ImportLayout, IpcCommand,
    UpdateInstallMethod, apply_cloud_update, check_for_updates, cleanup_stale_old_binary,
    compute_totp_now, install_quota_plugin, load_quota_dashboard, merge_accounts,
    parse_import_detailed, reclassify_accounts, refresh_quota_plugins, run_mcp_stdio_with_options,
    set_quota_plugin_enabled, spawn_relaunch_after_update, try_send_command_sync,
    uninstall_quota_plugin,
};
use clip_ui_gpui::run_gpui_app;
use clip_win32::policy::{
    query_system_policy_status, set_autostart, set_user_windows_clipboard_history,
};
use clip_win32::tray::{SystemTray, TrayCheckState};
use std::path::{Path, PathBuf};
use std::sync::{Arc, atomic::AtomicBool};
use std::time::Duration;
use tracing_subscriber::EnvFilter;

fn die(msg: impl std::fmt::Display) -> ! { eprintln!("{msg}"); std::process::exit(1); }
fn ok<T, E: std::fmt::Display>(r: Result<T, E>, ctx: &str) -> T { r.unwrap_or_else(|e| die(format!("{ctx}: {e}"))) }
macro_rules! print_json { ($v:expr) => { println!("{}", serde_json::to_string_pretty($v).unwrap_or_default()); }; }
fn flag_val<'a>(args: &'a [String], flag: &str) -> Option<&'a str> { args.windows(2).find(|w| w[0] == flag).map(|w| w[1].as_str()) }

fn wait_pipe_gone(tries: u32) {
    for _ in 0..tries {
        if try_send_command_sync(&IpcCommand::Ping).is_none() { break; }
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn dispatch_cli(data_dir: &Path, pos: &[String]) -> bool {
    let Some(cmd) = pos.first().map(String::as_str) else { return false; };
    if cmd == "mcp" {
        ok(
            run_mcp_stdio_with_options(
                data_dir,
                pos.iter().any(|a| a == "--allow-mcp"),
                pos.iter().any(|a| a == "--allow-switch"),
            ),
            "rust-clip mcp error",
        );
        return true;
    }
    let ipc = match cmd {
        "show" => Some(IpcCommand::ShowPopup),
        "hide" => Some(IpcCommand::HidePopup),
        "toggle" => Some(IpcCommand::TogglePopup),
        "status" => Some(IpcCommand::Status),
        "stack-pop" => Some(IpcCommand::PasteStackPop),
        "quit" => Some(IpcCommand::Quit),
        _ => None,
    };
    if let Some(c) = ipc {
        clip_win32::dwm::attach_parent_console();
        let resp = try_send_command_sync(&c).unwrap_or_else(|| die("RustClip 后台进程未运行（无法连接命名管道）。"));
        println!("{}", serde_json::to_string_pretty(&resp).unwrap_or(resp.message));
        if !resp.ok { std::process::exit(1); }
        return true;
    }
    match cmd {
        "policy" => { clip_win32::dwm::attach_parent_console(); run_policy_cli(pos.get(1).map_or("status", String::as_str)); true }
        "accounts" => { clip_win32::dwm::attach_parent_console(); run_accounts_cli(data_dir, &pos[1..]); true }
        "quota" => { clip_win32::dwm::attach_parent_console(); run_quota_cli(data_dir, &pos[1..]); true }
        "update" => { clip_win32::dwm::attach_parent_console(); run_update_cli(data_dir, &pos[1..]); true }
        "--help" | "-h" | "help" => { clip_win32::dwm::attach_parent_console(); print_help(); true }
        _ => false,
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (mut data_dir, mut wait_pid, mut pos, mut i) = (AppConfig::default_data_dir(), None, Vec::new(), 0);
    while i < args.len() {
        match args[i].as_str() {
            "--data-dir" if i + 1 < args.len() => { data_dir = PathBuf::from(&args[i + 1]); i += 2; }
            "--wait-pid" if i + 1 < args.len() => { wait_pid = args[i + 1].parse::<u32>().ok(); i += 2; }
            _ => { pos.push(args[i].clone()); i += 1; }
        }
    }
    if dispatch_cli(&data_dir, &pos) { return; }

    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")))
        .with_target(false)
        .init();

    let start_min = pos.iter().any(|a| a == "--minimized");
    let start_vis = pos.iter().any(|a| a == "--show") || !start_min;
    if let Some(old_pid) = wait_pid {
        tracing::info!(old_pid, "waiting for previous RustClip instance to finish exiting");
        wait_pipe_gone(50);
    }
    if cleanup_stale_old_binary() { tracing::info!("cleaned up stale previous binary (.old)"); }
    if try_send_command_sync(&IpcCommand::Ping).is_some_and(|r| r.ok) {
        if !start_min { let _ = try_send_command_sync(&IpcCommand::ShowPopup); }
        tracing::info!("existing RustClip instance detected; forwarded ShowPopup and exiting");
        return;
    }

    let engine = CoreEngine::open(&data_dir).unwrap_or_else(|e| {
        tracing::error!(error = %e, "failed to initialize CoreEngine");
        std::process::exit(1);
    });
    let services = engine.start_live_services()
        .map_err(|e| tracing::error!(error = %e, "failed to start live Win32 hooks/clipboard monitor"))
        .ok().map(Arc::new);
    let (cfg, pol) = (engine.config(), query_system_policy_status());
    let tray = SystemTray::start(Arc::new(TrayCheckState {
        win_v_takeover: AtomicBool::new(cfg.intercept_win_v),
        capture_paused: AtomicBool::new(cfg.capture_paused),
        stealth_paste: AtomicBool::new(cfg.stealth_paste),
        autostart: AtomicBool::new(pol.autostart_enabled),
        windows_history_disabled: AtomicBool::new(pol.hkcu_enable_clipboard_history == Some(0)),
    }))
    .map_err(|e| tracing::warn!(error = %e, "system tray failed to start; continuing without tray"))
    .ok().map(Arc::new);

    tracing::info!(data_dir = %data_dir.display(), win_v_takeover = cfg.intercept_win_v, "RustClip resident engine ready");
    run_gpui_app(engine, services, tray, start_vis);
}

fn run_policy_cli(sub: &str) {
    let (res, msg) = match sub {
        "status" => { print_json!(&query_system_policy_status()); return; },
        "disable-win" => (set_user_windows_clipboard_history(false), "已通过 HKCU 注册表关闭 Windows 原生剪贴板历史收集（未终止 cbdhsvc）。"),
        "restore-win" => (set_user_windows_clipboard_history(true), "已无损还原 Windows 原生剪贴板历史收集。"),
        "autostart-on" => (set_autostart(true, None), "已开启开机自启。"),
        "autostart-off" => (set_autostart(false, None), "已关闭开机自启。"),
        _ => die(format!("未知 policy 子命令：{sub}（可用：status | disable-win | restore-win | autostart-on | autostart-off）")),
    };
    ok(res, "操作失败");
    println!("{msg}");
}

fn run_accounts_cli(data_dir: &Path, args: &[String]) {
    let sub = args.first().map_or("list", String::as_str);
    let mut vault = ok(AccountsVault::new(&AccountsVault::open_dir(data_dir)), "初始化账号库失败");
    ok(vault.auto_open(), "自动打开账号库失败");
    match sub {
        "list" => {
            let items: Vec<_> = vault.items.iter().map(|e| serde_json::json!({
                "site": e.site, "category": e.effective_category(), "user": e.user, "provider": e.provider,
                "has_2fa": !e.second.is_empty(),
                "totp_valid": !e.second.is_empty() && compute_totp_now(&e.second).is_some(),
                "has_extra_link": !e.extra_link.is_empty(), "extra_link_masked": e.masked_extra_link(),
            })).collect();
            print_json!(&serde_json::json!({ "total": items.len(), "items": items }));
        }
        "import-stdin" => {
            use std::io::Read;
            let mut raw = String::new();
            ok(std::io::stdin().read_to_string(&mut raw), "读取 stdin 失败");
            let rep = ok(parse_import_detailed(&raw, None, flag_val(args, "--site").unwrap_or(""), false, ImportLayout::Auto), "解析导入失败");
            let parsed = rep.entries.len();
            let (merged, added) = merge_accounts(&vault.items, rep.entries);
            let total = merged.len();
            ok(vault.save(merged), "加密保存失败");
            print_json!(&serde_json::json!({
                "ok": true, "parsed": parsed, "added": added,
                "skipped_duplicates": parsed.saturating_sub(added), "total": total, "categories": rep.category_counts,
            }));
        }
        "reclassify" => {
            let mut next = vault.items.clone();
            let updated = reclassify_accounts(&mut next, true);
            if updated > 0 { ok(vault.save(next), "保存分类失败"); }
            println!("{{\"ok\":true,\"updated\":{updated}}}");
        }
        _ => die(format!("未知 accounts 子命令：{sub}（可用：list | import-stdin [--site NAME] | reclassify）")),
    }
}

fn run_quota_cli(data_dir: &Path, args: &[String]) {
    let (sub, id) = (args.first().map_or("list", String::as_str), args.get(1).map_or("", String::as_str));
    let qdir = AccountsVault::quota_dir(data_dir);
    match sub {
        "list" | "status" => print_quota_dashboard_json(&load_quota_dashboard(&qdir)),
        "install" => { let m = ok(install_quota_plugin(&qdir, id), "安装插件失败"); println!("{{\"ok\":true,\"installed\":\"{}\",\"name\":\"{}\"}}", m.id, m.name); }
        "uninstall" => { ok(uninstall_quota_plugin(&qdir, id, args.iter().any(|a| a == "--purge")), "卸载插件失败"); println!("{{\"ok\":true,\"uninstalled\":\"{id}\"}}"); }
        "enable" | "disable" => { let en = sub == "enable"; ok(set_quota_plugin_enabled(&qdir, id, en), "切换插件失败"); println!("{{\"ok\":true,\"id\":\"{id}\",\"enabled\":{en}}}"); }
        "refresh" => print_quota_dashboard_json(&refresh_quota_plugins(&qdir)),
        "reset" => run_quota_reset_cli(&qdir, &args[1..]),
        _ => die(format!("未知 quota 子命令：{sub}（可用：list | install <id> | uninstall <id> | enable <id> | disable <id> | refresh | reset [codex|antigravity] [--force] [--propagate] [--cancel] [--revert] [--id <id>]）")),
    }
}

fn run_quota_reset_cli(qdir: &Path, args: &[String]) {
    let provider = args.iter().find(|a| !a.starts_with("--") && flag_val(args, "--id") != Some(a.as_str())).map_or("codex", String::as_str);
    let has = |f: &str| args.iter().any(|a| a == f);
    let rid = flag_val(args, "--id");
    if has("--cancel") {
        let id = rid.unwrap_or_else(|| die("取消定时扩散需要 --id <公告 ID>"));
        println!("{}", serde_json::json!({ "ok": true, "cancelled": ok(clip_core::cancel_scheduled_reset(qdir, provider, id), "取消定时扩散失败") }));
    } else if has("--propagate") {
        let (applied, report) = ok(clip_core::propagate_provider_reset(qdir, provider, rid), "Reset 扩散失败");
        print_json!(&serde_json::json!({ "ok": true, "applied_count": applied, "report": report }));
    } else if has("--revert") {
        let (reverted, report) = ok(clip_core::revert_provider_reset(qdir, provider, rid), "撤销 Reset 扩散失败");
        print_json!(&serde_json::json!({ "ok": true, "reverted_count": reverted, "report": report }));
    } else {
        let rep = clip_core::research_provider_reset(qdir, provider, has("--force"), rid);
        print_json!(&rep);
        if !rep.ok { std::process::exit(1); }
    }
}

fn print_quota_dashboard_json(dash: &clip_core::QuotaDashboard) {
    let plugins: Vec<_> = dash.plugins.iter().map(|p| serde_json::json!({
        "id": p.id, "name": p.name, "provider": p.provider, "installed": p.installed,
        "enabled": p.enabled, "available": p.available_count, "total": p.account_count, "last_error": p.last_error,
    })).collect();
    let panels: Vec<_> = dash.panels.iter().map(|p| serde_json::json!({
        "plugin_id": p.plugin_id, "provider": p.provider,
        "available": p.available_count, "total": p.total_count, "recommended": p.recommended,
        "active_count": p.active_accounts.len(), "limited_count": p.limited_accounts.len(),
        "active": p.active_accounts.iter().map(|a| serde_json::json!({
            "name": a.display_name, "is_current": a.is_current, "plan": a.plan,
            "h5_pct": a.win_5h.as_ref().map(|w| w.remaining_pct.round()),
            "w1_pct": a.win_1w.as_ref().map(|w| w.remaining_pct.round()), "note": a.status_note,
        })).collect::<Vec<_>>(),
    })).collect();
    print_json!(&serde_json::json!({ "total_available": dash.total_available, "total_accounts": dash.total_accounts, "plugins": plugins, "panels": panels }));
}

fn run_update_cli(data_dir: &Path, args: &[String]) {
    match args.first().map_or("check", String::as_str) {
        "check" => {
            let force = !args.iter().any(|a| a == "--cached");
            let res = if args.iter().any(|a| a == "--allow-source") {
                clip_core::updater::check_with_source_fallback(data_dir, force)
            } else { check_for_updates(data_dir, force) };
            print_json!(&res);
            if !res.ok { std::process::exit(1); }
        }
        "apply" => {
            let mut opts = ApplyUpdateOptions::new(data_dir);
            opts.allow_source_build = args.iter().any(|a| a == "--allow-source");
            opts.force_check = true;
            opts.force_reinstall = args.iter().any(|a| a == "--force");
            opts.relaunch = false; // Relaunch below AFTER graceful IPC stop of any live daemon.
            opts.target_exe_override = flag_val(args, "--target-exe").map(PathBuf::from);
            opts.source_dir_override = flag_val(args, "--source-dir").map(PathBuf::from);
            let mut res = apply_cloud_update(&opts);
            if res.ok && res.method != UpdateInstallMethod::AlreadyUpToDate && !args.iter().any(|a| a == "--no-relaunch") {
                if try_send_command_sync(&IpcCommand::Ping).is_some_and(|r| r.ok) {
                    let _ = try_send_command_sync(&IpcCommand::Quit);
                    wait_pipe_gone(30);
                }
                if !res.target_exe.is_empty() {
                    match spawn_relaunch_after_update(Path::new(&res.target_exe), Some(data_dir), std::process::id()) {
                        Ok(()) => res.relaunched = true,
                        Err(e) => res.message = format!("{}（自动重启失败：{e}，请手动启动 rust-clip）", res.message),
                    }
                }
            }
            print_json!(&res);
            if !res.ok { std::process::exit(1); }
        }
        sub => die(format!("未知 update 子命令：{sub}（可用：check [--cached] | apply [--force] [--no-relaunch]）")),
    }
}

fn print_help() {
    println!(
        "RustClip v{} — Rust + GPUI 原生 Windows 剪贴板管理器\n\n用法:\n\
           rust-clip                        启动常驻程序并打开浮窗（若已运行则瞬间唤醒）\n\
           rust-clip --minimized            静默驻留系统托盘（开机自启使用）\n\
           rust-clip show|hide|toggle       通过 Named Pipe 控制已运行实例\n\
           rust-clip status                 查询运行状态与存储/去重遥测\n\
           rust-clip stack-pop              顺序弹出 Paste Stack 下一条并粘贴\n\
           rust-clip quit                   优雅退出常驻进程\n\
           rust-clip mcp [--allow-mcp] [--allow-switch]  启动本地 MCP Server（只读剪贴板 + 额度面板 + 可选无凭证泄露切号）\n\
           rust-clip policy status          查看自启与 Windows 原生剪贴板策略\n\
           rust-clip policy disable-win     关闭系统原生 Win+V 历史收集\n\
           rust-clip policy restore-win     无损还原系统原生 Win+V 历史收集\n\
           rust-clip update check           检查 Windows 正式版更新\n\
           rust-clip update apply           校验并安装 Windows 正式版（保留本地数据）\n\
           开发者可显式添加 --allow-source 允许退回源码编译",
        env!("CARGO_PKG_VERSION")
    );
}
