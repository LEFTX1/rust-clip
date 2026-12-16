#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
//! RustClip — Native Rust + GPUI Windows Clipboard Manager & Win+V Replacement.
//!
//! Subcommands:
//!   rust-clip                 Start resident engine + GPUI popup (or wake existing instance)
//!   rust-clip --minimized     Start silently in system tray (used by autostart)
//!   rust-clip --show          Start with popup immediately visible
//!   rust-clip show|toggle|hide|status|stack-pop|quit   Control running instance over Named Pipe
//!   rust-clip mcp [--allow-mcp]                        Run read-only MCP stdio server
//!   rust-clip policy [status|disable-win|restore-win]  Inspect/toggle Windows built-in Win+V policy
//!   rust-clip update [check|apply]                     Check GitHub for updates or pull & swap atomically

use clip_core::{
    AccountsVault, AppConfig, ApplyUpdateOptions, CoreEngine, ImportLayout, IpcCommand,
    UpdateInstallMethod, apply_cloud_update, check_for_updates, cleanup_stale_old_binary,
    compute_totp_now, install_quota_plugin, load_quota_dashboard, merge_accounts,
    parse_import_detailed, reclassify_accounts, refresh_quota_plugins, run_mcp_stdio,
    set_quota_plugin_enabled, spawn_relaunch_after_update, try_send_command_sync,
    uninstall_quota_plugin,
};
use clip_ui_gpui::run_gpui_app;
use clip_win32::policy::{
    query_system_policy_status, set_autostart, set_user_windows_clipboard_history,
};
use clip_win32::tray::{SystemTray, TrayCheckState};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use tracing_subscriber::EnvFilter;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut data_dir = AppConfig::default_data_dir();
    let mut wait_pid: Option<u32> = None;
    let mut positional: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--data-dir" && i + 1 < args.len() {
            data_dir = std::path::PathBuf::from(&args[i + 1]);
            i += 2;
            continue;
        }
        if args[i] == "--wait-pid" && i + 1 < args.len() {
            wait_pid = args[i + 1].parse::<u32>().ok();
            i += 2;
            continue;
        }
        positional.push(args[i].clone());
        i += 1;
    }

    // Handle CLI / MCP subcommands before initializing tracing to stdout (MCP owns stdout!)
    if let Some(cmd) = positional.first().map(|s| s.as_str()) {
        match cmd {
            "mcp" => {
                let allow_mcp = positional.iter().any(|a| a == "--allow-mcp");
                if let Err(e) = run_mcp_stdio(&data_dir, allow_mcp) {
                    eprintln!("rust-clip mcp error: {e}");
                    std::process::exit(1);
                }
                return;
            }
            "show" => {
                clip_win32::dwm::attach_parent_console();
                return run_ipc_cli(IpcCommand::ShowPopup);
            }
            "hide" => {
                clip_win32::dwm::attach_parent_console();
                return run_ipc_cli(IpcCommand::HidePopup);
            }
            "toggle" => {
                clip_win32::dwm::attach_parent_console();
                return run_ipc_cli(IpcCommand::TogglePopup);
            }
            "status" => {
                clip_win32::dwm::attach_parent_console();
                return run_ipc_cli(IpcCommand::Status);
            }
            "stack-pop" => {
                clip_win32::dwm::attach_parent_console();
                return run_ipc_cli(IpcCommand::PasteStackPop);
            }
            "quit" => {
                clip_win32::dwm::attach_parent_console();
                return run_ipc_cli(IpcCommand::Quit);
            }
            "policy" => {
                clip_win32::dwm::attach_parent_console();
                run_policy_cli(positional.get(1).map(|s| s.as_str()).unwrap_or("status"));
                return;
            }
            "accounts" => {
                clip_win32::dwm::attach_parent_console();
                run_accounts_cli(&data_dir, &positional[1..]);
                return;
            }
            "quota" => {
                clip_win32::dwm::attach_parent_console();
                run_quota_cli(&data_dir, &positional[1..]);
                return;
            }
            "update" => {
                clip_win32::dwm::attach_parent_console();
                run_update_cli(&data_dir, &positional[1..]);
                return;
            }
            "--help" | "-h" | "help" => {
                clip_win32::dwm::attach_parent_console();
                print_help();
                return;
            }
            _ => {}
        }
    }

    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .with_target(false)
        .init();

    let start_minimized = positional.iter().any(|a| a == "--minimized");
    let start_visible = positional.iter().any(|a| a == "--show") || !start_minimized;

    // When relaunched right after an atomic self-update, wait briefly for the exiting old
    // process to release the single-instance Named Pipe and file locks before cleaning `.old`.
    if let Some(old_pid) = wait_pid {
        tracing::info!(old_pid, "waiting for previous RustClip instance to finish exiting");
        for _ in 0..50 {
            if try_send_command_sync(&IpcCommand::Ping).is_none() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
    }

    // Automatically delete stale `<exe>.old` left over from a prior atomic self-update.
    if cleanup_stale_old_binary() {
        tracing::info!("cleaned up stale previous binary (.old)");
    }

    // Single-instance check: if an instance is already alive, wake it and exit immediately!
    if let Some(resp) = try_send_command_sync(&IpcCommand::Ping) {
        if resp.ok {
            if !start_minimized {
                let _ = try_send_command_sync(&IpcCommand::ShowPopup);
            }
            tracing::info!("existing RustClip instance detected; forwarded ShowPopup and exiting");
            return;
        }
    }

    let engine = match CoreEngine::open(&data_dir) {
        Ok(e) => e,
        Err(e) => {
            tracing::error!(error = %e, "failed to initialize CoreEngine");
            std::process::exit(1);
        }
    };

    let services = match engine.start_live_services() {
        Ok(s) => Some(Arc::new(s)),
        Err(e) => {
            tracing::error!(error = %e, "failed to start live Win32 hooks/clipboard monitor");
            None
        }
    };

    let cfg = engine.config();
    let pol = query_system_policy_status();
    let tray_state = Arc::new(TrayCheckState {
        win_v_takeover: AtomicBool::new(cfg.intercept_win_v),
        capture_paused: AtomicBool::new(cfg.capture_paused),
        stealth_paste: AtomicBool::new(cfg.stealth_paste),
        autostart: AtomicBool::new(pol.autostart_enabled),
        windows_history_disabled: AtomicBool::new(pol.hkcu_enable_clipboard_history == Some(0)),
    });

    let tray = match SystemTray::start(tray_state) {
        Ok(t) => Some(Arc::new(t)),
        Err(e) => {
            tracing::warn!(error = %e, "system tray failed to start; continuing without tray");
            None
        }
    };

    tracing::info!(
        data_dir = %data_dir.display(),
        win_v_takeover = cfg.intercept_win_v,
        "RustClip resident engine ready"
    );

    run_gpui_app(engine, services, tray, start_visible);
}

fn run_ipc_cli(cmd: IpcCommand) {
    match try_send_command_sync(&cmd) {
        Some(resp) => {
            println!("{}", serde_json::to_string_pretty(&resp).unwrap_or(resp.message));
            if !resp.ok {
                std::process::exit(1);
            }
        }
        None => {
            eprintln!("RustClip 后台进程未运行（无法连接命名管道）。");
            std::process::exit(1);
        }
    }
}

fn run_policy_cli(sub: &str) {
    match sub {
        "status" => {
            let st = query_system_policy_status();
            println!("{}", serde_json::to_string_pretty(&st).unwrap());
        }
        "disable-win" => match set_user_windows_clipboard_history(false) {
            Ok(()) => println!("已通过 HKCU 注册表关闭 Windows 原生剪贴板历史收集（未终止 cbdhsvc）。"),
            Err(e) => {
                eprintln!("操作失败: {e}");
                std::process::exit(1);
            }
        },
        "restore-win" => match set_user_windows_clipboard_history(true) {
            Ok(()) => println!("已无损还原 Windows 原生剪贴板历史收集。"),
            Err(e) => {
                eprintln!("操作失败: {e}");
                std::process::exit(1);
            }
        },
        "autostart-on" => match set_autostart(true, None) {
            Ok(()) => println!("已开启开机自启。"),
            Err(e) => {
                eprintln!("操作失败: {e}");
                std::process::exit(1);
            }
        },
        "autostart-off" => match set_autostart(false, None) {
            Ok(()) => println!("已关闭开机自启。"),
            Err(e) => {
                eprintln!("操作失败: {e}");
                std::process::exit(1);
            }
        },
        _ => {
            eprintln!("未知 policy 子命令：{sub}（可用：status | disable-win | restore-win | autostart-on | autostart-off）");
            std::process::exit(1);
        }
    }
}

fn run_accounts_cli(data_dir: &std::path::Path, args: &[String]) {
    let sub = args.first().map(|s| s.as_str()).unwrap_or("list");
    let dir = AccountsVault::open_dir(data_dir);
    let mut vault = match AccountsVault::new(&dir) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("初始化账号库失败: {e}");
            std::process::exit(1);
        }
    };
    if let Err(e) = vault.auto_open() {
        eprintln!("自动打开账号库失败: {e}");
        std::process::exit(1);
    }
    match sub {
        "list" => {
            let summary: Vec<_> = vault
                .items
                .iter()
                .map(|e| {
                    serde_json::json!({
                        "site": e.site,
                        "category": e.effective_category(),
                        "user": e.user,
                        "provider": e.provider,
                        "has_2fa": !e.second.is_empty(),
                        "totp_valid": !e.second.is_empty() && compute_totp_now(&e.second).is_some(),
                        "has_extra_link": !e.extra_link.is_empty(),
                        "extra_link_masked": e.masked_extra_link(),
                    })
                })
                .collect();
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "total": summary.len(),
                    "items": summary,
                }))
                .unwrap()
            );
        }
        "import-stdin" => {
            use std::io::Read;
            let mut default_site = String::new();
            let mut i = 1;
            while i < args.len() {
                if args[i] == "--site" && i + 1 < args.len() {
                    default_site = args[i + 1].clone();
                    i += 2;
                    continue;
                }
                i += 1;
            }
            let mut raw = String::new();
            if let Err(e) = std::io::stdin().read_to_string(&mut raw) {
                eprintln!("读取 stdin 失败: {e}");
                std::process::exit(1);
            }
            let report = match parse_import_detailed(
                &raw,
                None,
                &default_site,
                false,
                ImportLayout::Auto,
            ) {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("解析导入失败: {e}");
                    std::process::exit(1);
                }
            };
            let parsed_count = report.entries.len();
            let (merged, added) = merge_accounts(&vault.items, report.entries);
            let total = merged.len();
            if let Err(e) = vault.save(merged) {
                eprintln!("加密保存失败: {e}");
                std::process::exit(1);
            }
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "ok": true,
                    "parsed": parsed_count,
                    "added": added,
                    "skipped_duplicates": parsed_count.saturating_sub(added),
                    "total": total,
                    "categories": report.category_counts,
                }))
                .unwrap()
            );
        }
        "reclassify" => {
            let mut next = vault.items.clone();
            let updated = reclassify_accounts(&mut next, true);
            if updated > 0 {
                if let Err(e) = vault.save(next) {
                    eprintln!("保存分类失败: {e}");
                    std::process::exit(1);
                }
            }
            println!("{{\"ok\":true,\"updated\":{updated}}}");
        }
        _ => {
            eprintln!("未知 accounts 子命令：{sub}（可用：list | import-stdin [--site NAME] | reclassify）");
            std::process::exit(1);
        }
    }
}

fn run_quota_cli(data_dir: &std::path::Path, args: &[String]) {
    let sub = args.first().map(|s| s.as_str()).unwrap_or("list");
    let qdir = AccountsVault::quota_dir(data_dir);
    match sub {
        "list" | "status" => {
            let dash = load_quota_dashboard(&qdir);
            print_quota_dashboard_json(&dash);
        }
        "install" => {
            let id = args.get(1).map(|s| s.as_str()).unwrap_or("");
            match install_quota_plugin(&qdir, id) {
                Ok(m) => println!("{{\"ok\":true,\"installed\":\"{}\",\"name\":\"{}\"}}", m.id, m.name),
                Err(e) => {
                    eprintln!("安装插件失败: {e}");
                    std::process::exit(1);
                }
            }
        }
        "uninstall" => {
            let id = args.get(1).map(|s| s.as_str()).unwrap_or("");
            let purge = args.iter().any(|a| a == "--purge");
            match uninstall_quota_plugin(&qdir, id, purge) {
                Ok(()) => println!("{{\"ok\":true,\"uninstalled\":\"{id}\"}}"),
                Err(e) => {
                    eprintln!("卸载插件失败: {e}");
                    std::process::exit(1);
                }
            }
        }
        "enable" | "disable" => {
            let id = args.get(1).map(|s| s.as_str()).unwrap_or("");
            let en = sub == "enable";
            match set_quota_plugin_enabled(&qdir, id, en) {
                Ok(()) => println!("{{\"ok\":true,\"id\":\"{id}\",\"enabled\":{en}}}"),
                Err(e) => {
                    eprintln!("切换插件失败: {e}");
                    std::process::exit(1);
                }
            }
        }
        "refresh" => {
            let dash = refresh_quota_plugins(&qdir);
            print_quota_dashboard_json(&dash);
        }
        _ => {
            eprintln!("未知 quota 子命令：{sub}（可用：list | install <id> | uninstall <id> | enable <id> | disable <id> | refresh）");
            std::process::exit(1);
        }
    }
}

fn print_quota_dashboard_json(dash: &clip_core::QuotaDashboard) {
    let plugins: Vec<_> = dash
        .plugins
        .iter()
        .map(|p| {
            serde_json::json!({
                "id": p.id,
                "name": p.name,
                "provider": p.provider,
                "installed": p.installed,
                "enabled": p.enabled,
                "available": p.available_count,
                "total": p.account_count,
                "last_error": p.last_error,
            })
        })
        .collect();
    let panels: Vec<_> = dash
        .panels
        .iter()
        .map(|p| {
            serde_json::json!({
                "plugin_id": p.plugin_id,
                "provider": p.provider,
                "available": p.available_count,
                "total": p.total_count,
                "recommended": p.recommended,
                "active_count": p.active_accounts.len(),
                "limited_count": p.limited_accounts.len(),
                "active": p.active_accounts.iter().map(|a| serde_json::json!({
                    "name": a.display_name,
                    "is_current": a.is_current,
                    "plan": a.plan,
                    "h5_pct": a.win_5h.as_ref().map(|w| w.remaining_pct.round()),
                    "w1_pct": a.win_1w.as_ref().map(|w| w.remaining_pct.round()),
                    "note": a.status_note,
                })).collect::<Vec<_>>(),
            })
        })
        .collect();
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "total_available": dash.total_available,
            "total_accounts": dash.total_accounts,
            "plugins": plugins,
            "panels": panels,
        }))
        .unwrap()
    );
}

fn run_update_cli(data_dir: &std::path::Path, args: &[String]) {
    let sub = args.first().map(|s| s.as_str()).unwrap_or("check");
    match sub {
        "check" => {
            let use_cache = args.iter().any(|a| a == "--cached");
            let res = check_for_updates(data_dir, !use_cache);
            println!("{}", serde_json::to_string_pretty(&res).unwrap());
            if !res.ok {
                std::process::exit(1);
            }
        }
        "apply" => {
            let force_reinstall = args.iter().any(|a| a == "--force");
            let no_relaunch = args.iter().any(|a| a == "--no-relaunch");
            let mut target_exe_override: Option<std::path::PathBuf> = None;
            let mut source_dir_override: Option<std::path::PathBuf> = None;
            let mut idx = 1;
            while idx < args.len() {
                if args[idx] == "--target-exe" && idx + 1 < args.len() {
                    target_exe_override = Some(std::path::PathBuf::from(&args[idx + 1]));
                    idx += 2;
                    continue;
                }
                if args[idx] == "--source-dir" && idx + 1 < args.len() {
                    source_dir_override = Some(std::path::PathBuf::from(&args[idx + 1]));
                    idx += 2;
                    continue;
                }
                idx += 1;
            }

            let mut opts = ApplyUpdateOptions::new(data_dir);
            opts.force_check = true;
            opts.force_reinstall = force_reinstall;
            opts.relaunch = false; // Handled below AFTER graceful IPC stop of any live daemon.
            opts.target_exe_override = target_exe_override;
            opts.source_dir_override = source_dir_override;

            let mut res = apply_cloud_update(&opts);
            if res.ok && res.method != UpdateInstallMethod::AlreadyUpToDate && !no_relaunch {
                let had_daemon = try_send_command_sync(&IpcCommand::Ping)
                    .map(|r| r.ok)
                    .unwrap_or(false);
                if had_daemon {
                    let _ = try_send_command_sync(&IpcCommand::Quit);
                    for _ in 0..30 {
                        if try_send_command_sync(&IpcCommand::Ping).is_none() {
                            break;
                        }
                        std::thread::sleep(std::time::Duration::from_millis(100));
                    }
                }
                if !res.target_exe.is_empty() {
                    match spawn_relaunch_after_update(
                        std::path::Path::new(&res.target_exe),
                        Some(data_dir),
                        std::process::id(),
                    ) {
                        Ok(()) => res.relaunched = true,
                        Err(e) => {
                            res.message = format!(
                                "{}（自动重启失败：{e}，请手动启动 rust-clip）",
                                res.message
                            );
                        }
                    }
                }
            }

            println!("{}", serde_json::to_string_pretty(&res).unwrap());
            if !res.ok {
                std::process::exit(1);
            }
        }
        _ => {
            eprintln!(
                "未知 update 子命令：{sub}（可用：check [--cached] | apply [--force] [--no-relaunch]）"
            );
            std::process::exit(1);
        }
    }
}

fn print_help() {
    println!(
        "RustClip v{} — Rust + GPUI 原生 Windows 剪贴板管理器\n\
         \n\
         用法:\n\
           rust-clip                        启动常驻程序并打开浮窗（若已运行则瞬间唤醒）\n\
           rust-clip --minimized            静默驻留系统托盘（开机自启使用）\n\
           rust-clip show|hide|toggle       通过 Named Pipe 控制已运行实例\n\
           rust-clip status                 查询运行状态与存储/去重遥测\n\
           rust-clip stack-pop              顺序弹出 Paste Stack 下一条并粘贴\n\
           rust-clip quit                   优雅退出常驻进程\n\
           rust-clip mcp [--allow-mcp]      以只读 stdio 模式启动本地 MCP Server\n\
           rust-clip policy status          查看自启与 Windows 原生剪贴板策略\n\
           rust-clip policy disable-win     关闭系统原生 Win+V 历史收集\n\
           rust-clip policy restore-win     无损还原系统原生 Win+V 历史收集\n\
           rust-clip update check           检查 GitHub 最新版本 / 主干提交状态\n\
           rust-clip update apply           拉取云端更新并原子替换当前程序（保留本地数据）",
        env!("CARGO_PKG_VERSION")
    );
}
