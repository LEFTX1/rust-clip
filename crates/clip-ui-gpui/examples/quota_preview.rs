//! Launch an isolated GPUI preview window directly on the Accounts & Quota tab using synthetic RFC 2606 demo data.
use clip_core::{AccountEntry, AccountsVault, AppConfig, CoreEngine, now_epoch_ms};
use clip_store::{ClipStore, IngestItemRequest, ItemKind, NewPayloadInput};
use clip_ui_gpui::assets::RustClipAssets;
use clip_ui_gpui::popup::{ClipboardPopup, POPUP_HEIGHT_LOGICAL, POPUP_WIDTH_LOGICAL};
use clip_win32::dwm::hwnd_from_window_handle;
use gpui::{App, Bounds, WindowBackgroundAppearance, WindowBounds, WindowKind, WindowOptions, prelude::*, px, size};
use gpui_platform::application;
use std::{fs, io::Write as _, path::{Path, PathBuf}, sync::Arc};

struct CliArgs { demo_dir: PathBuf, seed: bool, theme: String, width: u32, height: u32, expand_limited: Option<String>, plugins_open: bool, extra_antigravity: bool }

fn parse_args() -> CliArgs {
    let mut args = std::env::args().skip(1);
    let demo_dir = args.next().map(PathBuf::from).expect("usage: quota_preview <demo_data_dir> [--seed] [--theme dark|light] [--width N] [--height N] [--expand-limited <id>] [--plugins-open] [--extra-antigravity]");
    let mut out = CliArgs { demo_dir, seed: false, theme: "dark".into(), width: 412, height: 846, expand_limited: None, plugins_open: false, extra_antigravity: false };
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--seed" => out.seed = true,
            "--theme" => out.theme = args.next().expect("--theme requires dark or light"),
            "--width" => out.width = args.next().expect("--width requires integer").parse().expect("invalid --width"),
            "--height" => out.height = args.next().expect("--height requires integer").parse().expect("invalid --height"),
            "--expand-limited" => out.expand_limited = Some(args.next().expect("--expand-limited requires plugin id")),
            "--plugins-open" => out.plugins_open = true,
            "--extra-antigravity" => out.extra_antigravity = true,
            other => panic!("unknown argument: {other}"),
        }
    }
    out
}

fn assert_isolated_environment(demo_dir: &Path) {
    let up = std::env::var("USERPROFILE").unwrap_or_default();
    assert!(!up.trim().is_empty(), "USERPROFILE must be set to an isolated empty temp directory");
    let p = PathBuf::from(&up);
    assert!(!p.join(".gemini/antigravity/plugin_data/quota-matrix/state.json").exists(), "REFUSING: USERPROFILE contains real Antigravity state.json");
    assert!(!p.join("Documents/Codex").exists(), "REFUSING: USERPROFILE contains Documents/Codex");
    let la = std::env::var("LOCALAPPDATA").unwrap_or_default();
    assert!(!la.trim().is_empty(), "LOCALAPPDATA must be set to an isolated temp directory");
    let hint = PathBuf::from(&la).join("rust-clip/accounts/accounts.v1");
    let demo_abs = fs::canonicalize(demo_dir).unwrap_or_else(|_| demo_dir.to_path_buf());
    let local_abs = fs::canonicalize(&la).unwrap_or_else(|_| PathBuf::from(&la));
    assert!(!hint.exists() || demo_abs.starts_with(&local_abs), "REFUSING: LOCALAPPDATA contains an existing rust-clip accounts vault");
}

fn seed_synthetic_demo(args: &CliArgs) {
    fs::create_dir_all(&args.demo_dir).expect("create demo_dir");
    let is_dark = !args.theme.eq_ignore_ascii_case("light");
    AppConfig {
        backdrop: "solid".into(), dark_mode: is_dark, theme_mode: if is_dark { "dark" } else { "light" }.into(),
        follow_system_accent: false, popup_size: Some([args.width, args.height]), capture_paused: true, intercept_win_v: false,
        ..AppConfig::default()
    }.save(&args.demo_dir).expect("save demo config.json");

    let store = ClipStore::open(&args.demo_dir, None).expect("open demo store");
    for (idx, (app, text)) in [
        ("chrome.exe", "https://docs.example.test/rust-clip/guide"), ("Figma.exe", "#2563eb"),
        ("Code.exe", "cargo test --workspace --locked"), ("explorer.exe", "RustClip_Architecture.pdf"),
        ("WeChat.exe", "周五 14:30 设计评审，请带上最新交互原型。"),
    ].iter().enumerate() {
        store.ingest(IngestItemRequest {
            kind: ItemKind::Text, preview_text: (*text).into(), source_app: Some((*app).into()), source_path: None,
            window_title: Some("Demo".into()), payloads: vec![NewPayloadInput { format_kind: "text".into(), bytes: text.as_bytes().to_vec(), width: None, height: None }],
            file_entries: Vec::new(), pinned: idx == 4, group_name: None, tags: Vec::new(), hotkey_slot: (idx == 4).then_some(1),
            encrypt_in_vault: false, expires_at: None,
        }).expect("seed clipboard sample");
    }
    drop(store);

    let mut vault = AccountsVault::new(&AccountsVault::open_dir(&args.demo_dir)).expect("init demo vault");
    vault.save(vec![
        AccountEntry::with_details("Codex".into(), "work@example.test".into(), "SynthPass#2026!Demo1".into(), "JBSWY3DPEHPK3PXP".into(), "Codex".into(), "work".into(), "AI 开发".into(), "https://chatgpt.example.test".into(), String::new(), "Synthetic demo account".into()),
        AccountEntry::with_details("Codex".into(), "team-pro@example.test".into(), "SynthPass#2026!Demo2".into(), String::new(), "Codex".into(), "team-pro".into(), "AI 开发".into(), "https://chatgpt.example.test".into(), "https://otp.example.test/inbox?token=DEMO0000".into(), "Synthetic demo account".into()),
        AccountEntry::with_details("Antigravity".into(), "backup@example.test".into(), "SynthPass#2026!Demo3".into(), "GEZDGNBVGY3TQOJQ".into(), "Antigravity".into(), "backup".into(), "AI 开发".into(), "https://antigravity.example.test".into(), String::new(), "Synthetic demo account".into()),
    ]).expect("save synthetic DPAPI vault");

    let qd = AccountsVault::quota_dir(&args.demo_dir);
    fs::create_dir_all(&qd).expect("create quota_dir");
    let (now, min, hr, day) = (now_epoch_ms(), 60_000i64, 3_600_000i64, 86_400_000i64);
    fs::write(qd.join("codex.quota-plugin.json"), r#"{"schema":1,"id":"codex","name":"Codex 额度","provider":"Codex","kind":"codex_cli","enabled":true,"version":"1.0.0","description":"原生直采 Codex CLI 5h/每周额度，支持多账号缓存与离线刷新推算"}"#).expect("write codex manifest");
    fs::write(qd.join("codex.state.json"), format!(
        r#"{{"accounts":[{{"id":"work@example.test","alias":"work@example.test","plan":"Pro","at":{},"h":76.0,"w":62.0,"hr":{},"wr":{},"off":""}},{{"id":"team-pro@example.test","alias":"team-pro@example.test","plan":"Team","at":{},"h":18.0,"w":88.0,"hr":{},"wr":{},"off":"已切换账号"}},{{"id":"week-locked@example.test","alias":"week-locked@example.test","plan":"Plus","at":{},"h":0.0,"w":0.0,"hr":{},"wr":{},"off":"已切换账号"}},{{"id":"burst-cap@example.test","alias":"burst-cap@example.test","plan":"Plus","at":{},"h":0.0,"w":0.0,"hr":{},"wr":{},"off":"已切换账号"}}],"last_checked_ms":{now},"last_error":""}}"#,
        now - 15_000, now + 3 * hr + 25 * min + 30_000, now + 4 * day + 18 * hr + 30_000,
        now - 5 * hr, now - 35 * min, now + 5 * day + 12 * hr + 30_000,
        now - 18 * hr, now + 4 * hr + 30_000, now + day + 14 * hr + 30_000,
        now - 26 * hr, now + 2 * hr + 30_000, now + 3 * day + 6 * hr + 30_000,
    )).expect("write codex state");
    fs::write(qd.join("antigravity.quota-plugin.json"), r#"{"schema":1,"id":"antigravity","name":"Antigravity 额度","provider":"Antigravity","kind":"antigravity_cli","enabled":true,"version":"1.0.0","description":"原生直采 agy CLI 5h/周限额度，支持多账号状态与周限解封倒计时"}"#).expect("write agy manifest");
    let extra = if args.extra_antigravity {
        format!(r#",{{"email":"relay@example.test","alias":"relay","plan":"Google AI Ultra","last_seen_ms":{},"h5_pct":86.0,"h5_reset_ms":{},"wk_pct":91.0,"wk_reset_ms":{}}}"#,
            now - 2 * hr, now + 4 * hr + 10 * min + 30_000, now + 6 * day + 2 * hr + 30_000)
    } else { String::new() };
    fs::write(qd.join("antigravity.state.json"), format!(
        r#"{{"current":"backup@example.test","accounts":[{{"email":"backup@example.test","alias":"backup","plan":"Google AI Pro","last_seen_ms":{},"h5_pct":38.0,"h5_reset_ms":{},"wk_pct":74.0,"wk_reset_ms":{}}}{extra},{{"email":"week-cap@example.test","alias":"week-cap","plan":"Google AI Pro","last_seen_ms":{},"h5_pct":null,"h5_reset_ms":0,"wk_pct":2.0,"wk_reset_ms":{}}}],"last_checked_ms":{now},"last_error":""}}"#,
        now - 20_000, now + 2 * hr + 15 * min + 30_000, now + 5 * day + 4 * hr + 30_000,
        now - 30 * hr, now + 2 * day + 8 * hr + 30_000,
    )).expect("write agy state");
}

fn main() {
    let args = parse_args();
    assert_isolated_environment(&args.demo_dir);
    if args.seed { seed_synthetic_demo(&args); }
    let engine = CoreEngine::open(&args.demo_dir).expect("failed to open isolated demo engine");
    let (expand_limited, plugins_open) = (args.expand_limited.clone(), args.plugins_open);
    application().with_assets(RustClipAssets).run(move |cx: &mut App| {
        ClipboardPopup::register_keybindings(cx);
        let (mut w, mut h) = engine.config().popup_size.map_or((POPUP_WIDTH_LOGICAL, POPUP_HEIGHT_LOGICAL), |[w, h]| ((w as f32).max(360.), (h as f32).max(420.)));
        if let Some(d) = cx.primary_display() {
            let work = d.visible_bounds().size;
            w = w.min((work.width.as_f32() - 20.).max(100.)); h = h.min((work.height.as_f32() - 20.).max(100.));
        }
        let opts = WindowOptions {
            window_bounds: Some(WindowBounds::Windowed(Bounds::centered(None, size(px(w), px(h)), cx))),
            titlebar: None, window_background: WindowBackgroundAppearance::Blurred, focus: true, show: true,
            inactive_frame_interval: None,
            kind: WindowKind::PopUp, is_movable: true, is_resizable: false, ..Default::default()
        };
        let e = Arc::clone(&engine);
        cx.open_window(opts, move |window, cx| {
            if let Some(hwnd) = hwnd_from_window_handle(window) { println!("PREVIEW_HWND={hwnd}"); let _ = std::io::stdout().flush(); }
            cx.new(|cx| {
                let mut popup = ClipboardPopup::new(e, None, None, true, window, cx);
                popup.open_accounts_preview(expand_limited.as_deref(), plugins_open, window, cx);
                popup
            })
        }).detach_and_log_err(cx);
    });
}
