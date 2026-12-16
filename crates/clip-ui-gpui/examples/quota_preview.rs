//! Launch an isolated GPUI preview window directly on the Accounts & Quota tab
//! using 100% synthetic RFC 2606 demo data (zero host account leakage).
//!
//! Usage (ALWAYS run with isolated USERPROFILE & LOCALAPPDATA env vars):
//!   cargo run -p clip-ui-gpui --example quota_preview -- <demo_data_dir> \
//!     [--seed] [--theme dark|light] [--width 412] [--height 846] \
//!     [--expand-limited codex|antigravity] [--plugins-open] [--extra-antigravity]

use clip_core::{AccountEntry, AccountsVault, AppConfig, CoreEngine, now_epoch_ms};
use clip_store::{ClipStore, IngestItemRequest, ItemKind, NewPayloadInput};
use clip_ui_gpui::assets::RustClipAssets;
use clip_ui_gpui::popup::{ClipboardPopup, POPUP_HEIGHT_LOGICAL, POPUP_WIDTH_LOGICAL};
use clip_win32::dwm::hwnd_from_window_handle;
use gpui::{
    App, Bounds, WindowBackgroundAppearance, WindowBounds, WindowKind, WindowOptions, prelude::*,
    px, size,
};
use gpui_platform::application;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;

struct CliArgs {
    demo_dir: PathBuf,
    seed: bool,
    theme: String,
    width: u32,
    height: u32,
    expand_limited: Option<String>,
    plugins_open: bool,
    extra_antigravity: bool,
}

fn parse_args() -> CliArgs {
    let mut args = std::env::args().skip(1);
    let demo_dir = args
        .next()
        .map(PathBuf::from)
        .expect("usage: quota_preview <demo_data_dir> [--seed] [--theme dark|light] [--width N] [--height N] [--expand-limited <id>] [--plugins-open] [--extra-antigravity]");
    let mut out = CliArgs {
        demo_dir,
        seed: false,
        theme: "dark".into(),
        width: 412,
        height: 846,
        expand_limited: None,
        plugins_open: false,
        extra_antigravity: false,
    };
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--seed" => out.seed = true,
            "--theme" => {
                out.theme = args.next().expect("--theme requires dark or light");
            }
            "--width" => {
                out.width = args
                    .next()
                    .expect("--width requires integer")
                    .parse()
                    .expect("invalid --width");
            }
            "--height" => {
                out.height = args
                    .next()
                    .expect("--height requires integer")
                    .parse()
                    .expect("invalid --height");
            }
            "--expand-limited" => {
                out.expand_limited = Some(args.next().expect("--expand-limited requires plugin id"));
            }
            "--plugins-open" => out.plugins_open = true,
            "--extra-antigravity" => out.extra_antigravity = true,
            other => panic!("unknown argument: {other}"),
        }
    }
    out
}

/// Defense-in-depth guard: refuse to launch unless external quota-source env vars are isolated
/// from any real host user profile containing Codex or Antigravity state files.
fn assert_isolated_environment(demo_dir: &Path) {
    let userprofile = std::env::var("USERPROFILE").unwrap_or_default();
    assert!(
        !userprofile.trim().is_empty(),
        "USERPROFILE must be explicitly set to an isolated empty temp directory"
    );
    let profile_path = PathBuf::from(&userprofile);
    let agy_ext = profile_path
        .join(".gemini")
        .join("antigravity")
        .join("plugin_data")
        .join("quota-matrix")
        .join("state.json");
    assert!(
        !agy_ext.exists(),
        "REFUSING TO RUN: USERPROFILE ({}) contains real Antigravity state.json! Point USERPROFILE to an isolated empty temp dir.",
        profile_path.display()
    );
    let codex_docs = profile_path.join("Documents").join("Codex");
    assert!(
        !codex_docs.exists(),
        "REFUSING TO RUN: USERPROFILE ({}) contains Documents/Codex! Point USERPROFILE to an isolated empty temp dir.",
        profile_path.display()
    );

    let local_appdata = std::env::var("LOCALAPPDATA").unwrap_or_default();
    assert!(
        !local_appdata.trim().is_empty(),
        "LOCALAPPDATA must be explicitly set to an isolated temp directory"
    );
    let real_rust_clip_hint = PathBuf::from(&local_appdata)
        .join("rust-clip")
        .join("accounts")
        .join("accounts.v1");
    if let (Ok(demo_abs), Ok(local_abs)) = (
        fs::canonicalize(demo_dir).or_else(|_| Ok::<PathBuf, std::io::Error>(demo_dir.to_path_buf())),
        fs::canonicalize(&local_appdata)
            .or_else(|_| Ok::<PathBuf, std::io::Error>(PathBuf::from(&local_appdata))),
    ) {
        assert!(
            !real_rust_clip_hint.exists() || demo_abs.starts_with(&local_abs),
            "REFUSING TO RUN: LOCALAPPDATA appears to contain an existing rust-clip accounts vault"
        );
    }
}

fn seed_synthetic_demo(args: &CliArgs) {
    fs::create_dir_all(&args.demo_dir).expect("create demo_dir");

    // 1. Deterministic solid-backdrop config (zero desktop bleed-through)
    let is_dark = !args.theme.eq_ignore_ascii_case("light");
    let cfg = AppConfig {
        backdrop: "solid".into(),
        dark_mode: is_dark,
        theme_mode: if is_dark { "dark".into() } else { "light".into() },
        follow_system_accent: false,
        popup_size: Some([args.width, args.height]),
        capture_paused: true,
        intercept_win_v: false,
        ..AppConfig::default()
    };
    cfg.save(&args.demo_dir).expect("save demo config.json");

    // 2. Seed 5 tiny synthetic clipboard items so top bar badge matches main README previews (`5`)
    let store = ClipStore::open(&args.demo_dir, None).expect("open demo store");
    let samples = [
        ("chrome.exe", "https://docs.example.test/rust-clip/guide"),
        ("Figma.exe", "#2563eb"),
        ("Code.exe", "cargo test --workspace --locked"),
        ("explorer.exe", "RustClip_Architecture.pdf"),
        ("WeChat.exe", "周五 14:30 设计评审，请带上最新交互原型。"),
    ];
    for (idx, (app, text)) in samples.iter().enumerate() {
        store
            .ingest(IngestItemRequest {
                kind: ItemKind::Text,
                preview_text: (*text).into(),
                source_app: Some((*app).into()),
                source_path: None,
                window_title: Some("Demo".into()),
                payloads: vec![NewPayloadInput {
                    format_kind: "text".into(),
                    bytes: text.as_bytes().to_vec(),
                    width: None,
                    height: None,
                }],
                file_entries: Vec::new(),
                pinned: idx == 4,
                group_name: None,
                tags: Vec::new(),
                hotkey_slot: (idx == 4).then_some(1),
                encrypt_in_vault: false,
                expires_at: None,
            })
            .expect("seed clipboard sample");
    }
    drop(store);

    // 3. Seed encrypted DPAPI Account Vault with 100% synthetic RFC 2606 accounts & public RFC 4648 TOTP test vectors
    let accounts_dir = AccountsVault::open_dir(&args.demo_dir);
    let mut vault = AccountsVault::new(&accounts_dir).expect("init demo vault");
    let entries = vec![
        AccountEntry::with_details(
            "Codex".into(),
            "work@example.test".into(),
            "SynthPass#2026!Demo1".into(),
            "JBSWY3DPEHPK3PXP".into(), // Public RFC 4648 Base32 test vector ("Hello!\xDE\xAD\xBE\xEF")
            "Codex".into(),
            "work".into(),
            "AI 开发".into(),
            "https://chatgpt.example.test".into(),
            String::new(),
            "Synthetic demo account".into(),
        ),
        AccountEntry::with_details(
            "Codex".into(),
            "team-pro@example.test".into(),
            "SynthPass#2026!Demo2".into(),
            String::new(),
            "Codex".into(),
            "team-pro".into(),
            "AI 开发".into(),
            "https://chatgpt.example.test".into(),
            "https://otp.example.test/inbox?token=DEMO0000".into(),
            "Synthetic demo account".into(),
        ),
        AccountEntry::with_details(
            "Antigravity".into(),
            "backup@example.test".into(),
            "SynthPass#2026!Demo3".into(),
            "GEZDGNBVGY3TQOJQ".into(), // Public RFC 4648 Base32 test vector ("1234567890")
            "Antigravity".into(),
            "backup".into(),
            "AI 开发".into(),
            "https://antigravity.example.test".into(),
            String::new(),
            "Synthetic demo account".into(),
        ),
    ];
    vault.save(entries).expect("save synthetic DPAPI vault");

    // 4. Seed built-in Codex + Antigravity quota plugin manifests & fresh synthetic states
    let quota_dir = AccountsVault::quota_dir(&args.demo_dir);
    fs::create_dir_all(&quota_dir).expect("create quota_dir");

    let now = now_epoch_ms();
    let min = 60_000i64;
    let hr = 3_600_000i64;
    let day = 86_400_000i64;

    let codex_manifest = r#"{
  "schema": 1,
  "id": "codex",
  "name": "Codex 额度",
  "provider": "Codex",
  "kind": "codex_cli",
  "enabled": true,
  "version": "1.0.0",
  "description": "原生直采 Codex CLI 5h/每周额度，支持多账号缓存与离线刷新推算"
}"#;
    fs::write(quota_dir.join("codex.quota-plugin.json"), codex_manifest)
        .expect("write codex manifest");

    let codex_state = format!(
        r#"{{
  "accounts": [
    {{
      "id": "work@example.test",
      "alias": "work@example.test",
      "plan": "Pro",
      "at": {work_at},
      "h": 76.0,
      "w": 62.0,
      "hr": {work_hr},
      "wr": {work_wr},
      "off": ""
    }},
    {{
      "id": "team-pro@example.test",
      "alias": "team-pro@example.test",
      "plan": "Team",
      "at": {team_at},
      "h": 18.0,
      "w": 88.0,
      "hr": {team_hr},
      "wr": {team_wr},
      "off": "已切换账号"
    }},
    {{
      "id": "week-locked@example.test",
      "alias": "week-locked@example.test",
      "plan": "Plus",
      "at": {lock1_at},
      "h": 0.0,
      "w": 0.0,
      "hr": {lock1_hr},
      "wr": {lock1_wr},
      "off": "已切换账号"
    }},
    {{
      "id": "burst-cap@example.test",
      "alias": "burst-cap@example.test",
      "plan": "Plus",
      "at": {lock2_at},
      "h": 0.0,
      "w": 0.0,
      "hr": {lock2_hr},
      "wr": {lock2_wr},
      "off": "已切换账号"
    }}
  ],
  "last_checked_ms": {now},
  "last_error": ""
}}"#,
        work_at = now - 15_000,
        work_hr = now + 3 * hr + 25 * min + 30_000,
        work_wr = now + 4 * day + 18 * hr + 30_000,
        team_at = now - 5 * hr,
        team_hr = now - 35 * min, // Already passed -> inferred 100% reset
        team_wr = now + 5 * day + 12 * hr + 30_000,
        lock1_at = now - 18 * hr,
        lock1_hr = now + 4 * hr + 30_000,
        lock1_wr = now + 1 * day + 14 * hr + 30_000,
        lock2_at = now - 26 * hr,
        lock2_hr = now + 2 * hr + 30_000,
        lock2_wr = now + 3 * day + 6 * hr + 30_000,
    );
    fs::write(quota_dir.join("codex.state.json"), codex_state).expect("write codex state");

    let agy_manifest = r#"{
  "schema": 1,
  "id": "antigravity",
  "name": "Antigravity 额度",
  "provider": "Antigravity",
  "kind": "antigravity_cli",
  "enabled": true,
  "version": "1.0.0",
  "description": "原生直采 agy CLI 5h/周限额度，支持多账号状态与周限解封倒计时"
}"#;
    fs::write(quota_dir.join("antigravity.quota-plugin.json"), agy_manifest)
        .expect("write agy manifest");

    let extra_agy_account = if args.extra_antigravity {
        format!(
            r#",
    {{
      "email": "relay@example.test",
      "alias": "relay",
      "plan": "Google AI Ultra",
      "last_seen_ms": {relay_at},
      "h5_pct": 86.0,
      "h5_reset_ms": {relay_hr},
      "wk_pct": 91.0,
      "wk_reset_ms": {relay_wr}
    }}"#,
            relay_at = now - 2 * hr,
            relay_hr = now + 4 * hr + 10 * min + 30_000,
            relay_wr = now + 6 * day + 2 * hr + 30_000,
        )
    } else {
        String::new()
    };

    let agy_state = format!(
        r#"{{
  "current": "backup@example.test",
  "accounts": [
    {{
      "email": "backup@example.test",
      "alias": "backup",
      "plan": "Google AI Pro",
      "last_seen_ms": {bak_at},
      "h5_pct": 38.0,
      "h5_reset_ms": {bak_hr},
      "wk_pct": 74.0,
      "wk_reset_ms": {bak_wr}
    }}{extra_agy_account},
    {{
      "email": "week-cap@example.test",
      "alias": "week-cap",
      "plan": "Google AI Pro",
      "last_seen_ms": {cap_at},
      "h5_pct": null,
      "h5_reset_ms": 0,
      "wk_pct": 2.0,
      "wk_reset_ms": {cap_wr}
    }}
  ],
  "last_checked_ms": {now},
  "last_error": ""
}}"#,
        bak_at = now - 20_000,
        bak_hr = now + 2 * hr + 15 * min + 30_000,
        bak_wr = now + 5 * day + 4 * hr + 30_000,
        cap_at = now - 30 * hr,
        cap_wr = now + 2 * day + 8 * hr + 30_000,
    );
    fs::write(quota_dir.join("antigravity.state.json"), agy_state).expect("write agy state");
}

fn main() {
    let args = parse_args();
    assert_isolated_environment(&args.demo_dir);

    if args.seed {
        seed_synthetic_demo(&args);
    }

    let engine = CoreEngine::open(&args.demo_dir).expect("failed to open isolated demo engine");
    let expand_limited = args.expand_limited.clone();
    let plugins_open = args.plugins_open;

    application()
        .with_assets(RustClipAssets)
        .run(move |cx: &mut App| {
            ClipboardPopup::register_keybindings(cx);

            let (mut width, mut height) = match engine.config().popup_size {
                Some([w, h]) => ((w as f32).max(360.0), (h as f32).max(420.0)),
                None => (POPUP_WIDTH_LOGICAL, POPUP_HEIGHT_LOGICAL),
            };
            if let Some(display) = cx.primary_display() {
                let work = display.visible_bounds().size;
                width = width.min((work.width.as_f32() - 20.0).max(100.0));
                height = height.min((work.height.as_f32() - 20.0).max(100.0));
            }
            let bounds = Bounds::centered(None, size(px(width), px(height)), cx);
            let options = WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(bounds)),
                titlebar: None,
                window_background: WindowBackgroundAppearance::Blurred,
                focus: true,
                show: true,
                kind: WindowKind::PopUp,
                is_movable: true,
                is_resizable: false,
                ..Default::default()
            };

            let engine_c = Arc::clone(&engine);
            cx.open_window(options, move |window, cx| {
                if let Some(hwnd) = hwnd_from_window_handle(window) {
                    println!("PREVIEW_HWND={hwnd}");
                    let _ = std::io::stdout().flush();
                }
                cx.new(|cx| {
                    let mut popup = ClipboardPopup::new(engine_c, None, None, true, window, cx);
                    popup.open_accounts_preview(
                        expand_limited.as_deref(),
                        plugins_open,
                        window,
                        cx,
                    );
                    popup
                })
            })
            .detach_and_log_err(cx);
        });
}
