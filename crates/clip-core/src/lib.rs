//! Headless core engine for RustClip:
//! state machine, privacy firewall, Paste Stack, Stealth Paste, Named Pipe IPC, and read-only MCP.

pub mod accounts;
pub mod auto_login;
pub mod config;
pub mod email_otp;
pub mod engine;
pub mod ipc;
pub mod mcp;
pub mod menu;
pub mod paste_stack;
pub mod quota_plugins;
pub mod updater;

pub use accounts::{
    ACCOUNT_CATEGORIES, AccountEntry, AccountsVault, AgentBrowserMatch, AgentBrowserSyncReport,
    ImportLayout, ImportReport, QuotaUsage, TotpCode, compute_totp, compute_totp_now,
    decode_text_bytes, infer_category, infer_provider_hint, load_agent_browser_csv,
    match_browser_csv_for_agents, merge_accounts, normalize_site, parse_import,
    parse_import_detailed, read_quota_plugins, reclassify_accounts,
};
pub use auto_login::*;
pub use email_otp::{
    EmailOtpCode, EmailOtpPollOutcome, fetch_email_otp, is_safe_email_otp_url,
};
pub use quota_plugins::{
    ParsedResetSchedule, QuotaAccountCard, QuotaDashboard, QuotaPluginInfo, QuotaPluginKind,
    QuotaPluginManifest, QuotaProviderPanel, QuotaStatus, QuotaWindow, QuotaWindowKind,
    ResetAccountAudit, ResetAccountAuditRow, ResetAnnouncement, ResetLeadInfo, ResetResearchReport,
    builtin_plugin_manifests, codex_auth_mtime_ms, delete_quota_account, format_beijing_time_ms,
    install_quota_plugin, is_allowed_reset_url, load_cached_reset_research, load_quota_dashboard,
    load_quota_dashboard_at, now_epoch_ms, parse_reset_schedule, parse_rfc3339_to_epoch_ms,
    propagate_provider_reset, quota_matrix_state_mtime_ms, refresh_quota_plugins,
    refresh_quota_plugins_only, research_provider_reset, restore_quota_account,
    cancel_scheduled_reset, revert_provider_reset, run_due_reset, set_manual_quota_override,
    set_quota_plugin_enabled, uninstall_quota_plugin,
};
pub use config::AppConfig;
pub use engine::{
    CoreEngine, CoreError, CoreEvent, LiveSystemServices, MergeResult, Result, Win32DpapiProtector,
};
pub use ipc::{CONTROL_PIPE_NAME, IpcCommand, IpcResponse, try_send_command_sync};
pub use mcp::{handle_mcp_request, handle_mcp_request_with_options, run_mcp_stdio, run_mcp_stdio_with_options};
pub use paste_stack::{PasteStack, PasteStackEntry};
pub use updater::{
    ApplyUpdateOptions, RELEASES_HTML_URL, REPO_HTML_URL, REPO_SLUG, SemVer, UpdateApplyResult,
    UpdateCheckResult, UpdateInstallMethod, UpdateSource, apply_cloud_update,
    atomic_swap_executable, check_for_updates, cleanup_stale_old_binary,
    cleanup_stale_old_binary_for, current_app_version, is_allowed_download_url,
    is_allowed_metadata_url, is_allowed_repo_html_url, is_newer_version, is_update_cache_stale,
    load_cached_update_status,
    parse_sha256sums, sha256_hex_bytes, sha256_hex_file, spawn_relaunch_after_update,
    verify_file_sha256, verify_pe_magic,
};
