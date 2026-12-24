mod accounts;
mod focus;
mod menu;
mod multiselect;
mod preview;
mod resize;
mod save_as;
mod sweep;
mod thumbnails;
mod motion;
mod long_image;
pub(crate) use resize::normal_size;
mod quota;
mod ui;
mod updater;

use crate::search_input::{SearchInput, SearchQueryChanged};
use crate::theme::Theme;
use accounts::{AccountsPage, AccountsState};
use focus::{HideReason, PopupFocusMachine};
use preview::ImagePreviewState;
use chrono::{Datelike, Local};
use clip_core::menu::{MenuKey as Key, MenuLayout, Section};
use clip_core::{CoreEngine, CoreEvent, LiveSystemServices, TotpCode};
use clip_store::auth_preview::{self, AuthPreview};
use clip_store::{
    ClipItem, FeedFilter, ItemKind, MatchReason, SearchQuickChip, SnippetRecord, StoreStats,
    TransformKind, decode_jwt_preview, expand_snippet_variables, suggested_transforms_for,
};
use multiselect::{ImageAction, MergeSeparator};
use clip_win32::caret::{compute_popup_rect, detect_caret_anchor};
use clip_win32::dwm::{
    configure_popup_hwnd, hide_popup_hwnd, hwnd_from_window_handle, query_hwnd_screen_rect,
    restore_foreground_hwnd, show_popup_hwnd, trim_working_set,
};
use clip_win32::hotkey::{
    PopupKeyAction, popup_key_receiver, set_outside_click_watch, set_popup_key_capture,
};
use clip_win32::policy::{
    SystemClipboardPolicyStatus, query_system_policy_status, set_autostart,
    set_user_windows_clipboard_history,
};
use clip_win32::process::capture_foreground_window;
use clip_win32::tray::{SystemTray, TrayAction};
use clip_win32::{SystemBackdrop, WindowSnapshot};
use gpui::{
    AnimationExt as _, AnimationPhase, AnyElement, App, ClickEvent, Context,
    CursorStyle, ElementId, Entity, FocusHandle, Focusable, FontWeight, IntoElement, KeyBinding,
    ListAlignment, ListState, MouseButton, MouseDownEvent, ObjectFit, Render, Rgba, Role,
    SharedString, SpringAnimation, SpringConfig, Subscription, Window, actions, div,
    img, list, prelude::*, px, rgba,
};
use menu::{category, menu_label};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const POPUP_WIDTH_LOGICAL: f32 = 362.0;
pub const POPUP_HEIGHT_LOGICAL: f32 = 497.0;
const TAB_TRACK_INSET: f32 = 2.0;
const PAGE_SIZE: usize = 256;

fn image_card_height(width: f32) -> f32 { (width * (160. / 408.)).clamp(140., 320.) }

struct PopupTooltip(&'static str, Theme);
impl Render for PopupTooltip {
    fn render(&mut self, _: &mut Window, _: &mut Context<Self>) -> impl IntoElement {
        ui::surface(self.1.panel_bg, self.1.border_strong, 7.).px(px(9.)).py(px(5.))
            .text_color(self.1.text_primary).text_size(px(11.)).font_family("Microsoft YaHei UI").child(self.0)
    }
}
fn tooltip(text: &'static str, theme: Theme) -> impl Fn(&mut Window, &mut App) -> gpui::AnyView {
    move |_, cx| cx.new(|_| PopupTooltip(text, theme)).into()
}

actions!(clip_popup, [
    SelectNext, SelectPrev, PasteSelected, PasteSelectedPlain, CopySelectedOnly, TogglePinSelected,
    ToggleMultiSelect, ToggleOnCtrlTap, DeleteSelected, ToggleSearch, ToggleWindowPin, DismissPopup,
    QuickSlot1, QuickSlot2, QuickSlot3, QuickSlot4, QuickSlot5, QuickSlot6, QuickSlot7, QuickSlot8, QuickSlot9,
]);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ActiveTab { All, Accounts, Pinned, Media, Shortcut(Key), Snippets, Vault }
#[derive(PartialEq, Eq)]
struct FeedKey(ActiveTab, FeedFilter, Option<Key>, String);

impl ActiveTab {
    fn label(&self) -> &'static str {
        match self {
            Self::All => "全部", Self::Accounts => "账号", Self::Pinned => "置顶",
            Self::Media => "图片与文件", Self::Shortcut(k) => menu_label(*k),
            Self::Snippets => "模板", Self::Vault => "保险箱",
        }
    }
    fn from_key(k: Key) -> Self {
        match k {
            Key::Accounts => Self::Accounts, Key::Pinned => Self::Pinned, Key::Media => Self::Media,
            Key::Vault => Self::Vault, Key::Snippets => Self::Snippets, other => Self::Shortcut(other),
        }
    }
    fn static_id(self) -> &'static str {
        match self {
            Self::All => "pill-all", Self::Accounts => "pill-accounts", Self::Pinned => "pill-pinned",
            Self::Media => "pill-media", Self::Snippets => "pill-snippets", Self::Vault => "pill-vault",
            Self::Shortcut(k) => match k {
                Key::Picture => "pill-pic", Key::Files => "pill-files", Key::Document => "pill-doc",
                Key::Pdf => "pill-pdf", Key::Sheet => "pill-sheet", Key::Slides => "pill-slides",
                Key::Video => "pill-video", Key::Audio => "pill-audio", Key::Archive => "pill-archive",
                Key::Code => "pill-code", _ => "pill-other",
            },
        }
    }
}

fn is_starter(s: &SnippetRecord) -> bool {
    matches!((s.title.as_str(), s.group_name.as_str(), s.template.as_str(), s.hotkey_slot),
        ("当前日期时间", "常用模板", "{{datetime}}", Some(1))
        | ("随机 UUID v4", "开发工具", "{{uuid}}", Some(2))
        | ("Markdown 代码块包裹当前剪贴板", "开发工具", "```\n{{clipboard}}\n```", Some(3)))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CardExpansion { Actions(i64) }

#[derive(Debug, Clone)]
enum UiBridgeMsg { Core(CoreEvent), Tray(TrayAction), PopupKey(PopupKeyAction) }

pub struct ClipboardPopup {
    engine: Arc<CoreEngine>,
    services: Option<Arc<LiveSystemServices>>,
    tray: Option<Arc<SystemTray>>,
    hwnd_raw: Option<isize>,
    theme: Theme,
    visible: bool,
    window_pinned: bool,
    preview_locked: bool,
    dialog_open: bool,
    saving_images: bool,
    sweep: Option<sweep::Sweep>,
    swept: bool,
    suppress_blur_until: Option<Instant>,
    prev_window: Option<WindowSnapshot>,
    focus: PopupFocusMachine,
    updater: updater::UpdaterState,

    focus_handle: FocusHandle,
    search_input: Entity<SearchInput>,
    custom_sep_input: Entity<SearchInput>,
    search_open: bool,
    search_query: String,
    search_epoch: u64,
    search_busy: bool,
    search_job: Option<gpui::Task<()>>,
    paging: bool,
    settings_open: bool,
    security_open: bool,
    more_open: bool,
    list_state: ListState,
    has_more: bool,
    clear_deadline: Option<Instant>,
    _subscriptions: Vec<Subscription>,

    active_tab: ActiveTab,
    feed_filter: FeedFilter,
    filter_open: bool,
    media_filter: Option<Key>,
    menu: MenuLayout,
    editor: Option<Section>,
    expanded: Option<CardExpansion>,
    folds: motion::Folds,
    feed_cache_key: Option<FeedKey>,
    feed_dirty: bool,
    tab_slide_dir: f32,
    multi_select: bool,
    selection_frame: Option<resize::SelectionFrame>,
    input_bounds: Option<clip_win32::RectI32>,
    ctrl_tap_armed: bool,
    selected_order: Vec<i64>,
    selection_cache: Option<multiselect::SelectionCache>,
    selection_dirty: bool,
    last_multi_anchor: Option<i64>,
    selection_scroll: Option<(i64, gpui::ListOffset)>,
    attachment_press: Option<gpui::Point<gpui::Pixels>>,
    image_action: ImageAction,
    merge_panel_open: bool,
    batch_more: bool,
    long_page: Option<long_image::Page>,
    long_gen: u64,
    capturing: bool,
    merge_sep: MergeSeparator,
    merge_dedup: bool,
    merge_preview_cache: Option<(String, usize, usize, usize)>,
    batch_delete_deadline: Option<Instant>,
    accounts: AccountsState,
    items: Vec<Arc<ClipItem>>,
    image_rows: Vec<usize>,
    snippets: Vec<SnippetRecord>,
    selected_idx: usize,
    selected_snippet_idx: usize,

    open_gen: u64, view_gen: u64, toast_gen: u64, preview_gen: u64,

    auth_cache: HashMap<i64, AuthPreview>,
    auth_totp_cache: HashMap<i64, (u64, TotpCode)>,
    search_chips_cache: Vec<SearchQuickChip>,
    search_chips_dirty: bool,
    match_reasons_cache: HashMap<(i64, u64), Vec<MatchReason>>,
    paste_stack_cache: Option<(usize, String)>,
    image_cache: HashMap<i64, thumbnails::Thumbnail>,
    image_dims: HashMap<i64, (u32, u32)>,
    image_pending: HashSet<i64>,
    image_failed: HashSet<i64>,
    image_clock: u64,
    time_labels: HashMap<(i64, bool), SharedString>,
    label_minute: i64,
    wheel: motion::Wheel,
    file_mtime_cache: HashMap<i64, Vec<Option<i64>>>,
    file_mtime_pending: HashSet<i64>,
    preview_image: Option<ImagePreviewState>,
    preview_saved_rect: Option<clip_win32::RectI32>,
    preview_window_size: Option<(f32, f32)>,
    window_drag: Option<resize::WindowDrag>,
    expanded_text_cache: Option<(i64, String)>,
    stats_cache: StoreStats,
    policy_status: SystemClipboardPolicyStatus,
    toast: Option<(String, bool, Instant)>,
}

impl ClipboardPopup {
    pub fn register_keybindings(cx: &mut App) {
        SearchInput::register_keybindings(cx);
        let (p, s) = (Some("ClipPopup"), Some("ClipSettings"));
        cx.bind_keys([
            KeyBinding::new("escape", DismissPopup, s), KeyBinding::new("ctrl-f", ToggleSearch, s), KeyBinding::new("ctrl-l", ToggleWindowPin, s),
            KeyBinding::new("down", SelectNext, p), KeyBinding::new("up", SelectPrev, p),
            KeyBinding::new("enter", PasteSelected, p), KeyBinding::new("shift-enter", PasteSelectedPlain, p),
            KeyBinding::new("ctrl-c", CopySelectedOnly, p), KeyBinding::new("ctrl-p", TogglePinSelected, p),
            KeyBinding::new("ctrl", ToggleOnCtrlTap, p), KeyBinding::new("ctrl-m", ToggleMultiSelect, p),
            KeyBinding::new("ctrl-f", ToggleSearch, p), KeyBinding::new("ctrl-l", ToggleWindowPin, p),
            KeyBinding::new("delete", DeleteSelected, p), KeyBinding::new("escape", DismissPopup, p),
            KeyBinding::new("alt-1", QuickSlot1, p), KeyBinding::new("alt-2", QuickSlot2, p), KeyBinding::new("alt-3", QuickSlot3, p),
            KeyBinding::new("alt-4", QuickSlot4, p), KeyBinding::new("alt-5", QuickSlot5, p), KeyBinding::new("alt-6", QuickSlot6, p),
            KeyBinding::new("alt-7", QuickSlot7, p), KeyBinding::new("alt-8", QuickSlot8, p), KeyBinding::new("alt-9", QuickSlot9, p),
        ]);
    }

    pub fn new(
        engine: Arc<CoreEngine>, services: Option<Arc<LiveSystemServices>>, tray: Option<Arc<SystemTray>>,
        start_visible: bool, window: &mut Window, cx: &mut Context<Self>,
    ) -> Self {
        let hwnd_raw = hwnd_from_window_handle(window);
        let cfg = engine.config();
        let theme = Theme::resolve(&cfg.theme_mode, cfg.follow_system_accent);
        if let Some(hwnd) = hwnd_raw {
            let _ = configure_popup_hwnd(hwnd, theme.is_dark, resolve_backdrop(&cfg.backdrop));
            if !start_visible { hide_popup_hwnd(hwnd); trim_working_set(); }
        }
        let search_input = cx.new(|cx| SearchInput::new("搜关键词 / 拼音(hyjy) / 橙色 色号 / 金额 >1000 / 昨天 微信", theme, cx));
        let custom_sep_input = cx.new(|cx| SearchInput::new_with_id("custom-sep-input", "自定义分隔符", "输入分隔符（如 | 或 \\n---\\n）", theme, cx));
        let auto_browser = clip_core::LoginBrowserMode::from_config_str(&cfg.auto_login_browser);
        let accounts = AccountsState::new(theme, auto_browser, cx);
        let mut subscriptions = vec![
            cx.subscribe_in(&search_input, window, |this, _, ev: &SearchQueryChanged, _, cx| {
                if !this.visible || !this.search_open || this.search_query == ev.0 { return; }
                this.search_query = ev.0.clone();
                if this.active_tab == ActiveTab::Accounts { cx.notify(); return; }
                this.selected_idx = 0; this.expanded = None; this.schedule_search(cx, true, false);
            }),
            cx.subscribe_in(&custom_sep_input, window, |this, _, _: &SearchQueryChanged, _, cx| {
                if this.multi_select && this.merge_panel_open { this.refresh_merge_preview(cx); cx.notify(); }
            }),
            cx.subscribe_in(&accounts.import_site_input, window, |this, _, _: &SearchQueryChanged, _, cx| {
                if this.active_tab == ActiveTab::Accounts { this.run_paste_import_parse(cx); cx.notify(); }
            }),
            cx.subscribe_in(&accounts.import_sep_input, window, |this, _, _: &SearchQueryChanged, _, cx| {
                if this.active_tab == ActiveTab::Accounts { this.run_paste_import_parse(cx); cx.notify(); }
            }),
            cx.subscribe_in(&accounts.totp_input, window, |this, _, _: &SearchQueryChanged, _, cx| {
                if this.active_tab == ActiveTab::Accounts { cx.notify(); }
            }),
            cx.observe_window_activation(window, |this, w, cx| this.handle_window_activation_change(w, cx)),
            cx.observe_window_bounds(window, |this, _, _| this.sync_outside_click_watch(None)),
        ];
        let weak = cx.weak_entity();
        window.on_window_should_close(cx, move |w, cx| { let _ = weak.update(cx, |t, cx| t.hide_popup(w, cx)); false });
        let focus_handle = cx.focus_handle();
        for inp in [
            &search_input, &custom_sep_input, &accounts.site_input, &accounts.user_input, &accounts.pass_input,
            &accounts.totp_input, &accounts.extra_link_input, &accounts.provider_input, &accounts.alias_input,
            &accounts.import_site_input, &accounts.import_sep_input, &accounts.master_input, &accounts.master_confirm_input,
        ] {
            let fh = inp.read(cx).focus_handle(cx);
            subscriptions.push(cx.on_focus_in(&fh, window, |this, w, cx| this.reconcile_focus_mode(w, cx)));
        }

        // Zero-CPU idle bridge: crossbeam -> async-channel -> GPUI foreground.
        let (ui_tx, ui_rx) = async_channel::bounded::<UiBridgeMsg>(128);
        let (core_rx, tray_rx, key_rx) = (engine.events().clone(), tray.as_ref().map(|t| t.receiver().clone()), popup_key_receiver());
        let _ = std::thread::Builder::new().name("rust-clip-ui-bridge".into()).spawn(move || {
            let send = |m| ui_tx.send_blocking(m).is_ok();
            loop {
                let ok = if let Some(ref trx) = tray_rx {
                    crossbeam_channel::select! {
                        recv(core_rx) -> m => m.map_or(false, |e| send(UiBridgeMsg::Core(e))),
                        recv(trx) -> m => m.map_or(false, |a| send(UiBridgeMsg::Tray(a))),
                        recv(key_rx) -> m => m.map_or(false, |a| send(UiBridgeMsg::PopupKey(a))),
                    }
                } else {
                    crossbeam_channel::select! {
                        recv(core_rx) -> m => m.map_or(false, |e| send(UiBridgeMsg::Core(e))),
                        recv(key_rx) -> m => m.map_or(false, |a| send(UiBridgeMsg::PopupKey(a))),
                    }
                };
                if !ok { break; }
            }
        });
        cx.spawn_in(window, async move |this, cx| {
            while let Ok(msg) = ui_rx.recv().await {
                if this.update_in(cx, |p, w, cx| p.handle_bridge_msg(msg, w, cx)).is_err() { break; }
            }
        }).detach();

        let list_state = ListState::new(0, ListAlignment::Top, px(320.));
        let weak = cx.weak_entity();
        list_state.set_scroll_handler(move |ev, _, cx| {
            if ev.visible_range.end.saturating_add(16) >= ev.count {
                let (weak, count) = (weak.clone(), ev.count);
                cx.defer(move |cx| {
                    let _ = weak.update(cx, |v, cx| {
                        if v.visible && v.items.len() == count && v.has_more { v.load_more(cx); }
                    });
                });
            }
        });
        let selected_order = engine.store().load_selection().unwrap_or_default();
        let updater = updater::UpdaterState::new(engine.data_dir());
        let mut popup = Self {
            menu: MenuLayout::load(engine.data_dir()), editor: None, engine, services, tray, hwnd_raw, theme,
            visible: start_visible, window_pinned: false, preview_locked: false, dialog_open: false, saving_images: false,
            sweep: None, swept: false, suppress_blur_until: start_visible.then(|| Instant::now() + Duration::from_millis(350)),
            prev_window: None, focus: PopupFocusMachine::new(start_visible), updater,
            focus_handle: focus_handle.clone(), search_input, custom_sep_input, search_query: String::new(),
            search_epoch: 0, search_busy: false, search_job: None, paging: false, search_open: false,
            settings_open: false, security_open: false, more_open: false, list_state, has_more: false,
            clear_deadline: None, _subscriptions: subscriptions, active_tab: ActiveTab::All,
            feed_filter: FeedFilter::default(), filter_open: false, media_filter: None, expanded: None,
            folds: motion::Folds::default(), feed_cache_key: None, feed_dirty: true, tab_slide_dir: 1.,
            multi_select: !selected_order.is_empty(), selection_frame: None, input_bounds: None, ctrl_tap_armed: false,
            selected_order, selection_cache: None, selection_dirty: true, last_multi_anchor: None,
            selection_scroll: None, attachment_press: None, image_action: ImageAction::Idle,
            merge_panel_open: false, batch_more: false, long_page: None, long_gen: 0, capturing: false,
            merge_sep: MergeSeparator::Newline, merge_dedup: false, merge_preview_cache: None,
            batch_delete_deadline: None, accounts, items: Vec::new(), image_rows: Vec::new(),
            snippets: Vec::new(), selected_idx: 0, selected_snippet_idx: 0,
            open_gen: 1, view_gen: 1, toast_gen: 1, preview_gen: 1,
            auth_cache: HashMap::new(), auth_totp_cache: HashMap::new(),
            search_chips_cache: Vec::new(), search_chips_dirty: true,
            match_reasons_cache: HashMap::new(), paste_stack_cache: None,
            image_cache: HashMap::new(), image_dims: HashMap::new(), image_pending: Default::default(),
            image_failed: Default::default(), image_clock: 0, time_labels: HashMap::new(), label_minute: 0,
            wheel: motion::Wheel::default(), file_mtime_cache: HashMap::new(), file_mtime_pending: Default::default(),
            preview_image: None, preview_saved_rect: None, preview_window_size: None, window_drag: None,
            expanded_text_cache: None, stats_cache: StoreStats::default(),
            policy_status: query_system_policy_status(), toast: None,
        };
        popup.refresh_paste_stack_cache();
        popup.start_quota_timer(cx);
        popup.refresh_snippets();
        if start_visible {
            popup.refresh_list_with_cx(cx);
            popup.refresh_stats();
            window.focus(&focus_handle, cx);
            popup.sync_outside_click_watch(None);
        } else {
            set_outside_click_watch(false, None);
            set_popup_key_capture(false);
        }
        popup
    }

    pub fn open_accounts_preview(&mut self, expand_limited: Option<&str>, plugins_open: bool, window: &mut Window, cx: &mut Context<Self>) {
        self.preview_locked = true;
        self.suppress_blur_until = Some(Instant::now() + Duration::from_secs(600));
        self.open_accounts_tab(window, cx);
        self.accounts.quota.plugins_open = plugins_open;
        if let Some(pid) = expand_limited && !self.accounts.quota.expanded_limited.iter().any(|x| x == pid) {
            self.accounts.quota.expanded_limited.push(pid.to_string());
        }
        self.sync_outside_click_watch(None);
        self.reconcile_focus_mode(window, cx);
        cx.notify();
    }

    fn sync_outside_click_watch(&self, fallback_rect: Option<(i32, i32, i32, i32)>) {
        let snap = self.focus_snapshot();
        set_popup_key_capture(snap.should_capture_popup_keys());
        if !snap.should_watch_outside_click() { set_outside_click_watch(false, None); return; }
        let rect = self.hwnd_raw.and_then(query_hwnd_screen_rect).map(|r| (r.left, r.top, r.right, r.bottom)).or(fallback_rect);
        set_outside_click_watch(rect.is_some(), rect);
    }

    fn apply_theme_from_config(&mut self, cx: &mut Context<Self>) {
        let cfg = self.engine.config();
        let next = Theme::resolve(&cfg.theme_mode, cfg.follow_system_accent);
        let dark_changed = next.is_dark != self.theme.is_dark;
        self.theme = next;
        self.search_input.update(cx, |i, cx| i.set_theme(next, cx));
        self.custom_sep_input.update(cx, |i, cx| i.set_theme(next, cx));
        self.accounts.set_theme(next, cx);
        if dark_changed && let Some(hwnd) = self.hwnd_raw {
            let _ = configure_popup_hwnd(hwnd, next.is_dark, resolve_backdrop(&cfg.backdrop));
        }
    }

    fn refresh_paste_stack_cache(&mut self) {
        let entries = self.engine.paste_stack_entries();
        self.paste_stack_cache = entries.first().map(|e| (entries.len(), compact_excerpt(&e.preview, 20)));
    }

    fn refresh_stats_async(&mut self, cx: &mut Context<Self>) {
        let (engine, open_gen, need_policy) = (Arc::clone(&self.engine), self.open_gen, self.settings_open);
        let task = cx.background_executor().spawn(async move {
            (engine.stats().ok(), need_policy.then(query_system_policy_status))
        });
        cx.spawn(async move |this, cx| {
            let (st, pol) = task.await;
            let _ = this.update(cx, |v, cx| {
                if v.open_gen != open_gen { return; }
                let mut changed = false;
                if let Some(s) = st { v.stats_cache = s; changed = true; }
                if let Some(p) = pol { v.policy_status = p; changed = true; }
                if changed && v.visible { cx.notify(); }
            });
        }).detach();
    }

    fn refresh_search_chips_if_dirty(&mut self) {
        if self.search_chips_dirty {
            self.search_chips_cache = self.engine.store().suggest_search_chips();
            self.search_chips_dirty = false;
        }
    }

    fn handle_bridge_msg(&mut self, msg: UiBridgeMsg, window: &mut Window, cx: &mut Context<Self>) {
        match msg {
            UiBridgeMsg::Core(ev) => match ev {
                CoreEvent::TogglePopup => if self.visible { self.hide_popup_with_reason(HideReason::ReturnToTarget, window, cx); } else { self.show_popup_at_caret(window, cx); },
                CoreEvent::ShowPopup => self.show_popup_at_caret(window, cx),
                CoreEvent::HidePopup => if self.visible && !self.window_pinned && !self.preview_locked { self.hide_popup_with_reason(HideReason::ExternalDismiss, window, cx); },
                CoreEvent::HistoryChanged => {
                    self.expanded_text_cache = None;
                    self.selection_dirty = true;
                    self.search_chips_dirty = true;
                    self.feed_dirty = true;
                    self.match_reasons_cache.clear();
                    if self.visible && !matches!(self.active_tab, ActiveTab::Accounts | ActiveTab::Snippets) {
                        self.schedule_search(cx, false, false);
                        self.refresh_stats_async(cx);
                    }
                }
                CoreEvent::PasteStackChanged { .. } => { self.refresh_paste_stack_cache(); cx.notify(); }
                CoreEvent::SyncAutoLogin { needs_desktop_prep } => self.sync_auto_login_from_engine(needs_desktop_prep, window, cx),
                CoreEvent::Toast { message, is_warning } => self.set_toast(message, is_warning, cx),
                CoreEvent::Quit => { set_outside_click_watch(false, None); set_popup_key_capture(false); cx.quit(); }
            },
            UiBridgeMsg::Tray(act) => self.handle_tray_action(act, window, cx),
            UiBridgeMsg::PopupKey(act) => self.handle_popup_key_action(act, window, cx),
        }
    }

    fn handle_tray_action(&mut self, act: TrayAction, window: &mut Window, cx: &mut Context<Self>) {
        match act {
            TrayAction::OpenPopup => self.show_popup_at_caret(window, cx),
            TrayAction::ToggleWinVTakeover => self.toggle_win_v_takeover(cx),
            TrayAction::TogglePauseCapture => self.toggle_capture_paused(cx),
            TrayAction::OpenMore => { self.show_popup_at_caret(window, cx); self.settings_open = true; self.more_open = true; cx.notify(); }
            TrayAction::ToggleStealthPaste => self.toggle_stealth_paste(cx),
            TrayAction::ToggleAutostart => self.toggle_autostart(cx),
            TrayAction::ToggleWindowsClipboardHistory => self.toggle_windows_history_policy(cx),
            TrayAction::ClearHotHistory => self.clear_hot_history(cx),
            TrayAction::Exit => { set_outside_click_watch(false, None); set_popup_key_capture(false); cx.quit(); }
        }
    }

    fn show_popup_at_caret(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.capturing { return; }
        self.release_long_page(cx);
        let prev = capture_foreground_window();
        if !self.visible || prev.as_ref().is_some_and(|p| Some(p.hwnd_raw) != self.hwnd_raw) {
            self.prev_window = prev.filter(|p| Some(p.hwnd_raw) != self.hwnd_raw);
        }
        self.engine.set_last_external_target(self.prev_window.clone());
        self.apply_theme_from_config(cx);
        self.cancel_search();
        self.feed_dirty = true;
        self.search_open = false; self.folds = motion::Folds::default();
        self.settings_open = false; self.security_open = false; self.more_open = false;
        self.editor = None; self.take_preview(cx); self.preview_saved_rect = None;
        self.selection_frame = None; self.input_bounds = None; self.window_drag = None;
        if !self.multi_select || matches!(self.active_tab, ActiveTab::Accounts | ActiveTab::Snippets) { self.active_tab = ActiveTab::All; }
        self.cancel_quota_bar_drag();
        self.leave_accounts_session(window, cx);
        self.prune_expired_quick_login();
        self.filter_open = false; self.expanded = None; self.attachment_press = None;
        self.merge_preview_cache = None; self.batch_delete_deadline = None; self.selected_idx = 0;
        self.open_gen = self.open_gen.wrapping_add(1);
        self.search_input.update(cx, |i, cx| i.clear(window, cx));
        self.refresh_paste_stack_cache();
        // Load feed asynchronously so Win+V shows immediately without stalling on SQLite/stats disk I/O.
        let (restore_scroll, open_gen) = (self.multi_select.then(|| self.selection_scroll.take()).flatten(), self.open_gen);
        let min_limit = restore_scroll.as_ref().map_or(PAGE_SIZE, |(_, pos)| (pos.item_ix + PAGE_SIZE).max(PAGE_SIZE));
        let load_epoch = self.search_epoch;
        let validate_sel = self.multi_select && self.selection_dirty && !self.selected_order.is_empty();
        let sel_ids = validate_sel.then(|| self.selected_order.clone());
        let (reader, engine) = (self.page_reader(0, min_limit), Arc::clone(&self.engine));
        let load_task = cx.background_executor().spawn(async move {
            let page = reader();
            let valid_sel = sel_ids.map(|ids| Self::check_selection(&engine, ids));
            (page, valid_sel)
        });
        cx.spawn(async move |this, cx| {
            let (page, valid_sel) = load_task.await;
            let _ = this.update(cx, |v, cx| {
                if !v.visible || v.open_gen != open_gen || v.search_epoch != load_epoch { return; }
                if let Some((before, ids)) = valid_sel && v.selected_order == before {
                    v.selection_dirty = false;
                    if ids.len() != v.selected_order.len() {
                        v.selected_order = ids; v.selection_cache = None; v.batch_delete_deadline = None; v.merge_preview_cache = None;
                        if v.selected_order.is_empty() { v.merge_panel_open = false; }
                    }
                }
                v.replace_feed(page);
                v.list_state.reset(v.items.len());
                v.selected_idx = v.selected_idx.min(v.items.len().saturating_sub(1));
                if let Some((id, mut pos)) = restore_scroll && let Some(ix) = v.items.iter().position(|it| it.id == id) {
                    pos.item_ix = ix; v.list_state.scroll_to(pos);
                }
                if v.multi_select && v.merge_panel_open { v.refresh_merge_preview(cx); }
                cx.notify();
            });
        }).detach();
        self.refresh_stats_async(cx);

        self.ctrl_tap_armed = false; self.sweep = None; self.swept = false; self.visible = true;
        self.ensure_quick_login_ticker(cx);
        self.maybe_check_updates_silently(cx);
        self.suppress_blur_until = Some(Instant::now() + Duration::from_millis(120));
        self.reconcile_focus_mode(window, cx);
        if let Some(hwnd) = self.hwnd_raw {
            let (generation, saved_size) = (self.open_gen, self.engine.config().popup_size);
            cx.spawn_in(window, async move |this, cx| {
                let Ok(Some(activate)) = this.update_in(cx, |v, _, _| (v.visible && v.open_gen == generation).then(|| v.focus.is_activated())) else { return; };
                let anchor = detect_caret_anchor();
                let (w, h) = resize::fit_size(saved_size, anchor.monitor_work_area, anchor.dpi);
                let rect = compute_popup_rect(&anchor, w, h);
                let shown = show_popup_hwnd(hwnd, rect.left, rect.top, rect.width(), rect.height(), activate);
                let _ = this.update_in(cx, |v, win, cx| {
                    if shown.is_ok() {
                        v.input_bounds = anchor.input_box;
                        v.sync_outside_click_watch(Some((rect.left, rect.top, rect.right, rect.bottom)));
                        win.refresh();
                    }
                    else { v.hide_popup_with_reason(HideReason::ExternalDismiss, win, cx); }
                });
            }).detach();
        }
        window.focus(&self.focus_handle, cx);
        cx.notify();
    }

    fn hide_popup(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.hide_popup_with_reason(HideReason::ReturnToTarget, window, cx);
    }

    fn hide_popup_with_reason(&mut self, reason: HideReason, window: &mut Window, cx: &mut Context<Self>) {
        self.end_sweep(cx);
        if self.visible && self.multi_select && !self.search_open {
            let pos = self.list_state.logical_scroll_top();
            self.selection_scroll = self.items.get(pos.item_ix).map(|it| (it.id, pos));
        }
        let fx = self.focus.on_hide(reason);
        set_outside_click_watch(false, None); set_popup_key_capture(false);
        let restore_target = fx.restore_target_foreground.then(|| self.prev_window.clone().or_else(|| self.engine.last_external_target())).flatten();
        if let Some(hwnd) = self.hwnd_raw {
            hide_popup_hwnd(hwnd);
            if let Some(win) = restore_target { let _ = restore_foreground_hwnd(win.hwnd_raw, win.pid, Some(hwnd)); }
        }
        if fx.reset_gpui_focus_to_root { window.focus(&self.focus_handle, cx); }
        self.ctrl_tap_armed = false; self.wheel.stop(); self.batch_more = false;
        self.release_long_page(cx);
        self.visible = false; self.window_pinned = false; self.toast = None; self.clear_deadline = None;
        self.cancel_search(); self.search_open = false; self.folds = motion::Folds::default();
        self.close_settings_security(window, cx);
        self.settings_open = false; self.more_open = false; self.editor = None; self.expanded = None;
        self.take_preview(cx); self.preview_saved_rect = None; self.selection_frame = None; self.window_drag = None;
        self.cancel_quota_bar_drag();
        self.leave_accounts_session(window, cx);
        self.attachment_press = None; self.merge_preview_cache = None; self.batch_delete_deadline = None;
        self.search_input.update(cx, |i, cx| i.clear(window, cx));
        self.selection_cache = None; self.time_labels.clear(); self.items.clear(); self.image_rows.clear();
        self.feed_cache_key = None; self.feed_dirty = true;
        self.list_state.reset(0); self.cool_thumbnails(cx);
        self.file_mtime_cache.clear(); self.file_mtime_pending.clear();
        self.auth_cache.clear(); self.auth_totp_cache.clear(); self.match_reasons_cache.clear();
        self.image_pending.clear(); self.image_failed.clear(); self.expanded_text_cache = None;
        cx.notify();
    }

    fn build_effective_query(&self, raw: &str) -> (String, bool) {
        let (prefix, vault) = match self.active_tab {
            ActiveTab::Pinned => ("pinned:true ", false),
            ActiveTab::Vault => ("vault:true ", true),
            _ => ("", false),
        };
        (format!("{prefix}{raw}").trim().to_string(), vault)
    }

    fn page_reader(&self, offset: usize, limit: usize) -> impl FnOnce() -> (Vec<Arc<ClipItem>>, bool) + Send + 'static + use<> {
        let (engine, tab, filter, media, text) = (self.engine.clone(), self.active_tab, self.feed_filter, self.media_filter, self.search_query.clone());
        let (query, vault) = self.build_effective_query(&text);
        move || {
            let (raw, store) = (text.as_str(), engine.store());
            let mut items = match tab {
                ActiveTab::All if filter.active() => store.filtered_feed(raw, filter, offset, limit + 1),
                ActiveTab::Media | ActiveTab::Shortcut(_) => {
                    let key = if let ActiveTab::Shortcut(k) = tab { Some(k) } else { media };
                    match key {
                        Some(Key::Files) => store.media_page(raw, Some(ItemKind::Files), offset, limit + 1),
                        Some(k) => store.category_page(raw, category(k), offset, limit + 1),
                        None => store.media_page(raw, None, offset, limit + 1),
                    }
                }
                _ => store.search_page(&query, offset, limit + 1, vault, true),
            }.unwrap_or_default();
            let more = items.len() > limit;
            items.truncate(limit);
            (items, more)
        }
    }

    fn replace_feed(&mut self, page: (Vec<Arc<ClipItem>>, bool)) {
        self.wheel.stop(); (self.items, self.has_more) = page;
        self.feed_cache_key = Some(self.feed_key());
        self.feed_dirty = false;
        self.image_rows.clear(); self.index_images_from(0);
    }

    fn index_images_from(&mut self, start: usize) {
        self.selection_cache = None;
        index_image_rows(&mut self.image_rows, start, self.items[start..].iter().map(|i| i.kind == ItemKind::Image || CoreEngine::is_single_image_file(i)));
    }

    fn check_selection(engine: &CoreEngine, ids: Vec<i64>) -> (Vec<i64>, Vec<i64>) {
        let valid = ids.iter().copied().filter(|&id| !matches!(engine.store().get_item_arc(id),
            Err(clip_store::StoreError::NotFound(_)))).collect();
        (ids, valid)
    }

    fn feed_key(&self) -> FeedKey {
        FeedKey(self.active_tab, self.feed_filter, self.media_filter, self.search_query.clone())
    }

    fn ensure_feed(&mut self, cx: &mut Context<Self>) {
        if self.feed_cache_key.as_ref() != Some(&self.feed_key()) {
            // Don't expose cards from a different tab (especially Vault) during an async read.
            self.items.clear();
            self.image_rows.clear();
            self.list_state.reset(0);
            self.has_more = false;
            self.feed_cache_key = None;
            self.feed_dirty = true;
        }
        if self.feed_dirty { self.schedule_search(cx, false, false); }
    }

    fn cancel_feed_job(&mut self) {
        self.feed_dirty |= self.search_busy;
        self.search_epoch = self.search_epoch.wrapping_add(1);
        self.search_job = None; self.search_busy = false; self.paging = false;
    }

    fn cancel_search(&mut self) {
        self.cancel_feed_job();
        self.search_query.clear(); self.match_reasons_cache.clear();
    }

    /// Unified async query/pagination path (zero sync SQLite hitches while typing or wheel scrolling).
    fn schedule_search(&mut self, cx: &mut Context<Self>, typing: bool, append: bool) {
        let old = self.items.len();
        if !append { self.search_epoch = self.search_epoch.wrapping_add(1); self.match_reasons_cache.clear(); }
        let (epoch, require_search) = (self.search_epoch, self.search_open);
        self.paging = append; self.search_busy = !append;
        let debounce_ms = if typing && !self.search_query.is_empty() { 75 } else { 0 };
        let validate = !append && self.multi_select && self.selection_dirty && !self.selected_order.is_empty();
        let selection = validate.then(|| (self.engine.clone(), self.selected_order.clone()));
        let read = self.page_reader(if append { old.saturating_sub(1) } else { 0 }, PAGE_SIZE + usize::from(append));
        let exec = cx.background_executor().clone();
        self.search_job = Some(cx.spawn(async move |this, cx| {
            if debounce_ms > 0 { exec.timer(Duration::from_millis(debounce_ms)).await; }
            let ((rows, more), checked) = exec.spawn(async move {
                let checked = selection.map(|(engine, ids)| Self::check_selection(&engine, ids));
                (read(), checked)
            }).await;
            let _ = this.update(cx, |v, cx| {
                if v.search_epoch != epoch || !v.visible || (require_search && !v.search_open) { return; }
                v.search_busy = false; v.paging = false;
                if let Some((ids, valid)) = checked && ids == v.selected_order {
                    v.selection_dirty = false;
                    if ids != valid {
                        v.selected_order = valid;
                        v.selection_cache = None; v.batch_delete_deadline = None; v.merge_preview_cache = None;
                        if v.selected_order.is_empty() { v.merge_panel_open = false; }
                        else if v.merge_panel_open { v.refresh_merge_preview(cx); }
                    }
                }
                if append {
                    if old != v.items.len() || rows.first().map(|i| i.id) != v.items.last().map(|i| i.id) {
                        v.refresh_list_with_cx(cx); return;
                    }
                    v.items.extend(rows.into_iter().skip(1));
                    v.index_images_from(old);
                    v.list_state.splice(old..old, v.items.len() - old);
                } else {
                    let same = rows.len() == v.items.len() && rows.iter().zip(&v.items).all(|(a, b)| a.id == b.id);
                    v.replace_feed((rows, more));
                    if !same { v.list_state.reset(v.items.len()); }
                    if typing && !v.items.is_empty() { v.list_state.scroll_to_reveal_item(0); }
                    v.selected_idx = v.selected_idx.min(v.items.len().saturating_sub(1));
                }
                v.has_more = more; cx.notify();
            });
        }));
    }

    fn refresh_list_with_cx(&mut self, cx: &mut Context<Self>) {
        if matches!(self.active_tab, ActiveTab::Accounts | ActiveTab::Snippets) {
            self.feed_dirty = true;
            return;
        }
        if self.multi_select && self.selection_dirty && !self.selected_order.is_empty() {
            self.selection_dirty = false;
            let old_len = self.selected_order.len();
            self.selected_order.retain(|id| !matches!(self.engine.store().get_item_arc(*id), Err(clip_store::StoreError::NotFound(_))));
            if self.selected_order.len() != old_len {
                self.selection_cache = None; self.batch_delete_deadline = None; self.merge_preview_cache = None;
                if self.selected_order.is_empty() { self.merge_panel_open = false; }
                else if self.merge_panel_open { self.refresh_merge_preview(cx); }
            }
        }
        if self.search_open { self.schedule_search(cx, false, false); return; }
        self.cancel_feed_job();
        self.replace_feed(self.page_reader(0, PAGE_SIZE)());
        self.list_state.reset(self.items.len());
        self.selected_idx = self.selected_idx.min(self.items.len().saturating_sub(1));
    }

    fn load_more(&mut self, cx: &mut Context<Self>) {
        if self.search_busy || self.paging || !self.has_more || matches!(self.active_tab, ActiveTab::Accounts | ActiveTab::Snippets) { return; }
        self.schedule_search(cx, false, true);
    }

    fn refresh_snippets(&mut self) {
        if let Ok(list) = self.engine.store().list_snippets() {
            self.snippets = list.into_iter().filter(|s| !is_starter(s)).collect();
            if self.selected_snippet_idx >= self.snippets.len() { self.selected_snippet_idx = self.snippets.len().saturating_sub(1); }
        }
    }

    fn refresh_stats(&mut self) {
        if let Ok(st) = self.engine.stats() { self.stats_cache = st; }
        if self.settings_open { self.policy_status = query_system_policy_status(); }
    }

    fn set_toast(&mut self, message: impl Into<String>, is_warning: bool, cx: &mut Context<Self>) {
        self.toast_gen = self.toast_gen.wrapping_add(1);
        let (generation, delay) = (self.toast_gen, cx.background_executor().timer(Duration::from_secs(3)));
        cx.spawn(async move |this, cx| {
            delay.await;
            let _ = this.update(cx, |v, cx| { if v.toast_gen == generation { v.toast = None; cx.notify(); } });
        }).detach();
        self.toast = Some((message.into(), is_warning, Instant::now() + Duration::from_secs(3)));
        cx.notify();
    }

    fn resolve_file_mtimes(&mut self, item: &Arc<ClipItem>, cx: &mut Context<Self>) -> Vec<Option<i64>> {
        let count = item.file_entries.len().min(3);
        let direct: Vec<Option<i64>> = item.file_entries.iter().take(count).map(|f| f.modified_at_ms).collect();
        if count == 0 || direct.iter().all(|m| m.is_some()) { return direct; }
        if let Some(cached) = self.file_mtime_cache.get(&item.id) {
            return direct.into_iter().enumerate().map(|(i, m)| m.or_else(|| cached.get(i).copied().flatten())).collect();
        }
        let id = item.id;
        if self.file_mtime_pending.len() < 4 && self.file_mtime_pending.insert(id) {
            let paths: Vec<String> = item.file_entries.iter().take(count).map(|f| f.original_path.clone()).collect();
            let generation = self.open_gen;
            let task = cx.background_executor().spawn(async move {
                paths.iter().map(|p| clip_store::probe_local_mtime_ms(std::path::Path::new(p))).collect::<Vec<_>>()
            });
            cx.spawn(async move |this, cx| {
                let probed = task.await;
                let _ = this.update(cx, |v, cx| {
                    if !v.visible || v.open_gen != generation { return; }
                    v.file_mtime_pending.remove(&id);
                    if v.file_mtime_cache.len() >= 128 { v.file_mtime_cache.clear(); }
                    v.file_mtime_cache.insert(id, probed); cx.notify();
                });
            }).detach();
        }
        direct
    }

    fn load_full_text_cached(&mut self, item: &ClipItem) -> String {
        if let Some((cid, ref txt)) = self.expanded_text_cache && cid == item.id { return txt.clone(); }
        let full = self.engine.load_item_text(item).unwrap_or_else(|_| item.preview_text.clone());
        let trimmed: String = full.chars().take(1800).collect();
        self.expanded_text_cache = Some((item.id, trimmed.clone()));
        trimmed
    }

    fn cached_totp(&mut self, id: i64, secret: &str) -> Option<TotpCode> {
        let now_s = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs();
        if let Some((slot, cached)) = self.auth_totp_cache.get_mut(&id) {
            let period = cached.period.max(1);
            if now_s / period == *slot {
                cached.remaining_secs = period - (now_s % period);
                return Some(cached.clone());
            }
        }
        let code = clip_core::compute_totp_now(secret)?;
        let period = code.period.max(1);
        if self.auth_totp_cache.len() >= 32 { self.auth_totp_cache.clear(); }
        self.auth_totp_cache.insert(id, (now_s / period, code.clone()));
        Some(code)
    }

    fn toggle_search_bar(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.security_open { self.close_settings_security(window, cx); }
        self.settings_open = false; self.more_open = false; self.editor = None;
        if self.active_tab == ActiveTab::Snippets && !self.search_open { self.active_tab = ActiveTab::All; self.refresh_list_with_cx(cx); }
        self.search_open = !self.search_open;
        if self.search_open {
            self.refresh_search_chips_if_dirty();
            let fh = self.search_input.read(cx).focus_handle(cx);
            window.focus(&fh, cx);
        } else {
            self.cancel_search();
            self.search_input.update(cx, |i, cx| i.clear(window, cx));
            self.refresh_list_with_cx(cx);
            window.focus(&self.focus_handle, cx);
        }
        self.reconcile_focus_mode(window, cx); cx.notify();
    }

    fn on_toggle_search(&mut self, _: &ToggleSearch, w: &mut Window, cx: &mut Context<Self>) { self.toggle_search_bar(w, cx); }

    fn set_window_pinned(&mut self, pinned: bool, cx: &mut Context<Self>) {
        self.window_pinned = pinned; self.sync_outside_click_watch(None);
        self.set_toast(if pinned { "已钉住浮窗 · 可自由拖放并连续粘贴" } else { "已取消钉住 · 点击窗外或粘贴后自动收起" }, false, cx);
    }

    fn on_toggle_window_pin(&mut self, _: &ToggleWindowPin, _: &mut Window, cx: &mut Context<Self>) { self.set_window_pinned(!self.window_pinned, cx); }

    fn set_theme_mode(&mut self, mode: &str, cx: &mut Context<Self>) {
        let m = mode.to_string();
        self.engine.update_config(|c| { c.theme_mode = m.clone(); c.dark_mode = m != "light"; });
        self.apply_theme_from_config(cx);
        self.set_toast(match mode { "light" => "已切换至浅色主题", "system" => "已跟随 Windows 主题", _ => "已切换至深色主题" }, false, cx);
    }

    fn quick_toggle_dark_light(&mut self, cx: &mut Context<Self>) {
        self.set_theme_mode(if self.theme.is_dark { "light" } else { "dark" }, cx);
    }

    fn select_next(&mut self, _: &SelectNext, w: &mut Window, cx: &mut Context<Self>) {
        if self.preview_image.is_some() { self.step_image_preview(1, w, cx); return; }
        if self.active_tab == ActiveTab::Snippets {
            if !self.snippets.is_empty() { self.selected_snippet_idx = (self.selected_snippet_idx + 1) % self.snippets.len(); cx.notify(); }
            return;
        }
        if !self.items.is_empty() {
            if self.has_more && self.selected_idx + 1 >= self.items.len().saturating_sub(4) { self.load_more(cx); }
            self.selected_idx = (self.selected_idx + 1) % self.items.len();
            self.wheel.stop(); self.list_state.scroll_to_reveal_item(self.selected_idx); cx.notify();
        }
    }

    fn select_prev(&mut self, _: &SelectPrev, w: &mut Window, cx: &mut Context<Self>) {
        if self.preview_image.is_some() { self.step_image_preview(-1, w, cx); return; }
        if self.active_tab == ActiveTab::Snippets {
            if !self.snippets.is_empty() { self.selected_snippet_idx = if self.selected_snippet_idx == 0 { self.snippets.len() - 1 } else { self.selected_snippet_idx - 1 }; cx.notify(); }
            return;
        }
        if !self.items.is_empty() {
            self.selected_idx = if self.selected_idx == 0 { self.items.len() - 1 } else { self.selected_idx - 1 };
            self.wheel.stop(); self.list_state.scroll_to_reveal_item(self.selected_idx); cx.notify();
        }
    }

    fn paste_selected(&mut self, _: &PasteSelected, w: &mut Window, cx: &mut Context<Self>) {
        if self.search_input.read(cx).composing() || self.custom_sep_input.read(cx).composing() || self.accounts.any_composing(cx) { return; }
        if let Some(prev) = self.take_preview(cx) {
            self.window_drag = None;
            if self.window_pinned { self.restore_normal_popup_rect(w, cx); } else { self.preview_saved_rect = None; }
            self.execute_paste_item(prev.id, None, w, cx); return;
        }
        if self.active_tab == ActiveTab::Accounts || (self.settings_open && self.security_open) {
            if self.accounts.needs_unlock { self.trigger_unlock_accounts(w, cx); }
            return;
        }
        if self.multi_select && !self.selected_order.is_empty() && self.active_tab != ActiveTab::Snippets {
            if self.selection_summary().supports_image_batch() { self.execute_image_batch(false, w, cx); } else { self.execute_merge_action(false, w, cx); }
            return;
        }
        if self.search_busy {
            self.search_epoch = self.search_epoch.wrapping_add(1); self.search_job = None; self.search_busy = false;
            self.replace_feed(self.page_reader(0, PAGE_SIZE)()); self.list_state.reset(self.items.len());
            self.selected_idx = self.selected_idx.min(self.items.len().saturating_sub(1));
        }
        if self.active_tab == ActiveTab::Snippets {
            if let Some(s) = self.snippets.get(self.selected_snippet_idx).cloned() { self.execute_paste_snippet(&s, w, cx); }
            return;
        }
        if let Some(it) = self.items.get(self.selected_idx).cloned() { self.execute_paste_item(it.id, None, w, cx); }
    }

    fn paste_selected_plain(&mut self, _: &PasteSelectedPlain, w: &mut Window, cx: &mut Context<Self>) {
        if let Some(it) = self.items.get(self.selected_idx).cloned() { self.execute_paste_item(it.id, Some(TransformKind::PlainText), w, cx); }
    }

    fn copy_item(&self, id: i64, cx: &mut Context<Self>) {
        let engine = self.engine.clone();
        let task = cx.background_executor().spawn(async move { engine.copy_only(id, None) });
        cx.spawn(async move |this, cx| {
            let res = task.await;
            let _ = this.update(cx, |v, cx| match res { Ok(()) => v.set_toast("已复制到剪贴板", false, cx), Err(e) => v.set_toast(format!("复制失败 {e}"), true, cx) });
        }).detach();
    }

    fn copy_selected_only(&mut self, _: &CopySelectedOnly, w: &mut Window, cx: &mut Context<Self>) {
        if let Some(ref prev) = self.preview_image { self.copy_item_as_image(prev.item.id, cx); return; }
        if self.multi_select && !matches!(self.active_tab, ActiveTab::Accounts | ActiveTab::Snippets) && self.selection_summary().supports_image_batch() {
            self.execute_image_batch(true, w, cx); return;
        }
        if let Some(it) = self.items.get(self.selected_idx).cloned() { self.copy_item(it.id, cx); }
    }

    fn toggle_pin_item_fast(&mut self, item_id: i64, new_pin: bool, cx: &mut Context<Self>) {
        if let Some(slot) = self.items.iter_mut().find(|it| it.id == item_id) {
            Arc::make_mut(slot).pinned = new_pin;
        }
        self.selection_cache = None;
        cx.notify();
        let (engine, open_gen) = (Arc::clone(&self.engine), self.open_gen);
        let task = cx.background_executor().spawn(async move { engine.store().set_pinned(item_id, new_pin) });
        cx.spawn(async move |this, cx| {
            let res = task.await;
            let _ = this.update(cx, |v, cx| {
                if res.is_err() { v.set_toast("置顶状态保存失败", true, cx); }
                if v.visible && v.open_gen == open_gen && (v.active_tab == ActiveTab::Pinned || res.is_err()) {
                    v.refresh_list_with_cx(cx); cx.notify();
                }
            });
        }).detach();
    }

    fn toggle_pin_selected(&mut self, _: &TogglePinSelected, _: &mut Window, cx: &mut Context<Self>) {
        if let Some(it) = self.items.get(self.selected_idx).cloned() {
            let np = !it.pinned;
            self.toggle_pin_item_fast(it.id, np, cx);
            self.set_toast(if np { "已置顶收藏" } else { "已取消置顶" }, false, cx);
        }
    }

    fn can_toggle_on_ctrl(&self) -> bool {
        self.visible && !self.settings_open && self.preview_image.is_none() && !self.dialog_open
            && self.image_action == ImageAction::Idle && self.editor.is_none()
            && !matches!(self.active_tab, ActiveTab::Accounts | ActiveTab::Snippets)
    }

    fn toggle_multi_select(&mut self, _: &ToggleMultiSelect, w: &mut Window, cx: &mut Context<Self>) { self.toggle_multi_select_mode(w, cx); }

    fn delete_selected(&mut self, _: &DeleteSelected, _: &mut Window, cx: &mut Context<Self>) {
        if let Some(it) = self.items.get(self.selected_idx).cloned() && self.engine.store().delete_item(it.id).is_ok() {
            self.forget_thumbnail(it.id, cx); self.file_mtime_cache.remove(&it.id);
            if self.preview_image.as_ref().is_some_and(|p| p.item.id == it.id) { self.take_preview(cx); }
            self.expanded = None; self.selection_dirty = true;
            self.refresh_list_with_cx(cx); self.refresh_stats_async(cx); self.set_toast("已删除条目", false, cx);
        }
    }

    fn dismiss_popup(&mut self, _: &DismissPopup, w: &mut Window, cx: &mut Context<Self>) {
        if self.preview_image.is_some() { self.close_image_preview(w, cx); return; }
        if self.more_open && self.editor.take().is_some() { cx.notify(); return; }
        if self.settings_open {
            if self.security_open { self.close_settings_security(w, cx); return; }
            self.settings_open = false; self.more_open = false; self.editor = None;
            self.view_gen = self.view_gen.wrapping_add(1); cx.notify(); return;
        }
        if self.active_tab == ActiveTab::Accounts && !matches!(self.accounts.page, AccountsPage::List) {
            self.accounts.clear_sensitive_inputs(w, cx); self.accounts.page = AccountsPage::List; cx.notify(); return;
        }
        if self.expanded.take().is_some() { cx.notify(); return; }
        if self.merge_panel_open || self.batch_more { self.merge_panel_open = false; self.batch_more = false; cx.notify(); return; }
        if self.multi_select && !matches!(self.active_tab, ActiveTab::Accounts | ActiveTab::Snippets) { self.hide_popup(w, cx); return; }
        if self.filter_open { self.filter_open = false; cx.notify(); return; }
        if self.search_open { self.toggle_search_bar(w, cx); return; }
        self.hide_popup(w, cx);
    }

    fn trigger_quick_slot(&mut self, slot: u8, w: &mut Window, cx: &mut Context<Self>) {
        if let Ok(Some(it)) = self.engine.store().find_by_hotkey_slot(slot) { self.execute_paste_item(it.id, None, w, cx); return; }
        if let Some(s) = self.snippets.iter().find(|s| s.hotkey_slot == Some(slot)).cloned() { self.execute_paste_snippet(&s, w, cx); return; }
        if let Some(it) = self.items.get((slot - 1) as usize).cloned() { self.execute_paste_item(it.id, None, w, cx); }
    }

    fn execute_paste_item(&mut self, item_id: i64, transform: Option<TransformKind>, w: &mut Window, cx: &mut Context<Self>) {
        let target = self.resolve_paste_target();
        self.prepare_window_for_paste(target.as_ref(), w, cx);
        let engine = Arc::clone(&self.engine);
        std::thread::spawn(move || {
            if let Err(e) = engine.paste_item(item_id, target.as_ref(), transform, None) {
                engine.emit(CoreEvent::Toast { message: format!("粘贴失败: {e}"), is_warning: true });
            }
        });
    }

    fn execute_paste_snippet(&mut self, snip: &SnippetRecord, w: &mut Window, cx: &mut Context<Self>) {
        let (target, snip, engine) = (self.resolve_paste_target(), snip.clone(), Arc::clone(&self.engine));
        self.prepare_window_for_paste(target.as_ref(), w, cx);
        std::thread::spawn(move || {
            if let Err(e) = engine.paste_snippet(&snip, target.as_ref()) {
                engine.emit(CoreEvent::Toast { message: format!("模板粘贴失败: {e}"), is_warning: true });
            }
        });
    }

    pub(super) fn execute_paste_raw_text(&mut self, text: String, w: &mut Window, cx: &mut Context<Self>) {
        let target = self.resolve_paste_target();
        self.prepare_window_for_paste(target.as_ref(), w, cx);
        std::thread::spawn(move || {
            if clip_win32::clipboard::write_plain_text(&text, true).is_ok() && let Some(win) = target.as_ref() {
                let _ = clip_win32::paste::restore_focus_and_paste(win, None);
            }
        });
    }

    fn toggle_win_v_takeover(&mut self, cx: &mut Context<Self>) {
        let mut next = false;
        self.engine.update_config(|c| { c.intercept_win_v = !c.intercept_win_v; next = c.intercept_win_v; });
        if let Some(svc) = &self.services { svc.hotkey.set_intercept_win_v(next); }
        if let Some(t) = &self.tray { t.state().win_v_takeover.store(next, Ordering::Release); }
        self.set_toast(if next { "已接管 Win + V" } else { "已还原原生 Win + V" }, false, cx);
    }

    fn toggle_capture_paused(&mut self, cx: &mut Context<Self>) {
        if clip_win32::clipboard::accounts_active() { self.set_toast("账号窗口开启期间暂停记录", false, cx); return; }
        let mut paused = false;
        self.engine.update_config(|c| { c.capture_paused = !c.capture_paused; paused = c.capture_paused; });
        if let Some(svc) = &self.services { svc.clipboard.set_paused(paused); }
        if let Some(t) = &self.tray { t.state().capture_paused.store(paused, Ordering::Release); }
        self.set_toast(if paused { "已暂停记录" } else { "已恢复记录" }, false, cx);
    }

    fn toggle_stealth_paste(&mut self, cx: &mut Context<Self>) {
        let mut on = false;
        self.engine.update_config(|c| { c.stealth_paste = !c.stealth_paste; on = c.stealth_paste; });
        if let Some(t) = &self.tray { t.state().stealth_paste.store(on, Ordering::Release); }
        self.set_toast(if on { "已开启无痕粘贴" } else { "已关闭无痕粘贴" }, false, cx);
    }

    fn toggle_autostart(&mut self, cx: &mut Context<Self>) {
        let target = !self.policy_status.autostart_enabled;
        match set_autostart(target, None) {
            Ok(()) => {
                self.policy_status = query_system_policy_status();
                if let Some(t) = &self.tray { t.state().autostart.store(target, Ordering::Release); }
                self.set_toast(if target { "已开启开机静默驻留" } else { "已关闭开机自启" }, false, cx);
            }
            Err(e) => self.set_toast(format!("自启设置失败: {e}"), true, cx),
        }
    }

    fn toggle_windows_history_policy(&mut self, cx: &mut Context<Self>) {
        let enable = self.policy_status.hkcu_enable_clipboard_history == Some(0);
        match set_user_windows_clipboard_history(enable) {
            Ok(()) => {
                self.policy_status = query_system_policy_status();
                if let Some(t) = &self.tray { t.state().windows_history_disabled.store(!enable, Ordering::Release); }
                self.set_toast(if enable { "已还原 Windows 原生历史收集" } else { "已关闭系统原生历史收集" }, false, cx);
            }
            Err(e) => self.set_toast(format!("策略切换失败: {e}"), true, cx),
        }
    }

    fn clear_hot_history(&mut self, cx: &mut Context<Self>) {
        if !self.clear_deadline.take().is_some_and(|d| d > Instant::now()) {
            self.clear_deadline = Some(Instant::now() + Duration::from_secs(3));
            self.set_toast("再次点击确认清空 · 保留置顶和保险箱", true, cx); return;
        }
        if let Ok(removed) = self.engine.store().clear_hot_history() {
            self.engine.collect_unused(); self.selection_dirty = true;
            self.refresh_list_with_cx(cx); self.refresh_stats_async(cx);
            self.set_toast(format!("已清空 {removed} 条热历史（保留置顶与保险箱）"), false, cx);
        }
    }

    fn render_top_bar(&mut self, theme: Theme, cx: &mut Context<Self>) -> impl IntoElement {
        let total = self.stats_cache.total_items;
        let hdr_btn = |id: &'static str, path: &'static str, active: bool, danger: bool| {
            let hint = match id {
                "hdr-multi" if active => "退出多选模式 · 轻按 Ctrl", "hdr-multi" => "多选与合并粘贴 · 轻按 Ctrl",
                "hdr-longshot" => "滚动长截图", "hdr-more" => "菜单设置", "hdr-search" => "搜索历史 · Ctrl+F",
                "hdr-pin" if active => "取消钉住 · Ctrl+L", "hdr-pin" => "钉住浮窗，连续粘贴 · Ctrl+L",
                "hdr-theme" if theme.is_dark => "切换到浅色主题", "hdr-theme" => "切换到深色主题",
                "hdr-settings" if active => "返回剪贴板", "hdr-settings" => "设置与存储", _ => "隐藏浮窗 · Win+V",
            };
            let fg = if active { theme.accent } else { theme.text_secondary };
            ui::role_btn(id, hint).tooltip(tooltip(hint, theme)).size(px(25.)).rounded(px(7.))
                .bg(if active { theme.accent_soft } else { rgba(0) })
                .border_1().border_color(if active { theme.border_accent } else { rgba(0) })
                .hover(move |s| if danger { s.bg(theme.danger_soft).text_color(theme.danger) } else { s.bg(theme.pill_active).text_color(theme.text_primary) })
                .active(move |s| s.bg(theme.card_active))
                .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                .child(ui::ico(path, 15.5, fg))
        };

        ui::row_between(6.).id("drag-titlebar").h(px(49.)).flex_shrink_0().px(px(12.)).bg(theme.header_bg)
            .cursor(CursorStyle::OpenHand)
            .on_mouse_down(MouseButton::Left, cx.listener(|t, ev: &MouseDownEvent, w, cx| { cx.stop_propagation(); t.start_window_drag(resize::DragMode::Move, ev, w, cx); }))
            .child(ui::row(7.)
                .child(div().size(px(27.)).rounded(px(8.)).bg(theme.accent).flex().items_center().justify_center().child(ui::ico("icons/brand.svg", 17., theme.text_on_accent)))
                .child(ui::txt_w("剪贴板", 15., FontWeight::BOLD, theme.text_primary))
                .child(ui::mono(format!("{total}"), 10.5, if total > 25 { theme.accent } else { theme.text_muted })
                    .px(px(6.5)).py(px(1.5)).rounded(px(99.)).bg(if total > 25 { theme.accent_soft } else { theme.pill_active }).font_weight(FontWeight::SEMIBOLD))
                .children(self.render_header_update_badge(theme, cx)))
            .child(ui::row(2.5)
                .child(hdr_btn("hdr-multi", "icons/check-square.svg", self.multi_select && !self.settings_open, false).on_click(cx.listener(|t, _, w, cx| t.toggle_multi_select_mode(w, cx))))
                .child(hdr_btn("hdr-longshot", "icons/longshot.svg", false, false).on_click(cx.listener(|t, _, w, cx| t.start_scroll_capture(w, cx))))
                .children(self.menu.tools.iter().map(|&tool| {
                    let (id, path, on) = match tool {
                        Key::Search => ("hdr-search", "icons/search.svg", self.search_open),
                        Key::Pin => ("hdr-pin", if self.window_pinned { "icons/pin-filled.svg" } else { "icons/pin.svg" }, self.window_pinned),
                        Key::Theme => ("hdr-theme", if theme.is_dark { "icons/sun.svg" } else { "icons/moon.svg" }, false),
                        Key::Settings => ("hdr-settings", "icons/sliders.svg", self.settings_open && !self.more_open && self.editor.is_none()),
                        _ => ("hdr-more", "icons/more.svg", self.editor.is_some()),
                    };
                    hdr_btn(id, path, on, false).on_click(cx.listener(move |t, _, w, cx| match tool {
                        Key::Search => t.toggle_search_bar(w, cx),
                        Key::Pin => t.set_window_pinned(!t.window_pinned, cx),
                        Key::Theme => t.quick_toggle_dark_light(cx),
                        Key::Settings | Key::More => {
                            if t.search_open { t.toggle_search_bar(w, cx); }
                            if t.active_tab == ActiveTab::Accounts { t.pause_accounts_session(w, cx); t.active_tab = ActiveTab::All; t.ensure_feed(cx); }
                            if t.security_open { t.close_settings_security(w, cx); }
                            let is_menu = tool == Key::More;
                            let same = t.settings_open && t.editor.is_some() == is_menu && (is_menu || !t.more_open);
                            t.settings_open = !same; t.more_open = false;
                            t.editor = (is_menu && !same).then_some(Section::Main);
                            t.clear_deadline = None; t.view_gen = t.view_gen.wrapping_add(1);
                            if t.settings_open && !is_menu { t.refresh_stats_async(cx); t.maybe_check_updates_silently(cx); }
                            cx.notify();
                        }
                        _ => {}
                    }))
                }))
                .child(hdr_btn("hdr-close", "icons/x.svg", false, true).on_click(cx.listener(|t, _, w, cx| t.hide_popup(w, cx)))))
    }

    fn render_spring_search_bar(&mut self, window: &Window, theme: Theme, cx: &mut Context<Self>) -> impl IntoElement {
        if !self.folds.search.mounted() { return div().h(px(0.)).overflow_hidden().into_any_element(); }
        let show_chips = self.active_tab != ActiveTab::Accounts;
        if show_chips && self.search_open { self.refresh_search_chips_if_dirty(); }
        let open_h = if self.active_tab != ActiveTab::Accounts { 72. } else { 44. };
        let chips = if show_chips { self.search_chips_cache.clone() } else { Vec::new() };
        let active_tokens: Vec<&str> = self.search_query.split_whitespace().collect();
        let (search_input, search_focus) = (self.search_input.clone(), self.search_input.clone());
        let focused = search_input.read(cx).focus_handle(cx).is_focused(window);
        let content = div().w_full().overflow_hidden().px(px(12.))
            .child(ui::row(8.).mt(px(8.)).h(px(34.)).px(px(10.)).rounded(px(9.5)).bg(theme.panel_bg).border_1()
                .border_color(if focused { theme.border_accent } else { theme.border_strong })
                .child(ui::row(8.).id("search-bar-focus-wrap").flex_1().h_full().min_w_0().cursor(CursorStyle::IBeam)
                    .on_mouse_down(MouseButton::Left, cx.listener(move |t, _, w, cx| {
                        t.reconcile_focus_mode(w, cx); let fh = search_focus.read(cx).focus_handle(cx); w.focus(&fh, cx); w.prevent_default();
                    }))
                    .child(ui::ico("icons/search.svg", 13.5, theme.accent)).child(search_input))
                .child(ui::icon_btn("btn-close-search", 20., "icons/x.svg", 12., theme.text_muted, theme.pill_active)
                    .on_click(cx.listener(|t, _, w, cx| t.toggle_search_bar(w, cx)))))
            .when(!chips.is_empty(), |el| el.child(ui::row(4.5).id("search-quick-chips").mt(px(5.)).h(px(23.)).w_full().overflow_x_scroll()
                .children(chips.into_iter().enumerate().map(|(ix, chip)| {
                    let tok = chip.query;
                    let on = active_tokens.iter().any(|t| t.eq_ignore_ascii_case(tok));
                    div().id(("search-chip", ix)).flex_shrink_0().px(px(7.)).py(px(2.)).rounded(px(6.)).cursor_pointer()
                        .bg(if on { theme.accent_soft } else { theme.card_bg }).border_1()
                        .border_color(if on { theme.border_accent } else { theme.border })
                        .hover(move |s| s.bg(if on { theme.accent_soft } else { theme.card_hover }).border_color(theme.border_accent))
                        .text_size(px(10.5)).text_color(if on { theme.accent } else { theme.text_secondary })
                        .on_click(cx.listener(move |t, _, w, cx| {
                            let cur = t.search_input.read(cx).text().trim().to_string();
                            let mut parts: Vec<&str> = cur.split_whitespace().collect();
                            let next = if let Some(p) = parts.iter().position(|x| x.eq_ignore_ascii_case(tok)) { parts.remove(p); parts.join(" ") }
                                else if cur.is_empty() { tok.to_string() } else { format!("{cur} {tok}") };
                            t.search_input.update(cx, |i, cx| i.set_text(next, w, cx));
                            let fh = t.search_input.read(cx).focus_handle(cx); w.focus(&fh, cx);
                        })).child(chip.label)
                }))));
        let p = self.folds.search.amount();
        content.flex_shrink_0().h(px(p * open_h)).opacity(p.min(1.)).into_any_element()
    }

    fn switch_tab(&mut self, tab: ActiveTab, direction: f32, w: &mut Window, cx: &mut Context<Self>) {
        if self.active_tab == tab {
            if tab == ActiveTab::All { self.filter_open = !self.filter_open; cx.notify(); }
            return;
        }
        self.tab_slide_dir = direction;
        self.filter_open = false;
        if tab == ActiveTab::Snippets && self.search_open { self.toggle_search_bar(w, cx); }
        if self.active_tab == ActiveTab::Accounts { self.pause_accounts_session(w, cx); }
        self.cancel_feed_job();
        self.active_tab = tab;
        self.media_filter = None;
        self.selected_idx = 0;
        self.expanded = None;
        self.view_gen = self.view_gen.wrapping_add(1);
        match tab {
            ActiveTab::Accounts => self.enter_accounts_session(w, cx),
            ActiveTab::Snippets => self.refresh_snippets(),
            _ => self.ensure_feed(cx),
        }
        cx.notify();
    }

    fn render_segmented_tabs(&self, width: f32, theme: Theme, cx: &mut Context<Self>) -> impl IntoElement {
        let tabs = self.menu_tabs();
        let active_ix = tabs.iter().position(|t| *t == self.active_tab).unwrap_or(0);
        let tab_w = (width - 32.) / tabs.len() as f32;
        let target_left = px(TAB_TRACK_INSET + active_ix as f32 * tab_w + (tab_w - 27.) * 0.5);
        let indicator = div().absolute().bottom(px(0.)).w(px(27.)).h(px(2.5)).rounded_full().bg(theme.accent);
        let indicator = if cx.reduce_motion() { indicator.left(target_left).into_any_element() } else {
            indicator.with_spring("tab-indicator-spring", SpringAnimation::new(SpringConfig::new(500., 32., 1.)).to(target_left).with_epsilon(0.25), |el, l| el.left(l)).into_any_element()
        };
        div().px(px(12.)).pt(px(4.)).pb(px(11.)).child(
            ui::row(0.).relative().w_full().h(px(31.)).border_b_1().border_color(theme.border_strong).px(px(TAB_TRACK_INSET))
                .child(indicator)
                .children(tabs.into_iter().enumerate().map(|(tab_ix, tab)| {
                    let active = self.active_tab == tab;
                    div().id(tab.static_id()).w(px(tab_w)).h(px(26.)).rounded(px(7.5)).cursor_pointer()
                        .flex().items_center().justify_center().text_size(px(12.5))
                        .font_weight(if active { FontWeight::SEMIBOLD } else { FontWeight::NORMAL })
                        .text_color(if active { theme.accent } else { theme.text_muted })
                        .hover(move |s| if active { s } else { s.text_color(theme.text_secondary) })
                        .on_click(cx.listener(move |t, _, w, cx| {
                            t.switch_tab(tab, if tab_ix >= active_ix { 1. } else { -1. }, w, cx);
                        }))
                        .child(tab.label())
                        .when(tab == ActiveTab::All, |v| {
                            let on = self.feed_filter.active();
                            let fg = if on { theme.amber } else if active || self.filter_open { theme.accent } else { theme.text_muted };
                            v.gap(px(3.)).role(Role::Button).aria_label("全部 · 临时过滤").tooltip(tooltip("点「过滤」临时隐藏文件、图片或文字", theme))
                                .child(ui::row(2.).id("pill-all-filter").px(px(4.)).py(px(1.5)).rounded(px(5.))
                                    .bg(if on { theme.amber_soft } else if self.filter_open { theme.accent_soft } else { theme.pill_active })
                                    .on_click(cx.listener(|t, _, w, cx| {
                                        cx.stop_propagation();
                                        let was_all = t.active_tab == ActiveTab::All;
                                        t.switch_tab(ActiveTab::All, -1., w, cx);
                                        if !was_all { t.filter_open = true; }
                                    }))
                                    .child(ui::ico(if on { "icons/filter-on.svg" } else { "icons/filter.svg" }, 10.5, fg))
                                    .child(ui::txt(if on { "已过滤" } else { "过滤" }, 10., if on { theme.amber } else if active || self.filter_open { theme.accent } else { theme.text_secondary })))
                        })
                })),
        )
    }

    fn apply_feed_filter(&mut self, next: FeedFilter, cx: &mut Context<Self>) {
        if next.files && next.images && next.text { self.set_toast("请至少保留一种内容", true, cx); return; }
        self.feed_filter = next; self.selected_idx = 0; self.expanded = None; self.expanded_text_cache = None;
        self.refresh_list_with_cx(cx); cx.notify();
    }

    fn render_feed_filter(&self, theme: Theme, cx: &mut Context<Self>) -> impl IntoElement {
        let hidden = self.feed_filter;
        ui::row(6.).flex_shrink_0().px(px(14.)).pb(px(9.)).text_size(px(11.5)).text_color(theme.text_secondary)
            .child("暂时隐藏")
            .children([(ItemKind::Files, "文件", "icons/file.svg", 0usize), (ItemKind::Image, "图片", "icons/photo.svg", 1), (ItemKind::Text, "文字", "icons/text.svg", 2)].into_iter().map(|(kind, lbl, icon, ki)| {
                let on = hidden.excludes(kind);
                let color = if on { theme.accent } else { theme.text_secondary };
                ui::ico_chip(("exclude", ki), if on { "icons/check.svg" } else { icon }, 12., lbl,
                    if on { theme.accent_soft } else { theme.card_bg }, theme.card_hover,
                    if on { theme.border_accent } else { theme.border }, color)
                    .w(px(64.)).h(px(25.)).rounded(px(7.)).text_size(px(11.5))
                    .on_click(cx.listener(move |t, _, _, cx| t.apply_feed_filter(t.feed_filter.toggled(kind), cx)))
            }))
            .child(div().flex_1())
            .child(div().id("reset-feed").px(px(4.)).h(px(25.)).flex().items_center().cursor_pointer()
                .text_color(if hidden.active() { theme.accent } else { theme.text_muted }).child("重置")
                .on_click(cx.listener(|t, _, _, cx| { t.apply_feed_filter(FeedFilter::default(), cx); t.filter_open = false; })))
            .child(ui::icon_btn("close-filter", 24., "icons/x.svg", 13., theme.text_muted, theme.pill_active)
                .role(Role::Button).aria_label("收起过滤栏").on_click(cx.listener(|t, _, _, cx| { t.filter_open = false; cx.notify(); })))
    }

    fn render_auth_preview(&mut self, item: &Arc<ClipItem>, theme: Theme, cx: &Context<Self>) -> AnyElement {
        let id = item.id;
        let info = self.auth_cache.get(&id).cloned();
        let title = info.as_ref().map_or("2FA 配置", |v| v.title.as_str()).to_owned();
        let desc = info.as_ref().map_or("敏感内容已隐藏", |v| v.description.as_str()).to_owned();
        let live_totp = info.is_some().then(|| self.cached_totp(id, &item.preview_text)).flatten();
        let weak = cx.weak_entity();
        ui::row_between(8.).relative().h(px(47.))
            .child(ui::col(4.).flex_1().min_w_0().justify_center()
                .child(ui::txt_w(compact_excerpt(&title, 18), 13.5, FontWeight::SEMIBOLD, theme.text_primary).whitespace_nowrap().overflow_hidden())
                .child(ui::row(6.).text_size(px(11.)).text_color(theme.text_muted).child(ui::pill("2FA", theme.amber_soft, theme.amber)).child(desc)))
            .when_some(live_totp, |v, totp| {
                let (code, fmt, rem) = (totp.code.clone(), totp.formatted(), totp.remaining_secs);
                v.child(ui::col(1.).id(("feed-totp", id as u64)).items_end().cursor_pointer().px(px(8.)).py(px(4.)).rounded(px(7.))
                    .bg(theme.accent_soft).border_1().border_color(theme.border_accent)
                    .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                    .on_click(cx.listener(move |t, _, _, cx| {
                        cx.stop_propagation();
                        if clip_win32::clipboard::write_plain_text(&code, true).is_ok() { t.set_toast("已复制 6 位 2FA 验证码", false, cx); }
                    }))
                    .child(ui::mono(fmt, 13.5, theme.accent).font_weight(FontWeight::BOLD))
                    .child(ui::mono(format!("{rem}s · 点复制"), 9.5, theme.text_muted)))
            })
            .when(info.is_none(), |v| {
                let row = Arc::downgrade(item);
                v.child(gpui::canvas(|_, _, _| (), move |_, _, _, cx| {
                    cx.defer(move |cx| {
                        let _ = weak.update(cx, |v, cx| {
                            if !v.visible || v.settings_open || v.auth_cache.contains_key(&id) { return; }
                            let Some(item) = row.upgrade() else { return };
                            if let Some(parsed) = auth_preview::describe(&item.preview_text) {
                                if v.auth_cache.len() >= 32 { v.auth_cache.clear(); }
                                v.auth_cache.insert(id, parsed); cx.notify();
                            }
                        });
                    });
                }).absolute().inset_0().size_full())
            }).into_any_element()
    }

    fn render_card(&mut self, ix: usize, window: &mut Window, cx: &mut Context<Self>) -> AnyElement {
        let theme = self.theme;
        let Some(item) = self.items.get(ix).cloned() else { return div().into_any_element(); };
        let item_id = item.id;
        let auth = matches!(item.kind, ItemKind::Text | ItemKind::RichText) && !item.is_encrypted && auth_preview::is_auth_link(&item.preview_text);
        let is_pinned = item.pinned;
        let multi_pos = self.multi_select.then(|| self.selected_position(item_id)).flatten();
        let selected = if self.multi_select { multi_pos.is_some() } else { ix == self.selected_idx };
        let is_actions_open = self.expanded == Some(CardExpansion::Actions(item_id));
        let app = item.source_app.as_deref().unwrap_or("剪贴板");
        let is_img_file = CoreEngine::is_single_image_file(&item);
        let has_img_prev = item.kind == ItemKind::Image || is_img_file;
        let vw = window.viewport_size().width.as_f32();
        let (compact, preferred) = (vw < 400., image_card_height(vw));
        let select = self.folds.selection.amount();
        let compact_h = self.selection_frame.map_or(preferred, |f| f.thumbnail_height(window.scale_factor(), preferred));
        let img_h = preferred + (compact_h - preferred) * select;
        let img_num = (has_img_prev && self.active_tab == ActiveTab::All).then(|| self.image_rows.binary_search(&ix).ok().map(|i| i + 1)).flatten();
        let copy_ts = self.time_labels.entry((item.last_used_at, has_img_prev)).or_insert_with(|| format_copy_timestamp(item.last_used_at, has_img_prev).into()).clone();
        let file_mtimes = if item.kind == ItemKind::Files { self.resolve_file_mtimes(&item, cx) } else { Vec::new() };
        let (glyph, tint, wash) = match item.kind {
            ItemKind::Image => ("icons/photo.svg", theme.violet, theme.violet_soft),
            ItemKind::Files if is_img_file => ("icons/photo.svg", theme.violet, theme.violet_soft),
            ItemKind::Files => ("icons/folder.svg", theme.amber, theme.amber_soft),
            _ if auth => ("icons/shield.svg", theme.amber, theme.amber_soft),
            _ if item.meta.is_url => ("icons/link.svg", theme.sky, theme.sky_soft),
            _ if item.meta.is_json => ("icons/code.svg", theme.violet, theme.violet_soft),
            _ => ("icons/text.svg", theme.emerald, theme.emerald_soft),
        };
        let has_html = item.formats.iter().any(|f| f.format_kind == "html");

        let body: AnyElement = match item.kind {
            _ if auth => self.render_auth_preview(&item, theme, cx),
            ItemKind::Image => {
                let img_arc = self.load_image_cached(&item, cx);
                let dims = item.formats.iter().find(|f| f.format_kind == "image").and_then(|f| Some((f.width?, f.height?, f.raw_size)));
                let media = ui::surface(theme.image_canvas, theme.image_outline, 8.).w_full().h(px(img_h + 2.)).relative()
                    .overflow_hidden().flex().items_center().justify_center()
                    .child(if let Some(a) = img_arc { img(a).opacity(self.thumbnail_opacity(item.id, window, cx)).w_full().h(px(img_h)).object_fit(ObjectFit::Contain).into_any_element() }
                        else if self.image_failed.contains(&item.id) { ui::txt("图片暂时无法预览", 11.5, theme.text_muted).into_any_element() }
                        else { ui::ico("icons/photo.svg", 18., theme.text_muted).opacity(0.35).into_any_element() })
                    .when_some(img_num, |el, n| el.child(image_number_badge(n)))
                    .when_some(dims, |el, (w, h, raw)| el.child(ui::badge_overlay(0x0a0d15ce, 0xffffffff, 10.5, format!("{w} × {h}  ·  {}", format_bytes(raw))).absolute().bottom(px(7.)).right(px(7.))));
                ui::col_full(6.).child(media).into_any_element()
            }
            ItemKind::Files if is_img_file => {
                let img_arc = self.load_image_cached(&item, cx);
                let file = &item.file_entries[0];
                let badge = match (self.image_dims.get(&item.id).copied(), file.size_bytes > 0) {
                    (Some((w, h)), true) => format!("{w} × {h}  ·  {}", format_bytes(file.size_bytes)),
                    (Some((w, h)), false) => format!("{w} × {h}"),
                    (None, true) => format_bytes(file.size_bytes),
                    (None, false) => "图片文件".into(),
                };
                let (fname, snap, fmtime) = (file.file_name.clone(), file.snapshotted, file_mtimes.first().copied().flatten());
                let details_h = if fmtime.is_some() { 46. } else { 28. };
                ui::col_full(5.).h(px(img_h - 6. + details_h + (8. - details_h) * select))
                    .child(ui::surface(theme.image_canvas, theme.image_outline, 8.).w_full().flex_1().min_h_0()
                        .relative().overflow_hidden().flex().items_center().justify_center()
                        .child(if let Some(a) = img_arc { img(a).opacity(self.thumbnail_opacity(item.id, window, cx)).size_full().object_fit(ObjectFit::Contain).into_any_element() }
                            else if self.image_failed.contains(&item.id) { ui::txt("源文件已移除或暂不支持预览", 11.5, theme.text_muted).into_any_element() }
                            else { ui::ico("icons/photo.svg", 18., theme.text_muted).opacity(0.35).into_any_element() })
                        .when_some(img_num, |el, n| el.child(image_number_badge(n)))
                        .child(ui::badge_overlay(0x0a0d15ce, 0xffffffff, 10.5, badge).absolute().bottom(px(7.)).right(px(7.))))
                    .child(ui::surface(theme.panel_bg, theme.border, 6.5).w_full().flex_shrink_0().px(px(7.5)).py(px(4.5)).flex().flex_col().gap(px(3.))
                        .child(ui::row_between(6.)
                            .child(ui::row(5.).flex_1().min_w_0().child(ui::ico("icons/file.svg", 11.5, theme.sky).flex_shrink_0()).child(ui::trunc_txt(fname, 11., theme.text_secondary)))
                            .when(snap, |r| r.child(ui::row(3.).px(px(5.5)).py(px(1.)).rounded(px(4.5)).bg(theme.emerald_soft).child(ui::ico("icons/shield.svg", 9.5, theme.emerald)).child(ui::txt("已备份", 9.5, theme.emerald)))))
                        .when_some(fmtime, |el, mt| el.child(ui::row(4.5).child(ui::ico("icons/clock.svg", 10., theme.text_muted)).child(ui::mono(format!("文件修改 {}", format_file_mtime(mt)), 10., theme.text_muted)))))
                    .into_any_element()
            }
            ItemKind::Files => {
                let any_snap = item.file_entries.iter().any(|f| f.snapshotted);
                let extra = item.meta.bulk_count.max(item.file_entries.len()).saturating_sub(3);
                ui::col_full(4.5)
                    .children(item.file_entries.iter().take(3).enumerate().map(|(fi, f)| {
                        let mtime = file_mtimes.get(fi).copied().flatten();
                        let meta = if f.is_dir { "目录".into() } else if f.size_bytes == 0 { "仅路径".into() } else if !f.snapshotted { format!("{} · 仅路径", format_bytes(f.size_bytes)) } else { format_bytes(f.size_bytes) };
                        ui::surface(theme.panel_bg, theme.border, 7.5).w_full().px(px(8.)).py(px(5.)).flex().flex_col().gap(px(3.))
                            .child(ui::row_between(7.)
                                .child(ui::row(6.).flex_1().min_w_0()
                                    .child(ui::ico(if f.is_dir { "icons/folder.svg" } else { "icons/file.svg" }, 13., if f.is_dir { theme.amber } else { theme.sky }).flex_shrink_0())
                                    .child(ui::trunc_txt(f.file_name.clone(), 12., theme.text_primary)))
                                .child(ui::mono(meta, 10.5, theme.text_muted)))
                            .when_some(mtime, |el, mt| el.child(ui::row(4.).pl(px(19.)).child(ui::ico("icons/clock.svg", 9.5, theme.text_muted)).child(ui::mono(format!("修改 {}", format_file_mtime(mt)), 10., theme.text_muted))))
                    }))
                    .when(extra > 0 || any_snap, |el| el.child(ui::row(6.).text_size(px(10.5))
                        .when(extra > 0, |r| r.child(ui::mono(if item.meta.bulk_count > 0 { format!("共 {} 项 · 仅保存路径", item.meta.bulk_count) } else { format!("另有 {extra} 项") }, 10.5, theme.text_muted)))
                        .when(any_snap, |r| r.child(ui::row(4.).px(px(6.)).py(px(1.5)).rounded(px(5.)).bg(theme.emerald_soft)
                            .child(ui::ico("icons/shield.svg", 10.5, theme.emerald))
                            .child(ui::txt(format!("已备份 {} / {} 项", item.file_entries.iter().filter(|f| f.snapshotted).count(), item.file_entries.len()), 10.5, theme.emerald))))))
                    .into_any_element()
            }
            _ => if let Some(b) = item.meta.color_rgba {
                let hex = item.meta.color_hex.clone().unwrap_or_else(|| item.preview_text.clone());
                ui::row(10.).w_full()
                    .child(div().w(px(44.)).h(px(36.)).rounded(px(8.)).border_1().border_color(theme.image_outline).bg(Theme::from_rgba_bytes(b)))
                    .child(ui::col(1.5).child(ui::mono(hex, 13.5, theme.text_primary).font_weight(FontWeight::BOLD)).child(ui::mono(format!("rgb({}, {}, {})", b[0], b[1], b[2]), 10.5, theme.text_muted)))
                    .into_any_element()
            } else {
                let is_code = item.meta.is_json || item.meta.is_jwt;
                ui::col_full(5.5)
                    .child(div().w_full().when(is_code, |el| el.font_family("Consolas")).text_size(px(if is_code { 12.5 } else { 14. }))
                        .line_height(px(21.)).text_color(theme.text_primary).overflow_hidden().child(multiline_excerpt(&item.preview_text, 120, 3)))
                    .when_some(build_smart_pill(&item, theme), |el, (ic, t, bg, fg)| {
                        el.child(ui::row(0.).child(ui::row(4.5).px(px(6.5)).py(px(2.)).rounded(px(5.5)).bg(bg).child(ui::ico(ic, 11., fg)).child(ui::txt(t, 10.5, fg))))
                    }).into_any_element()
            },
        };

        let actions_drawer = self.folds.actions.get(&item_id).map(motion::Fold::amount).map(|p| {
            let is_files = item.kind == ItemKind::Files;
            let full_txt = if auth { String::new() } else { self.load_full_text_cached(&item) };
            let file_cnt = item.meta.bulk_count.max(item.file_entries.len()).max(1);
            let transforms = if auth { Vec::new() } else { suggested_transforms_for(item.kind, &item.meta, has_html) };
            let jwt_opt = item.meta.is_jwt.then(|| decode_jwt_preview(&full_txt)).flatten();
            let (txt_snip, txt_vault) = (full_txt.clone(), full_txt.clone());
            let drawer = ui::card(theme.drawer_bg, theme.border_strong, 9., 8.).id(("act-drawer", item_id as u64))
                .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation()).on_click(|_, _, cx| cx.stop_propagation())
                .flex().flex_col().gap(px(7.))
                .when(auth, |v| v.child(ui::txt("只遮挡预览。复制或粘贴会使用原始配置链接。", 11., theme.amber)))
                .when(matches!(item.kind, ItemKind::Files | ItemKind::Image), |el| {
                    let mtime_txt = (is_files && item.file_entries.len() == 1).then(|| file_mtimes.first().copied().flatten().map(|mt| format!("  ·  文件修改 {}", format_full_timestamp(mt)))).flatten().unwrap_or_default();
                    el.child(ui::mono(format!("复制时间 {}{mtime_txt}", format_full_timestamp(item.last_used_at)), 10.5, theme.text_muted))
                })
                .when((matches!(item.kind, ItemKind::Text | ItemKind::RichText) && full_txt.chars().count() > 90) || (is_files && !full_txt.is_empty()), |el| {
                    el.child(ui::txt(jwt_opt.as_ref().map(|(j, _)| j.clone()).unwrap_or_else(|| full_txt.clone()), if is_files { 10.5 } else { 11.5 }, theme.text_secondary)
                        .max_h(px(if is_files { 84. } else { 120. })).overflow_hidden().when(item.meta.is_json || item.meta.is_jwt || is_files, |e| e.font_family("Consolas"))
                        .line_height(px(if is_files { 15.5 } else { 17. })))
                })
                .child(div().flex().flex_row().flex_wrap().gap(px(4.5))
                    .when(has_img_prev, |el| el.child(self.save_image_button(item_id, theme, cx)))
                    .children(transforms.into_iter().enumerate().map(|(ti, tf)| {
                        let pri = is_files && tf == TransformKind::PlainText;
                        ui::chip(("act-tf", (item_id as u64).wrapping_mul(31).wrapping_add(ti as u64)), tf.label_zh_for(item.kind),
                            if pri { theme.accent_soft } else { theme.card_bg }, if pri { theme.pill_active } else { theme.card_hover },
                            if pri { theme.border_accent } else { theme.border }, if pri { theme.accent } else { theme.text_primary })
                            .when(pri, |b| b.font_weight(FontWeight::SEMIBOLD))
                            .on_click(cx.listener(move |t, _, w, cx| { cx.stop_propagation(); t.execute_paste_item(item_id, Some(tf), w, cx); }))
                    }))
                    .when(is_files && !auth, |el| el.child(ui::chip(("act-cp", item_id as u64), "复制路径", theme.card_bg, theme.card_hover, theme.border, theme.text_primary)
                        .on_click(cx.listener(move |t, _, _, cx| {
                            cx.stop_propagation();
                            if t.engine.copy_only(item_id, Some(TransformKind::PlainText)).is_ok() {
                                t.set_toast(if file_cnt > 1 { format!("已复制 {file_cnt} 个绝对路径（可按 Ctrl+V 粘贴）") } else { "已复制绝对路径（可按 Ctrl+V 粘贴）".into() }, false, cx);
                            }
                        }))))
                    .when_some(jwt_opt, |el, (pretty, _)| el.child(ui::chip(("act-jwt", item_id as u64), "粘贴 JWT 解码", theme.violet_soft, theme.pill_active, theme.violet_soft, theme.violet)
                        .on_click(cx.listener(move |t, _, w, cx| { cx.stop_propagation(); t.execute_paste_raw_text(pretty.clone(), w, cx); }))))
                    .child(ui::ico_chip(("act-copy", item_id as u64), "icons/copy.svg", 10.5, if is_img_file { "复制文件" } else { "仅复制" }, theme.card_bg, theme.card_hover, theme.border, theme.text_secondary)
                        .on_click(cx.listener(move |t, _, _, cx| { cx.stop_propagation(); if t.engine.copy_only(item_id, None).is_ok() { t.set_toast("已写入剪贴板（不自动粘贴）", false, cx); } })))
                    .child(ui::ico_chip(("act-multi", item_id as u64), "icons/check-square.svg", 10.5, "多选", theme.sky_soft, theme.pill_active, theme.sky_soft, theme.sky)
                        .on_click(cx.listener(move |t, _, _, cx| { cx.stop_propagation(); t.enter_multi_select(Some(item_id), cx); })))
                    .when(!auth && matches!(item.kind, ItemKind::Text | ItemKind::RichText), |el| el
                        .child(ui::ico_chip(("act-snip", item_id as u64), "icons/sparkles.svg", 10.5, "存模板", theme.violet_soft, theme.pill_active, theme.violet_soft, theme.violet)
                            .on_click(cx.listener(move |t, _, _, cx| {
                                cx.stop_propagation();
                                if t.engine.store().upsert_snippet(None, &compact_excerpt(&txt_snip, 16), "收藏片段", &txt_snip, None, &[]).is_ok() {
                                    t.refresh_snippets(); t.set_toast("已存为动态模板", false, cx);
                                }
                            })))
                        .when(!item.is_encrypted, |r| r.child(ui::ico_chip(("act-vault", item_id as u64), "icons/lock.svg", 10.5, "存保险箱", theme.amber_soft, theme.pill_active, theme.amber_soft, theme.amber)
                            .on_click(cx.listener(move |t, _, _, cx| {
                                cx.stop_propagation();
                                if t.engine.save_to_vault(&txt_vault, Some("加密保险箱".into())).is_ok() {
                                    t.refresh_stats_async(cx); t.set_toast("已通过 DPAPI+ChaCha20 加密存入保险箱", false, cx);
                                }
                            }))))));
            div().w_full().overflow_hidden().child(drawer)
                .when(p < 1., |el| el.max_h(px(p * 260.)))
                .mt(px(p * 11.5 - 6.5)).opacity(p.min(1.)).into_any_element()
        });

        let match_reason_row: Option<AnyElement> = if self.search_open && !self.search_query.trim().is_empty() && !item.is_encrypted && !auth {
            let key = (item_id, self.search_epoch);
            let reasons = self.match_reasons_cache.entry(key).or_insert_with(|| self.engine.store().explain_match(&item, &self.search_query).into_iter().take(2).collect());
            (!reasons.is_empty()).then(|| div().flex().flex_row().flex_wrap().gap(px(4.))
                .children(reasons.iter().map(|r| ui::pill(if r.detail.is_empty() { r.kind.to_string() } else { format!("{} · {}", r.kind, compact_excerpt(&r.detail, 18)) }, theme.accent_soft, theme.accent)))
                .into_any_element())
        } else { None };

        div().w_full().px(px(12.)).pb(px(10.)).child(
            div().id(("card", item_id as u64)).relative().w_full().rounded(px(11.)).overflow_hidden().cursor_pointer()
                .bg(if selected { theme.card_selected } else { theme.card_bg }).border_1()
                .border_color(if selected { theme.border_accent } else { theme.border })
                .shadow(theme.card_shadows(selected))
                .hover(move |s| s.bg(if selected { theme.card_selected } else { theme.card_hover }).border_color(if selected { theme.border_accent } else { theme.border_hover }))
                .active(move |s| s.bg(theme.card_active))
                .on_mouse_down(MouseButton::Left, cx.listener(move |t, ev, w, cx| t.arm_sweep(ix, item_id, ev, w, cx)))
                .on_click(cx.listener(move |t, ev: &ClickEvent, w, cx| {
                    if t.search_busy || t.swept { return; }
                    if t.multi_select { t.toggle_select_card(ix, item_id, ev.modifiers().shift, cx); return; }
                    if ev.modifiers().control { t.last_multi_anchor = Some(item_id); t.enter_multi_select(Some(item_id), cx); return; }
                    t.selected_idx = ix; t.execute_paste_item(item_id, None, w, cx);
                }))
                .flex().flex_row()
                .child(ui::col_full(6.5).flex_1().min_w_0().px(px(11.)).py(px(9.5))
                    .child(ui::row_between(6.)
                        .child(ui::row(5.5).min_w_0().overflow_hidden().text_size(px(10.5)).text_color(theme.text_muted)
                            .when(self.folds.selection.mounted(), |el| {
                                let cb = div().flex_shrink_0().size(px(18.)).rounded(px(5.5)).border_1().border_color(if multi_pos.is_some() { theme.accent } else { theme.border_strong })
                                    .flex().items_center().justify_center().font_family("Consolas").text_size(px(10.5)).font_weight(FontWeight::BOLD)
                                    .text_color(theme.text_on_accent).when_some(multi_pos, |b, p| b.child(format!("{}", p + 1)));
                                let cb_inner = if cx.reduce_motion() {
                                    cb.bg(if multi_pos.is_some() { theme.accent } else { theme.panel_bg }).into_any_element()
                                } else {
                                    cb.with_spring(("check-fill", item_id as u64),
                                        SpringAnimation::new(SpringConfig::new(520., 32., 1.)).to(AnimationPhase(if multi_pos.is_some() { 1. } else { 0. })).with_epsilon(0.01),
                                        move |b, p| b.bg(theme.panel_bg.blend(theme.accent.opacity(p.0.clamp(0., 1.))))).into_any_element()
                                };
                                el.child(div().flex().flex_shrink_0().items_center().overflow_hidden()
                                    .w(px(18. * select)).ml(px(5.5 * (select - 1.)))
                                    .opacity(select.min(1.)).child(cb_inner))
                            })
                            .child(div().size(px(21.)).rounded(px(6.)).bg(wash).flex().items_center().justify_center().child(ui::ico(glyph, 13., tint)))
                            .child(ui::txt_w(compact_excerpt(&short_app_name(app), if has_img_prev { 9 } else { 14 }), 11.5, FontWeight::SEMIBOLD, theme.text_secondary).min_w_0().truncate())
                            .child("·").child(ui::mono(copy_ts, 10.5, theme.text_muted))
                            .when_some(item.hotkey_slot, |el, s| el.child(ui::mono(format!("Alt+{s}"), 10.5, theme.accent))))
                        .child(ui::row(2.5).flex_shrink_0().on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                            .when(has_img_prev, |el| {
                                let prev_it = item.clone();
                                el.child(ui::role_btn(("prev-img", item_id as u64), "预览大图").gap(px(3.5)).px(px(6.)).h(px(22.)).rounded(px(6.))
                                    .text_size(px(10.5)).text_color(theme.violet).bg(theme.violet_soft).hover(move |s| s.bg(theme.pill_active))
                                    .on_click(cx.listener(move |t, _, w, cx| { cx.stop_propagation(); t.open_image_preview(prev_it.clone(), w, cx); }))
                                    .child(ui::ico("icons/eye.svg", 11.5, theme.violet)).when(!compact, |e| e.child("预览")))
                                .child(ui::role_btn(("cp-img", item_id as u64), if is_img_file { "复制图片" } else { "复制原图" }).gap(px(3.5)).px(px(6.)).h(px(22.)).rounded(px(6.))
                                    .text_size(px(10.5)).text_color(theme.accent).bg(theme.accent_soft).hover(move |s| s.bg(theme.pill_active))
                                    .on_click(cx.listener(move |t, _, _, cx| { cx.stop_propagation(); t.copy_item_as_image(item_id, cx); }))
                                    .child(ui::ico("icons/copy.svg", 11.5, theme.accent)).child(if compact { "复制" } else if is_img_file { "复制图" } else { "复制原图" }))
                            })
                            .child(ui::icon_btn(("pin", item_id as u64), 22., if is_pinned { "icons/star-filled.svg" } else { "icons/star.svg" }, 12., if is_pinned { theme.amber } else { theme.text_muted }, theme.pill_active)
                                .on_click(cx.listener(move |t, _, _, cx| { cx.stop_propagation(); t.toggle_pin_item_fast(item_id, !is_pinned, cx); })))
                            .child(ui::icon_btn(("more", item_id as u64), 22., "icons/more.svg", 13., if is_actions_open { theme.text_primary } else { theme.text_muted }, theme.pill_active)
                                .bg(if is_actions_open { theme.pill_active } else { rgba(0) })
                                .on_click(cx.listener(move |t, _, _, cx| {
                                    cx.stop_propagation(); t.selected_idx = ix;
                                    t.expanded = (!is_actions_open).then_some(CardExpansion::Actions(item_id));
                                    cx.notify();
                                })))
                            .child(ui::icon_btn(("del", item_id as u64), 22., "icons/trash.svg", 11.5, theme.text_muted, theme.danger_soft)
                                .on_click(cx.listener(move |t, _, _, cx| {
                                    cx.stop_propagation();
                                    let _ = t.engine.store().delete_item(item_id);
                                    t.forget_thumbnail(item_id, cx); t.expanded = None; t.selection_dirty = true;
                                    t.refresh_list_with_cx(cx); t.refresh_stats_async(cx); cx.notify();
                                })))))
                    .child(body).when_some(match_reason_row, |el, r| el.child(r)).when_some(actions_drawer, |el, d| el.child(d))),
        ).into_any_element()
    }

    fn render_feed_view(&mut self, theme: Theme, cx: &mut Context<Self>) -> AnyElement {
        let ql_banner = (self.active_tab == ActiveTab::All).then(|| self.render_quick_login_banner(theme, cx)).flatten();
        if self.items.is_empty() {
            let empty_msg = if self.search_busy { "正在加载…" }
                else if self.active_tab == ActiveTab::Vault { "保险箱为空 · 点击下方加密保存当前剪贴板" }
                else if self.active_tab == ActiveTab::All && self.feed_filter.active() { "当前没有匹配项，点「全部」调整过滤条件" }
                else if self.search_open { "没有匹配的剪贴板历史" }
                else if matches!(self.active_tab, ActiveTab::Media | ActiveTab::Shortcut(_)) { "这个分类暂时没有记录" }
                else { "复制文字、截图或文件后，可在这里找到" };
            return ui::col_full(0.).flex_1().overflow_hidden()
                .when_some(ql_banner, |el, b| el.child(div().px(px(11.)).pb(px(6.)).child(b)))
                .child(ui::col(10.).flex_1().w_full().items_center().justify_center().p(px(24.))
                    .child(ui::surface(theme.panel_bg, theme.border, 11.).size(px(40.)).flex().items_center().justify_center()
                        .child(ui::ico(if self.active_tab == ActiveTab::Vault { "icons/lock.svg" } else { "icons/clipboard.svg" }, 18., theme.text_muted)))
                    .child(ui::txt(empty_msg, 12.5, theme.text_muted))
                    .when(self.active_tab == ActiveTab::Vault, |el| el.child(self.render_vault_save_button(theme, cx))))
                .into_any_element();
        }
        let entity = cx.entity();
        let max_off = self.list_state.max_offset_for_scrollbar().y.as_f32();
        let cur_off = (-self.list_state.scroll_px_offset_for_scrollbar().y.as_f32()).max(0.);
        let vp_h = self.list_state.viewport_bounds().size.height.as_f32().max(1.);
        let show_thumb = max_off > 4. && vp_h >= 40.;
        let thumb_h = if show_thumb { (vp_h * vp_h / (vp_h + max_off)).clamp(26., vp_h * 0.65) } else { 0. };
        let thumb_top = if show_thumb { (cur_off / max_off).clamp(0., 1.) * (vp_h - thumb_h) } else { 0. };

        ui::col_full(0.).flex_1().overflow_hidden()
            .when_some(ql_banner, |el, b| el.child(div().px(px(11.)).pb(px(7.)).child(b)))
            .when(self.active_tab == ActiveTab::Vault, |el| el.child(div().px(px(11.)).pb(px(7.)).child(self.render_vault_save_button(theme, cx))))
            .child(ui::row(0.).flex_1().w_full().relative().overflow_hidden()
                .child(list(self.list_state.clone(), move |ix, w, cx| entity.update(cx, |t, cx| t.render_card(ix, w, cx))).flex_1().h_full())
                .child(div().absolute().inset_0().on_scroll(cx.listener(Self::handle_feed_wheel)))
                .when(show_thumb, |el| el.child(div().absolute().right(px(1.5)).top_0().w(px(5.)).h_full().pr(px(2.))
                    .child(div().mt(px(thumb_top)).w(px(3.)).h(px(thumb_h)).rounded(px(99.)).bg(theme.scrollbar_thumb)))))
            .into_any_element()
    }

    fn render_vault_save_button(&self, theme: Theme, cx: &mut Context<Self>) -> impl IntoElement {
        ui::row(6.).id("btn-vault-add").w_full().px(px(12.)).py(px(8.)).rounded(px(9.5)).cursor_pointer()
            .bg(theme.violet_soft).border_1().border_color(theme.violet).justify_center()
            .text_size(px(12.)).font_weight(FontWeight::SEMIBOLD).text_color(theme.violet)
            .on_click(cx.listener(|t, _, _, cx| {
                let txt = clip_win32::clipboard::read_current_clipboard(1024 * 1024).ok().flatten().and_then(|c| c.plain_text().map(|s| s.to_string()));
                match txt {
                    Some(s) if !s.trim().is_empty() => match t.engine.save_to_vault(&s, Some("加密保险箱".into())) {
                        Ok(_) => { t.refresh_list_with_cx(cx); t.refresh_stats_async(cx); t.set_toast("已加密存入保险箱（DPAPI + ChaCha20）", false, cx); }
                        Err(e) => t.set_toast(format!("加密失败: {e}"), true, cx),
                    },
                    _ => t.set_toast("当前剪贴板无文本可存入", true, cx),
                }
            }))
            .child(ui::ico("icons/lock.svg", 13., theme.violet)).child("加密保存当前剪贴板内容（Windows DPAPI）")
    }

    fn render_snippets_view(&self, theme: Theme, cx: &mut Context<Self>) -> AnyElement {
        ui::col_full(7.).id("snippets-scroll").flex_1().px(px(11.)).pb(px(8.)).overflow_y_scroll()
            .children(self.snippets.iter().enumerate().map(|(ix, snip)| {
                let (active, sc, preview) = (ix == self.selected_snippet_idx, snip.clone(), expand_snippet_variables(&snip.template, Some("<剪贴板>")));
                ui::card(if active { theme.card_selected } else { theme.card_bg }, if active { theme.border_accent } else { theme.border }, 9.5, 11.)
                    .id(("snip-card", snip.id as u64)).cursor_pointer().shadow(theme.card_shadows(active))
                    .hover(move |s| s.bg(theme.card_hover)).active(move |s| s.bg(theme.card_active))
                    .on_click(cx.listener(move |t, _, w, cx| { t.selected_snippet_idx = ix; t.execute_paste_snippet(&sc, w, cx); }))
                    .flex().flex_col().gap(px(4.))
                    .child(ui::row_between(6.)
                        .child(ui::row(6.).child(ui::ico("icons/sparkles.svg", 12.5, theme.accent)).child(ui::txt_w(snip.title.clone(), 12.5, FontWeight::SEMIBOLD, theme.text_primary)))
                        .when_some(snip.hotkey_slot, |el, s| el.child(ui::mono(format!("Alt+{s}"), 10., theme.accent).px(px(5.5)).py(px(1.5)).rounded(px(5.)).bg(theme.accent_soft).font_weight(FontWeight::BOLD))))
                    .child(ui::mono(compact_excerpt(&preview, 52), 11., theme.text_muted))
            })).into_any_element()
    }

    fn render_settings_view(&self, window: &Window, theme: Theme, cx: &mut Context<Self>) -> AnyElement {
        if let Some(part) = self.editor { return self.render_editor(part, theme, cx); }
        if self.security_open { return self.render_settings_security_view(window, theme, cx); }
        if self.more_open {
            let entry = |id: &'static str, title: &'static str, sub: &'static str, bg: Rgba, fg: Rgba| {
                ui::row_between(6.).id(id).cursor_pointer().rounded(px(9.)).px(px(12.)).py(px(10.)).bg(bg)
                    .text_size(px(12.)).text_color(fg).hover(move |s| s.bg(theme.card_hover)).child(title).child(sub)
            };
            return ui::col_full(8.).id("more-scroll").flex_1().px(px(13.)).py(px(10.)).overflow_y_scroll()
                .child(ui::txt_w("更多操作", 14., FontWeight::SEMIBOLD, theme.text_primary))
                .child(entry("open-multi-select", "历史多选与合并粘贴", "合并 · 拼长图 · 依次粘贴  ›", theme.accent_soft, theme.accent).on_click(cx.listener(|t, _, _, cx| t.enter_multi_select(None, cx))))
                .child(entry("open-accounts", "账号管理", "免密 DPAPI · 2FA 动态码 · 额度  ›", theme.sky_soft, theme.sky).on_click(cx.listener(|t, _, w, cx| t.open_accounts_tab(w, cx))))
                .child(entry("edit-menu", "编辑菜单栏", "主菜单 · 分类标签 · 工具栏  ›", theme.sky_soft, theme.sky).on_click(cx.listener(|t, _, _, cx| { t.editor = Some(Section::Main); cx.notify(); })))
                .when(!self.menu.tools.contains(&Key::Settings), |v| v.child(entry("open-settings", "设置与存储", "›", theme.card_bg, theme.text_primary).on_click(cx.listener(|t, _, _, cx| { t.more_open = false; t.refresh_stats(); cx.notify(); }))))
                .child(ui::card(theme.panel_bg, theme.border, 11., 9.).mt(px(4.)).flex().flex_col().gap(px(4.))
                    .child(ui::txt_w("多选与依次粘贴提示", 11.5, FontWeight::SEMIBOLD, theme.text_primary))
                    .child(ui::txt("轻按 Ctrl 进入多选，再按一次清除勾选并退出。也可以用 Ctrl+M 或 Ctrl+点击卡片开始多选。", 11., theme.text_muted).line_height(px(16.5))))
                .into_any_element();
        }
        let (cfg, st, pol) = (self.engine.config(), &self.stats_cache, &self.policy_status);
        let (win_disabled, budget) = (pol.hkcu_enable_clipboard_history == Some(0), cfg.file_snapshot_budget_mb.saturating_mul(1 << 20));
        let at_limit = st.cas_disk_bytes >= budget;
        let toggle_row = |id: &'static str, title: &'static str, sub: &str, on: bool| {
            ui::row_between(6.).id(id).px(px(11.)).py(px(7.5)).rounded(px(9.5)).cursor_pointer().bg(theme.card_bg).border_1().border_color(theme.border)
                .hover(move |s| s.bg(theme.card_hover).border_color(theme.border_hover)).active(move |s| s.bg(theme.card_active))
                .child(ui::col(0.).child(ui::txt_w(title, 12., FontWeight::MEDIUM, theme.text_primary)).child(ui::txt(sub.to_owned(), 10., theme.text_muted)))
                .child(div().w(px(34.)).h(px(18.)).rounded(px(99.)).bg(if on { theme.accent } else { theme.track_bg }).border_1()
                    .border_color(if on { theme.accent } else { theme.border_strong }).flex().items_center().px(px(2.))
                    .when(on, |e| e.justify_end()).when(!on, |e| e.justify_start())
                    .child(div().size(px(12.)).rounded(px(99.)).bg(if on { theme.text_on_accent } else { theme.text_muted })))
        };
        let th_chip = |id: &'static str, lbl: &'static str, mode: &'static str| {
            let on = cfg.theme_mode == mode;
            div().id(id).flex_1().py(px(5.)).rounded(px(7.)).cursor_pointer().flex().items_center().justify_center()
                .bg(if on { theme.pill_bg } else { rgba(0) }).border_1().border_color(if on { theme.border_strong } else { rgba(0) })
                .text_size(px(11.)).font_weight(if on { FontWeight::SEMIBOLD } else { FontWeight::NORMAL })
                .text_color(if on { theme.text_primary } else { theme.text_muted }).on_click(cx.listener(move |t, _, _, cx| t.set_theme_mode(mode, cx))).child(lbl)
        };
        let updater_card = self.render_updater_card(theme, cx);
        ui::col_full(5.5).id("settings-scroll").flex_1().px(px(12.)).py(px(9.)).overflow_y_scroll()
            .child(ui::card(theme.panel_bg, theme.border_strong, 10., 10.5).shadow(theme.card_shadows(false)).flex().flex_col().gap(px(4.))
                .child(ui::row_between(6.).text_size(px(11.5))
                    .child(ui::txt_w(format!("本地历史 · {} 条 / {} 天", cfg.max_hot_items, cfg.max_age_days), 11.5, FontWeight::SEMIBOLD, theme.accent))
                    .child(ui::mono(if at_limit { "备份已达上限" } else { "本地存储" }, 11.5, if at_limit { theme.amber } else { theme.emerald }).font_weight(FontWeight::BOLD)))
                .child(ui::txt(format!("共 {} 条（置顶 {} · 图片 {} · 文件 {} · 保险箱 {}）", st.total_items, st.pinned_items, st.image_items, st.file_items, st.vault_items), 11., theme.text_secondary))
                .child(ui::mono(format!("对象仓 {} / {} · 数据库 {}", format_bytes(st.cas_disk_bytes), format_bytes(budget), format_bytes(st.db_size_bytes)), 10., theme.text_muted)))
            .child(updater_card)
            .child(ui::row(3.).w_full().p(px(3.)).rounded(px(9.5)).bg(theme.track_bg).border_1().border_color(theme.border)
                .child(th_chip("th-dark", "深色", "dark")).child(th_chip("th-light", "浅色", "light")).child(th_chip("th-sys", "跟随系统", "system")))
            .child(toggle_row("s-winv", "接管 Win + V", "随时可无损切换回系统原生", cfg.intercept_win_v).on_click(cx.listener(|t, _, _, cx| t.toggle_win_v_takeover(cx))))
            .child(toggle_row("s-auto", "开机静默驻留", "登录 Windows 后自动在托盘运行", pol.autostart_enabled).on_click(cx.listener(|t, _, _, cx| t.toggle_autostart(cx))))
            .child(toggle_row("s-win-hist", "关闭系统原生 Win+V 记录", "关闭 Windows 自带的剪贴板历史收集", win_disabled).on_click(cx.listener(|t, _, _, cx| t.toggle_windows_history_policy(cx))))
            .child(toggle_row("s-snap", "备份小文件", &format!("每个 ≤ {} MB · 每批 ≤ 30 MB · 超过 10 项仅记路径", cfg.file_snapshot_max_mb), cfg.file_snapshot_enabled)
                .on_click(cx.listener(|t, _, _, cx| { t.engine.update_config(|c| c.file_snapshot_enabled = !c.file_snapshot_enabled); cx.notify(); })))
            .when(cfg.file_snapshot_enabled, |el| el.child(ui::col(6.).px(px(8.)).py(px(4.))
                .children([("单个文件", false, [1u64, 5, 10, 30]), ("备份上限", true, [256u64, 512, 1024, 2048])].into_iter().map(|(lbl, tot, choices)| {
                    let cur = if tot { cfg.file_snapshot_budget_mb } else { cfg.file_snapshot_max_mb };
                    ui::row(4.).child(ui::txt(lbl, 11., theme.text_secondary).w(px(75.)))
                        .children(choices.into_iter().map(|mb| {
                            div().id(("cap", (tot as usize) * 10000 + mb as usize)).flex_1().flex().justify_center().py(px(4.)).rounded(px(6.))
                                .text_size(px(11.)).cursor_pointer().bg(if mb == cur { theme.sky_soft } else { theme.card_bg })
                                .text_color(if mb == cur { theme.sky } else { theme.text_secondary }).hover(move |a| a.bg(theme.card_hover))
                                .on_click(cx.listener(move |t, _, _, cx| { t.engine.update_config(|c| if tot { c.file_snapshot_budget_mb = mb } else { c.file_snapshot_max_mb = mb }); cx.notify(); }))
                                .child(if mb >= 1024 { format!("{} GB", mb / 1024) } else { format!("{mb} MB") })
                        }))
                }))
                .child(ui::txt("对象仓到达上限后停止新增备份，历史和图片仍可记录。", 10.5, theme.text_muted))))
            .child(ui::row_between(6.).id("s-account-security").px(px(11.)).py(px(7.5)).rounded(px(9.5)).cursor_pointer()
                .bg(theme.card_bg).border_1().border_color(theme.border).hover(move |s| s.bg(theme.card_hover).border_color(theme.border_hover))
                .active(move |s| s.bg(theme.card_active)).on_click(cx.listener(|t, _, w, cx| t.open_settings_security(w, cx)))
                .child(ui::col(0.).child(ui::txt_w("账号安全与解锁", 12., FontWeight::MEDIUM, theme.text_primary)).child(ui::txt("管理本机 DPAPI 免密或主密码 / PIN 保护", 10., theme.text_muted)))
                .child(ui::row(5.).text_size(px(11.)).text_color(theme.text_secondary).child(ui::ico("icons/shield.svg", 12.5, theme.accent)).child("›")))
            .child(toggle_row("s-stealth", "无痕粘贴", "粘贴历史条目后自动恢复原剪贴板", cfg.stealth_paste).on_click(cx.listener(|t, _, _, cx| t.toggle_stealth_paste(cx))))
            .child(toggle_row("s-mcp", "本地只读 MCP Server", "默认关闭；硬屏蔽保险箱与敏感凭据", cfg.mcp_enabled)
                .on_click(cx.listener(|t, _, _, cx| { t.engine.update_config(|c| c.mcp_enabled = !c.mcp_enabled); cx.notify(); })))
            .child(ui::row(6.).mt(px(2.))
                .child(div().id("s-gc").flex_1().py(px(6.)).rounded(px(8.)).cursor_pointer().bg(theme.sky_soft).text_color(theme.sky)
                    .text_size(px(11.)).font_weight(FontWeight::SEMIBOLD).flex().justify_center()
                    .on_click(cx.listener(|t, _, _, _| t.engine.collect_unused())).child("回收未使用的文件"))
                .child(div().id("s-clear").flex_1().py(px(6.)).rounded(px(8.)).cursor_pointer().bg(theme.danger_soft).text_color(theme.danger)
                    .text_size(px(11.)).font_weight(FontWeight::SEMIBOLD).flex().justify_center()
                    .on_click(cx.listener(|t, _, _, cx| t.clear_hot_history(cx))).child("清空普通历史")))
            .into_any_element()
    }

    fn render_feedback(&self, theme: Theme, reduce_motion: bool) -> Option<impl IntoElement> {
        let (msg, warn, _) = self.toast.as_ref().filter(|(_, _, until)| Instant::now() < *until)?;
        let chip = ui::row(6.).min_w_0().px(px(10.)).py(px(6.)).rounded(px(9.)).bg(theme.panel_bg).border_1().border_color(theme.border_strong)
            .child(ui::ico(if *warn { "icons/alert.svg" } else { "icons/check.svg" }, 13., if *warn { theme.amber } else { theme.emerald }).flex_shrink_0())
            .child(ui::txt(msg.clone(), 11., theme.text_primary).min_w_0().line_height(px(16.)));
        let inner = if reduce_motion { chip.into_any_element() } else {
            chip.with_spring(("toast-anim", self.toast_gen),
                SpringAnimation::new(SpringConfig::new(460., 30., 1.)).to(AnimationPhase(1.)).from(AnimationPhase(0.)).with_epsilon(0.004),
                |el, p| el.mt(px((1. - p.0) * -12.)).opacity(p.0.clamp(0., 1.))).into_any_element()
        };
        Some(div().absolute().top(px(48.)).left(px(12.)).right(px(12.)).flex().justify_center().child(inner))
    }
}

impl Render for ClipboardPopup {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        self.reconcile_focus_mode(window, cx);
        self.advance_folds(window, cx.reduce_motion());
        let (theme, reduce) = (self.theme, cx.reduce_motion());
        if self.visible && self.long_page.is_some() { return self.render_long_image(window, theme, cx); }
        let (open_gen, view_gen, slide_dir) = (self.open_gen, self.view_gen, self.tab_slide_dir);
        let minute = chrono::Utc::now().timestamp().div_euclid(60);
        if minute != self.label_minute || self.time_labels.len() > 512 { self.time_labels.clear(); self.label_minute = minute; }
        let width = window.viewport_size().width.as_f32();
        let body: AnyElement = if !self.visible { div().into_any_element() }
            else if self.settings_open { self.render_settings_view(window, theme, cx) }
            else if self.preview_image.is_some() { self.render_image_preview_view(theme, window, cx) }
            else if self.active_tab == ActiveTab::Accounts { self.render_accounts_view(window, theme, cx) }
            else if self.active_tab == ActiveTab::Snippets { self.render_snippets_view(theme, cx) }
            else { self.render_feed_view(theme, cx) };
        let body_wrap = div().flex_1().w_full().flex().flex_col().overflow_hidden().child(body);
        let animated_body = if reduce { body_wrap.into_any_element() } else {
            body_wrap.with_spring(("tab-body", view_gen),
                SpringAnimation::new(SpringConfig::new(480., 36., 1.)).to(AnimationPhase(1.)).from(AnimationPhase(0.)).with_epsilon(0.004),
                move |el, p| el.ml(px(slide_dir * (1. - p.0) * 16.))).into_any_element()
        };
        let show_filter_bar = !self.settings_open && self.preview_image.is_none() && self.folds.filter.mounted();
        let filter_el = show_filter_bar.then(|| {
            let p = self.folds.filter.amount();
            div().w_full().overflow_hidden().flex_shrink_0().child(self.render_feed_filter(theme, cx))
                .h(px(p * 34.)).opacity(p.min(1.))
        });
        let inner = div().size_full().flex().flex_col().overflow_hidden()
            .child(self.render_top_bar(theme, cx))
            .when(self.preview_image.is_none(), |el| el.child(self.render_spring_search_bar(window, theme, cx)))
            .when(!self.settings_open && self.preview_image.is_none(), |el| el.child(self.render_segmented_tabs(width, theme, cx)))
            .when_some(filter_el, |el, f| el.child(f))
            .when(!self.settings_open && self.preview_image.is_none() && self.active_tab == ActiveTab::Media && !self.menu.filters.is_empty(), |el| el.child(self.render_media_filters(width, theme, cx)))
            .child(animated_body)
            .when(self.preview_image.is_none(), |el| el.child(self.render_selection_slot(width, window, theme, cx)))
            .when_some(self.render_sequential_paste_bar(theme, cx), |el, b| el.child(b));
        let inner = if reduce { inner.into_any_element() } else {
            inner.with_spring(("popup-open", open_gen),
                SpringAnimation::new(SpringConfig::new(440., 32., 1.)).to(AnimationPhase(1.)).from(AnimationPhase(0.)).with_epsilon(0.004),
                |el, p| el.mt(px((1. - p.0) * 10.)).opacity(0.55 + 0.45 * p.0.clamp(0., 1.))).into_any_element()
        };

        let panel = ui::surface(theme.window_bg, theme.border_strong, 14.)
            .id("clipboard-popup").role(Role::Dialog).aria_label("剪贴板历史")
            .key_context(if self.settings_open { "ClipSettings" } else { "ClipPopup" })
            .track_focus(&self.focus_handle)
            .on_action(cx.listener(Self::select_next)).on_action(cx.listener(Self::select_prev))
            .on_action(cx.listener(Self::paste_selected)).on_action(cx.listener(Self::paste_selected_plain))
            .on_action(cx.listener(Self::copy_selected_only)).on_action(cx.listener(Self::toggle_pin_selected))
            .on_action(cx.listener(Self::toggle_multi_select))
            .on_modifiers_changed(cx.listener(|t, ev: &gpui::ModifiersChangedEvent, _, _| { t.ctrl_tap_armed = ev.modifiers == gpui::Modifiers::control() && t.can_toggle_on_ctrl(); }))
            .capture_any_mouse_down(cx.listener(|t, ev: &MouseDownEvent, _, cx| {
                t.ctrl_tap_armed = false;
                if ev.button == MouseButton::Left { t.wheel.stop(); t.end_sweep(cx); t.swept = false; t.finish_window_drag(cx); }
            }))
            .capture_any_mouse_up(cx.listener(|t, ev: &gpui::MouseUpEvent, w, cx| {
                t.ctrl_tap_armed = false;
                if ev.button == MouseButton::Left {
                    t.sweep_tick(w, cx);
                    t.end_sweep(cx);
                    if t.finish_quota_bar_drag(cx) || t.finish_window_drag(cx) { cx.stop_propagation(); }
                }
            }))
            .on_mouse_up_out(MouseButton::Left, cx.listener(|t, _, w, cx| {
                t.sweep_tick(w, cx);
                t.end_sweep(cx);
                if t.finish_quota_bar_drag(cx) || t.finish_window_drag(cx) { cx.stop_propagation(); }
            }))
            .on_scroll(cx.listener(|t, _, _, _| t.ctrl_tap_armed = false))
            .on_action(cx.listener(|t, _: &ToggleOnCtrlTap, w, cx| { if std::mem::take(&mut t.ctrl_tap_armed) && t.sweep.is_none() && t.can_toggle_on_ctrl() { t.toggle_multi_select_mode(w, cx); } }))
            .on_action(cx.listener(Self::delete_selected)).on_action(cx.listener(Self::on_toggle_search))
            .on_action(cx.listener(Self::on_toggle_window_pin)).on_action(cx.listener(Self::dismiss_popup))
            .on_action(cx.listener(|t, _: &QuickSlot1, w, cx| t.trigger_quick_slot(1, w, cx)))
            .on_action(cx.listener(|t, _: &QuickSlot2, w, cx| t.trigger_quick_slot(2, w, cx)))
            .on_action(cx.listener(|t, _: &QuickSlot3, w, cx| t.trigger_quick_slot(3, w, cx)))
            .on_action(cx.listener(|t, _: &QuickSlot4, w, cx| t.trigger_quick_slot(4, w, cx)))
            .on_action(cx.listener(|t, _: &QuickSlot5, w, cx| t.trigger_quick_slot(5, w, cx)))
            .on_action(cx.listener(|t, _: &QuickSlot6, w, cx| t.trigger_quick_slot(6, w, cx)))
            .on_action(cx.listener(|t, _: &QuickSlot7, w, cx| t.trigger_quick_slot(7, w, cx)))
            .on_action(cx.listener(|t, _: &QuickSlot8, w, cx| t.trigger_quick_slot(8, w, cx)))
            .on_action(cx.listener(|t, _: &QuickSlot9, w, cx| t.trigger_quick_slot(9, w, cx)))
            .on_key_down(cx.listener(|t, ev: &gpui::KeyDownEvent, w, cx| {
                let plain = !ev.keystroke.modifiers.control && !ev.keystroke.modifiers.alt && !ev.keystroke.modifiers.platform;
                if t.preview_image.is_some() && plain {
                    match ev.keystroke.key.as_str() {
                        "space" => t.close_image_preview(w, cx),
                        "=" | "+" => t.zoom_preview_by_factor(1.25, None, cx),
                        "-" => t.zoom_preview_by_factor(1. / 1.25, None, cx),
                        "0" => t.reset_preview_zoom(cx),
                        "]" => t.step_preview_window_size(true, w, cx),
                        "[" => t.step_preview_window_size(false, w, cx),
                        _ => return,
                    }
                    return;
                }
                if ev.keystroke.key == "space" && plain && !ev.keystroke.modifiers.shift && !t.settings_open
                    && !matches!(t.active_tab, ActiveTab::Accounts | ActiveTab::Snippets)
                    && !t.search_input.read(cx).focus_handle(cx).is_focused(w)
                    && !t.custom_sep_input.read(cx).focus_handle(cx).is_focused(w)
                    && let Some(it) = t.items.get(t.selected_idx).cloned() && Self::is_previewable_image(&it)
                { t.open_image_preview(it, w, cx); }
            }))
            .on_mouse_move(cx.listener(|t, ev: &gpui::MouseMoveEvent, _, cx| {
                t.update_quota_bar_drag(ev.position.x.as_f32(), cx);
                t.handle_attachment_move(ev, cx);
                t.handle_preview_mouse_move(ev, cx);
            }))
            .on_mouse_up(MouseButton::Left, cx.listener(|t, _, _, cx| t.end_preview_pan(cx)))
            .relative().size_full().flex().flex_col().font_family("Microsoft YaHei UI")
            .shadow(theme.window_shadows()).text_color(theme.text_primary).overflow_hidden().child(inner);

        div().relative().size_full().child(panel).font_family("Microsoft YaHei UI")
            .children(self.render_feedback(theme, reduce)).children(self.render_window_handles(theme, cx)).into_any_element()
    }
}

impl Focusable for ClipboardPopup { fn focus_handle(&self, _: &App) -> FocusHandle { self.focus_handle.clone() } }

fn resolve_backdrop(name: &str) -> SystemBackdrop {
    match name { "mica" => SystemBackdrop::Mica, "solid" => SystemBackdrop::Auto, _ => SystemBackdrop::Acrylic }
}

fn build_smart_pill(item: &ClipItem, t: Theme) -> Option<(&'static str, String, Rgba, Rgba)> {
    if item.is_encrypted { Some(("icons/lock.svg", "加密保险箱".into(), t.violet_soft, t.violet)) }
    else if item.meta.is_jwt { Some(("icons/key.svg", "JWT 令牌 · 点更多离线解码".into(), t.violet_soft, t.violet)) }
    else if let Some(ref h) = item.meta.timestamp_human { Some(("icons/clock.svg", h.clone(), t.sky_soft, t.sky)) }
    else if item.meta.is_url && item.meta.has_tracking_params { Some(("icons/link.svg", "含追踪参数 · 点更多一键净化".into(), t.emerald_soft, t.emerald)) }
    else if item.meta.is_json { Some(("icons/code.svg", "JSON".into(), t.sky_soft, t.sky)) }
    else if item.kind == ItemKind::RichText { Some(("icons/code.svg", "HTML 富文本".into(), t.amber_soft, t.amber)) }
    else if item.is_sensitive { Some(("icons/shield.svg", "敏感凭据 · MCP 已屏蔽".into(), t.amber_soft, t.amber)) }
    else { None }
}

fn short_app_name(app: &str) -> String {
    app.strip_suffix(".exe").or_else(|| app.strip_suffix(".EXE")).unwrap_or(app).to_string()
}

fn compact_excerpt(s: &str, max_chars: usize) -> String {
    let cleaned = s.replace(['\r', '\n', '\t'], " ");
    let mut out = String::new();
    for (i, ch) in cleaned.trim().chars().enumerate() { if i >= max_chars { out.push('…'); break; } out.push(ch); }
    out
}

fn multiline_excerpt(s: &str, max_chars: usize, max_lines: usize) -> String {
    let (mut out, mut chars, mut lines, mut trunc) = (String::new(), 0usize, 0usize, false);
    for raw in s.trim().lines() {
        if lines >= max_lines { trunc = true; break; }
        if lines > 0 { out.push('\n'); }
        for ch in raw.trim_end().chars() { if chars >= max_chars { trunc = true; break; } out.push(ch); chars += 1; }
        if trunc { break; }
        lines += 1;
    }
    if trunc { out.push('…'); }
    out
}

fn format_bytes(b: u64) -> String {
    const KB: f64 = 1024.; const MB: f64 = KB * 1024.;
    if b as f64 >= MB * 1024. { format!("{:.1} GB", b as f64 / (MB * 1024.)) }
    else if b as f64 >= MB { format!("{:.1} MB", b as f64 / MB) }
    else if b as f64 >= KB { format!("{:.1} KB", b as f64 / KB) }
    else { format!("{b} B") }
}

fn format_copy_timestamp(ts_ms: i64, compact: bool) -> String {
    let Some(date) = chrono::DateTime::from_timestamp_millis(ts_ms) else { return String::new(); };
    let (date, now) = (date.with_timezone(&Local), Local::now());
    date.format(if date.date_naive() == now.date_naive() { "%H:%M:%S" }
        else if date.year() == now.year() { if compact { "%m-%d %H:%M" } else { "%m-%d %H:%M:%S" } }
        else if compact { "%y-%m-%d %H:%M" } else { "%Y-%m-%d %H:%M" }).to_string()
}

fn format_file_mtime(ts_ms: i64) -> String {
    let Some(date) = chrono::DateTime::from_timestamp_millis(ts_ms) else { return String::new(); };
    let (date, now) = (date.with_timezone(&Local), Local::now());
    date.format(if date.date_naive() == now.date_naive() { "%H:%M:%S" } else if date.year() == now.year() { "%m-%d %H:%M" } else { "%Y-%m-%d %H:%M" }).to_string()
}

fn format_full_timestamp(ts_ms: i64) -> String {
    chrono::DateTime::from_timestamp_millis(ts_ms).map(|d| d.with_timezone(&Local).format("%Y-%m-%d %H:%M:%S").to_string()).unwrap_or_default()
}

fn index_image_rows(rows: &mut Vec<usize>, start: usize, images: impl Iterator<Item = bool>) {
    rows.extend(images.enumerate().filter_map(|(i, img)| img.then_some(start + i)));
}

fn image_number_badge(n: usize) -> impl IntoElement {
    ui::badge_overlay(0x0a0d15d9, 0xffffffff, 12., format!("#{n}")).absolute().top(px(7.)).left(px(7.))
        .rounded(px(6.)).border_1().border_color(rgba(0xffffff36)).font_weight(FontWeight::SEMIBOLD)
}

#[cfg(test)]
mod starter_tests {
    use super::*;
    #[test]
    fn edited_snippets_are_visible() {
        let mut s = SnippetRecord { id: 1, title: "当前日期时间".into(), group_name: "常用模板".into(), template: "{{datetime}}".into(), hotkey_slot: Some(1), tags: vec![], use_count: 0, updated_at: 0 };
        assert!(is_starter(&s));
        s.template.push_str(" 评审");
        assert!(!is_starter(&s));
    }
}

#[cfg(test)]
mod image_number_tests {
    use super::index_image_rows;
    #[test]
    fn only_images_consume_numbers_across_pages_and_filtered_results() {
        let mut rows = Vec::new();
        index_image_rows(&mut rows, 0, [false, true, false, true].into_iter());
        index_image_rows(&mut rows, 4, [true, false, true].into_iter());
        assert_eq!(rows, [1, 3, 4, 6]);
        assert_eq!(rows.binary_search(&6).map(|i| i + 1), Ok(4));
        assert!(rows.binary_search(&5).is_err());
        rows.clear();
        index_image_rows(&mut rows, 0, [true, true].into_iter());
        assert_eq!(rows, [0, 1]);
    }
}
