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
mod updater;
use crate::search_input::{SearchInput, SearchQueryChanged};
use crate::theme::Theme;
use accounts::{AccountsPage, AccountsState};
use focus::{HideReason, PopupFocusMachine};
use preview::ImagePreviewState;
use chrono::{Datelike, Local};
use clip_core::menu::{MenuKey as Key, MenuLayout, Section};
use clip_core::{CoreEngine, CoreEvent, LiveSystemServices};
use clip_store::FeedFilter;
use clip_store::auth_preview::{self, AuthPreview};
use clip_store::{
    ClipItem, ItemKind, SnippetRecord, TransformKind, decode_jwt_preview,
    expand_snippet_variables, suggested_transforms_for, StoreStats,
};
use multiselect::{ImageAction, MergeSeparator};
use clip_win32::caret::{compute_popup_position, detect_caret_anchor};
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
    Animation, AnimationExt as _, AnimationPhase, AnyElement, App, ClickEvent, Context,
    CursorStyle, ElementId, Entity, FocusHandle, Focusable, IntoElement,
    KeyBinding, ListAlignment, ListState, MouseButton, MouseDownEvent, ObjectFit, Render,
    SharedString, SpringAnimation, SpringConfig, Subscription, Window, actions, div,
    ease_out_quint, img, list, prelude::*, px, rgba, svg,
};
use menu::{category, menu_label};
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

/// The normal All feed fits two full image cards with 6 px of bottom padding.
pub const POPUP_WIDTH_LOGICAL: f32 = 362.0;
pub const POPUP_HEIGHT_LOGICAL: f32 = 497.0;

// Changing the default window size must not change the thumbnail scale.
fn image_card_height(width: f32) -> f32 {
    (width * (160. / 408.)).clamp(140., 320.)
}

struct PopupTooltip(&'static str, Theme);

impl Render for PopupTooltip {
    fn render(&mut self, _: &mut Window, _: &mut Context<Self>) -> impl IntoElement {
        div().px(px(9.)).py(px(5.)).rounded(px(7.))
            .bg(self.1.panel_bg).border_1().border_color(self.1.border_strong)
            .text_color(self.1.text_primary).text_size(px(11.))
            .font_family("Microsoft YaHei UI").child(self.0)
    }
}

fn tooltip(text: &'static str, theme: Theme) -> impl Fn(&mut Window, &mut App) -> gpui::AnyView {
    move |_, cx| cx.new(|_| PopupTooltip(text, theme)).into()
}

/// Exclude the outer border, horizontal padding and track insets.
const TAB_TRACK_INSET: f32 = 2.0;
const PAGE_SIZE: usize = 256;

actions!(
    clip_popup,
    [
        SelectNext,
        SelectPrev,
        PasteSelected,
        PasteSelectedPlain,
        CopySelectedOnly,
        TogglePinSelected,
        ToggleMultiSelect,
        ToggleOnCtrlTap,
        DeleteSelected,
        ToggleSearch,
        ToggleWindowPin,
        DismissPopup,
        QuickSlot1,
        QuickSlot2,
        QuickSlot3,
        QuickSlot4,
        QuickSlot5,
        QuickSlot6,
        QuickSlot7,
        QuickSlot8,
        QuickSlot9,
    ]
);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ActiveTab {
    All,
    Accounts,
    Pinned,
    Media,
    Shortcut(Key),
    Snippets,
    Vault,
}

fn is_starter(s: &SnippetRecord) -> bool {
    matches!(
        (
            s.title.as_str(),
            s.group_name.as_str(),
            s.template.as_str(),
            s.hotkey_slot
        ),
        ("当前日期时间", "常用模板", "{{datetime}}", Some(1))
            | ("随机 UUID v4", "开发工具", "{{uuid}}", Some(2))
            | (
                "Markdown 代码块包裹当前剪贴板",
                "开发工具",
                "```\n{{clipboard}}\n```",
                Some(3)
            )
    )
}

impl ActiveTab {
    fn label(&self) -> &'static str {
        match self {
            Self::All => "全部",
            Self::Accounts => "账号",
            Self::Pinned => "置顶",
            Self::Media => "图片与文件",
            Self::Shortcut(key) => menu_label(*key),
            Self::Snippets => "模板",
            Self::Vault => "保险箱",
        }
    }

    fn from_key(k: Key) -> Self {
        match k {
            Key::Accounts => Self::Accounts,
            Key::Pinned => Self::Pinned,
            Key::Media => Self::Media,
            Key::Vault => Self::Vault,
            Key::Snippets => Self::Snippets,
            other => Self::Shortcut(other),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CardExpansion {
    /// On-demand full text + smart transform / action drawer on any card.
    Actions(i64),
}

#[derive(Debug, Clone)]
enum UiBridgeMsg {
    Core(CoreEvent),
    Tray(TrayAction),
    PopupKey(PopupKeyAction),
}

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
    // The tray still offers shortcuts to hidden tools and tabs.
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
    multi_select: bool,
    selection_frame: Option<resize::SelectionFrame>,
    ctrl_tap_armed: bool,
    selected_order: Vec<i64>,
    selection_cache: Option<multiselect::SelectionCache>,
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

    /// Monotonic generation counters driving GPUI 0.3 oneshot micro-animations.
    open_gen: u64,
    view_gen: u64,
    drawer_gen: u64,
    toast_gen: u64,
    preview_gen: u64,

    /// On-demand GPU image cache (only decoded for currently visible cards; cleared on hide!).
    auth_cache: HashMap<i64, AuthPreview>,
    image_cache: HashMap<i64, thumbnails::Thumbnail>,
    image_dims: HashMap<i64, (u32, u32)>,
    image_pending: std::collections::HashSet<i64>,
    image_failed: std::collections::HashSet<i64>,
    image_clock: u64,
    time_labels: HashMap<(i64, bool), SharedString>,
    label_minute: i64,
    wheel: motion::Wheel,
    /// Lazy background cache of file modification timestamps for pre-existing DB file rows.
    file_mtime_cache: HashMap<i64, Vec<Option<i64>>>,
    file_mtime_pending: std::collections::HashSet<i64>,
    /// Full-size in-popup image lightbox preview state.
    preview_image: Option<ImagePreviewState>,
    preview_saved_rect: Option<clip_win32::RectI32>,
    preview_window_size: Option<(f32, f32)>,
    window_drag: Option<resize::WindowDrag>,
    /// Cached full text only for the currently expanded card (cleared on collapse/hide).
    expanded_text_cache: Option<(i64, String)>,
    stats_cache: StoreStats,
    policy_status: SystemClipboardPolicyStatus,
    toast: Option<(String, bool, Instant)>,
}

impl ClipboardPopup {
    pub fn register_keybindings(cx: &mut App) {
        SearchInput::register_keybindings(cx);
        cx.bind_keys([
            KeyBinding::new("escape", DismissPopup, Some("ClipSettings")),
            KeyBinding::new("ctrl-f", ToggleSearch, Some("ClipSettings")),
            KeyBinding::new("ctrl-l", ToggleWindowPin, Some("ClipSettings")),
            KeyBinding::new("down", SelectNext, Some("ClipPopup")),
            KeyBinding::new("up", SelectPrev, Some("ClipPopup")),
            KeyBinding::new("enter", PasteSelected, Some("ClipPopup")),
            KeyBinding::new("shift-enter", PasteSelectedPlain, Some("ClipPopup")),
            KeyBinding::new("ctrl-c", CopySelectedOnly, Some("ClipPopup")),
            KeyBinding::new("ctrl-p", TogglePinSelected, Some("ClipPopup")),
            KeyBinding::new("ctrl", ToggleOnCtrlTap, Some("ClipPopup")),
            KeyBinding::new("ctrl-m", ToggleMultiSelect, Some("ClipPopup")),
            KeyBinding::new("ctrl-f", ToggleSearch, Some("ClipPopup")),
            KeyBinding::new("ctrl-l", ToggleWindowPin, Some("ClipPopup")),
            KeyBinding::new("delete", DeleteSelected, Some("ClipPopup")),
            KeyBinding::new("escape", DismissPopup, Some("ClipPopup")),
            KeyBinding::new("alt-1", QuickSlot1, Some("ClipPopup")),
            KeyBinding::new("alt-2", QuickSlot2, Some("ClipPopup")),
            KeyBinding::new("alt-3", QuickSlot3, Some("ClipPopup")),
            KeyBinding::new("alt-4", QuickSlot4, Some("ClipPopup")),
            KeyBinding::new("alt-5", QuickSlot5, Some("ClipPopup")),
            KeyBinding::new("alt-6", QuickSlot6, Some("ClipPopup")),
            KeyBinding::new("alt-7", QuickSlot7, Some("ClipPopup")),
            KeyBinding::new("alt-8", QuickSlot8, Some("ClipPopup")),
            KeyBinding::new("alt-9", QuickSlot9, Some("ClipPopup")),
        ]);
    }

    pub fn new(
        engine: Arc<CoreEngine>,
        services: Option<Arc<LiveSystemServices>>,
        tray: Option<Arc<SystemTray>>,
        start_visible: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let hwnd_raw = hwnd_from_window_handle(window);
        let cfg = engine.config();
        let theme = Theme::resolve(&cfg.theme_mode, cfg.follow_system_accent);

        if let Some(hwnd) = hwnd_raw {
            let backdrop = resolve_backdrop(&cfg.backdrop);
            let _ = configure_popup_hwnd(hwnd, theme.is_dark, backdrop);
            if !start_visible {
                hide_popup_hwnd(hwnd);
                trim_working_set();
            }
        }

        let search_input = cx.new(|cx| {
            SearchInput::new(
                "搜关键词 / 拼音(hyjy) / 橙色 色号 / 金额 >1000 / 昨天 微信",
                theme,
                cx,
            )
        });
        let custom_sep_input = cx.new(|cx| {
            SearchInput::new_with_id(
                "custom-sep-input",
                "自定义分隔符",
                "输入分隔符（如 | 或 \\n---\\n）",
                theme,
                cx,
            )
        });
        let accounts = AccountsState::new(theme, cx);

        let search_sub = cx.subscribe_in(
            &search_input,
            window,
            |this, _, ev: &SearchQueryChanged, _window, cx| {
                if !this.visible || !this.search_open || this.search_query == ev.0 {
                    return;
                }
                this.search_query = ev.0.clone();
                if this.active_tab == ActiveTab::Accounts {
                    cx.notify();
                    return;
                }
                this.selected_idx = 0;
                this.expanded = None;
                this.schedule_search(cx, true, false);
            },
        );
        let custom_sep_sub = cx.subscribe_in(
            &custom_sep_input,
            window,
            |this, _, _ev: &SearchQueryChanged, _window, cx| {
                if this.multi_select && this.merge_panel_open {
                    this.refresh_merge_preview(cx);
                    cx.notify();
                }
            },
        );
        let acc_imp_site_sub = cx.subscribe_in(
            &accounts.import_site_input,
            window,
            |this, _, _ev: &SearchQueryChanged, _window, cx| {
                if this.active_tab == ActiveTab::Accounts {
                    this.run_paste_import_parse(cx);
                    cx.notify();
                }
            },
        );
        let acc_imp_sep_sub = cx.subscribe_in(
            &accounts.import_sep_input,
            window,
            |this, _, _ev: &SearchQueryChanged, _window, cx| {
                if this.active_tab == ActiveTab::Accounts {
                    this.run_paste_import_parse(cx);
                    cx.notify();
                }
            },
        );
        let acc_totp_sub = cx.subscribe_in(
            &accounts.totp_input,
            window,
            |this, _, _ev: &SearchQueryChanged, _window, cx| {
                if this.active_tab == ActiveTab::Accounts {
                    cx.notify();
                }
            },
        );

        let act_sub = cx.observe_window_activation(window, |this, window, cx| {
            this.handle_window_activation_change(window, cx);
        });

        let bounds_sub = cx.observe_window_bounds(window, |this, _, _| {
            this.sync_outside_click_watch(None);
        });
        let weak = cx.weak_entity();
        window.on_window_should_close(cx, move |window, cx| {
            let _ = weak.update(cx, |this, cx| this.hide_popup(window, cx));
            false
        });

        let focus_handle = cx.focus_handle();

        // Whenever any RustClip SearchInput receives GPUI focus, immediately reconcile
        // the Win32 non-activating state machine so full Chinese IME works natively.
        let mut subscriptions = vec![
            search_sub,
            custom_sep_sub,
            acc_imp_site_sub,
            acc_imp_sep_sub,
            acc_totp_sub,
            act_sub,
            bounds_sub,
        ];
        for inp in [
            &search_input,
            &custom_sep_input,
            &accounts.site_input,
            &accounts.user_input,
            &accounts.pass_input,
            &accounts.totp_input,
            &accounts.extra_link_input,
            &accounts.provider_input,
            &accounts.alias_input,
            &accounts.import_site_input,
            &accounts.import_sep_input,
            &accounts.master_input,
            &accounts.master_confirm_input,
        ] {
            let fh = inp.read(cx).focus_handle(cx);
            subscriptions.push(cx.on_focus_in(&fh, window, |this, window, cx| {
                this.reconcile_focus_mode(window, cx);
            }));
        }

        // Zero-CPU idle event forwarder: bridges crossbeam channels -> async-channel -> GPUI foreground
        let (ui_tx, ui_rx) = async_channel::bounded::<UiBridgeMsg>(128);
        let core_rx = engine.events().clone();
        let tray_rx = tray.as_ref().map(|t| t.receiver().clone());
        let key_rx = popup_key_receiver();

        std::thread::Builder::new()
            .name("rust-clip-ui-bridge".into())
            .spawn(move || {
                if let Some(trx) = tray_rx {
                    loop {
                        crossbeam_channel::select! {
                            recv(core_rx) -> msg => match msg {
                                Ok(ev) => {
                                    if ui_tx.send_blocking(UiBridgeMsg::Core(ev)).is_err() {
                                        break;
                                    }
                                }
                                Err(_) => break,
                            },
                            recv(trx) -> msg => match msg {
                                Ok(act) => {
                                    if ui_tx.send_blocking(UiBridgeMsg::Tray(act)).is_err() {
                                        break;
                                    }
                                }
                                Err(_) => break,
                            },
                            recv(key_rx) -> msg => match msg {
                                Ok(act) => {
                                    if ui_tx.send_blocking(UiBridgeMsg::PopupKey(act)).is_err() {
                                        break;
                                    }
                                }
                                Err(_) => break,
                            }
                        }
                    }
                } else {
                    loop {
                        crossbeam_channel::select! {
                            recv(core_rx) -> msg => match msg {
                                Ok(ev) => {
                                    if ui_tx.send_blocking(UiBridgeMsg::Core(ev)).is_err() {
                                        break;
                                    }
                                }
                                Err(_) => break,
                            },
                            recv(key_rx) -> msg => match msg {
                                Ok(act) => {
                                    if ui_tx.send_blocking(UiBridgeMsg::PopupKey(act)).is_err() {
                                        break;
                                    }
                                }
                                Err(_) => break,
                            }
                        }
                    }
                }
            })
            .ok();

        cx.spawn_in(window, async move |this, cx| {
            while let Ok(msg) = ui_rx.recv().await {
                let res = this.update_in(cx, |popup, window, cx| {
                    popup.handle_bridge_msg(msg, window, cx);
                });
                if res.is_err() {
                    break;
                }
            }
        })
        .detach();

        let list_state = ListState::new(0, ListAlignment::Top, px(320.0));
        let weak = cx.weak_entity();
        list_state.set_scroll_handler(move |event, _, cx| {
            if event.visible_range.end.saturating_add(16) >= event.count {
                // GPUI borrows the list during scroll dispatch. Splice after it returns.
                let weak = weak.clone();
                let count = event.count;
                cx.defer(move |cx| {
                    let _ = weak.update(cx, |view, cx| {
                        if view.visible && view.items.len() == count && view.has_more {
                            view.load_more(cx);
                            cx.notify();
                        }
                    });
                });
            }
        });
        let selected_order = engine.store().load_selection().unwrap_or_default();
        let updater = updater::UpdaterState::new(engine.data_dir());
        let mut popup = Self {
            menu: MenuLayout::load(engine.data_dir()),
            editor: None,
            engine,
            services,
            tray,
            hwnd_raw,
            theme,
            visible: start_visible,
            window_pinned: false,
            preview_locked: false,
            dialog_open: false,
            saving_images: false,
            sweep: None,
            swept: false,
            suppress_blur_until: start_visible.then(|| Instant::now() + Duration::from_millis(350)),
            prev_window: None,
            focus: PopupFocusMachine::new(start_visible),
            updater,
            focus_handle: focus_handle.clone(),
            search_input,
            custom_sep_input,
            search_query: String::new(),
            search_epoch: 0,
            search_busy: false,
            search_job: None,
            paging: false,
            search_open: false, // Collapsed by default!
            settings_open: false,
            security_open: false,
            more_open: false,
            list_state,
            has_more: false,
            clear_deadline: None,
            _subscriptions: subscriptions,
            active_tab: ActiveTab::All,
            feed_filter: FeedFilter::default(),
            filter_open: false,
            media_filter: None,
            expanded: None,
            multi_select: !selected_order.is_empty(),
            selection_frame: None,
            ctrl_tap_armed: false,
            selected_order,
            selection_cache: None,
            last_multi_anchor: None,
            selection_scroll: None,
            attachment_press: None,
            image_action: ImageAction::Idle,
            merge_panel_open: false,
            batch_more: false,
            long_page: None,
            long_gen: 0,
            capturing: false,
            merge_sep: MergeSeparator::Newline,
            merge_dedup: false,
            merge_preview_cache: None,
            batch_delete_deadline: None,
            accounts,
            items: Vec::new(),
            image_rows: Vec::new(),
            snippets: Vec::new(),
            selected_idx: 0,
            selected_snippet_idx: 0,
            open_gen: 1,
            view_gen: 1,
            drawer_gen: 1,
            toast_gen: 1,
            preview_gen: 1,
            auth_cache: HashMap::new(),
            image_cache: HashMap::new(),
            image_dims: HashMap::new(),
            image_pending: Default::default(),
            image_failed: Default::default(),
            image_clock: 0,
            time_labels: HashMap::new(),
            label_minute: 0,
            wheel: motion::Wheel::default(),
            file_mtime_cache: HashMap::new(),
            file_mtime_pending: Default::default(),
            preview_image: None,
            preview_saved_rect: None,
            preview_window_size: None,
            window_drag: None,
            expanded_text_cache: None,
            stats_cache: StoreStats::default(),
            policy_status: query_system_policy_status(),
            toast: None,
        };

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

    /// Open directly on the Accounts/Quota tab for isolated visual preview examples.
    pub fn open_accounts_preview(
        &mut self,
        expand_limited_plugin: Option<&str>,
        plugins_open: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.preview_locked = true;
        self.suppress_blur_until = Some(Instant::now() + Duration::from_secs(600));
        self.open_accounts_tab(window, cx);
        self.accounts.quota.plugins_open = plugins_open;
        if let Some(pid) = expand_limited_plugin {
            if !self
                .accounts
                .quota
                .expanded_limited
                .iter()
                .any(|x| x == pid)
            {
                self.accounts.quota.expanded_limited.push(pid.to_string());
            }
        }
        self.sync_outside_click_watch(None);
        self.reconcile_focus_mode(window, cx);
        cx.notify();
    }

    /// Synchronize the zero-overhead `WH_MOUSE_LL` outside-click light-dismiss sentinel
    /// and `WH_KEYBOARD_LL` non-activated navigation capture with current popup state.
    fn sync_outside_click_watch(&self, fallback_rect: Option<(i32, i32, i32, i32)>) {
        let snap = self.focus_snapshot();
        set_popup_key_capture(snap.should_capture_popup_keys());
        if !snap.should_watch_outside_click() {
            set_outside_click_watch(false, None);
            return;
        }
        let rect = self
            .hwnd_raw
            .and_then(query_hwnd_screen_rect)
            .map(|r| (r.left, r.top, r.right, r.bottom))
            .or(fallback_rect);
        set_outside_click_watch(rect.is_some(), rect);
    }

    fn apply_theme_from_config(&mut self, cx: &mut Context<Self>) {
        let cfg = self.engine.config();
        let next = Theme::resolve(&cfg.theme_mode, cfg.follow_system_accent);
        let dark_changed = next.is_dark != self.theme.is_dark;
        self.theme = next;
        self.search_input
            .update(cx, |inp, cx| inp.set_theme(next, cx));
        self.custom_sep_input
            .update(cx, |inp, cx| inp.set_theme(next, cx));
        self.accounts.set_theme(next, cx);
        if dark_changed {
            if let Some(hwnd) = self.hwnd_raw {
                let _ = configure_popup_hwnd(hwnd, next.is_dark, resolve_backdrop(&cfg.backdrop));
            }
        }
    }

    fn handle_bridge_msg(&mut self, msg: UiBridgeMsg, window: &mut Window, cx: &mut Context<Self>) {
        match msg {
            UiBridgeMsg::Core(ev) => match ev {
                CoreEvent::TogglePopup => {
                    if self.visible {
                        self.hide_popup_with_reason(HideReason::ReturnToTarget, window, cx);
                    } else {
                        self.show_popup_at_caret(window, cx);
                    }
                }
                CoreEvent::ShowPopup => self.show_popup_at_caret(window, cx),
                CoreEvent::HidePopup => {
                    if self.visible && !self.window_pinned && !self.preview_locked {
                        self.hide_popup_with_reason(HideReason::ExternalDismiss, window, cx);
                    }
                }
                CoreEvent::HistoryChanged => {
                    self.expanded_text_cache = None;
                    if self.visible {
                        self.refresh_list_with_cx(cx);
                        self.refresh_stats();
                        cx.notify();
                    }
                }
                CoreEvent::PasteStackChanged { .. } => cx.notify(),
                CoreEvent::Toast {
                    message,
                    is_warning,
                } => self.set_toast(message, is_warning, cx),
                CoreEvent::Quit => {
                    set_outside_click_watch(false, None);
                    set_popup_key_capture(false);
                    cx.quit();
                }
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
            TrayAction::OpenMore => {
                self.show_popup_at_caret(window, cx);
                self.settings_open = true;
                self.more_open = true;
                cx.notify();
            }
            TrayAction::ToggleStealthPaste => self.toggle_stealth_paste(cx),
            TrayAction::ToggleAutostart => self.toggle_autostart(cx),
            TrayAction::ToggleWindowsClipboardHistory => self.toggle_windows_history_policy(cx),
            TrayAction::ClearHotHistory => self.clear_hot_history(cx),
            TrayAction::Exit => {
                set_outside_click_watch(false, None);
                set_popup_key_capture(false);
                cx.quit();
            }
        }
    }

    fn show_popup_at_caret(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.capturing { return; }
        self.release_long_page(cx);
        let prev = capture_foreground_window();
        if !self.visible
            || prev
                .as_ref()
                .is_some_and(|p| Some(p.hwnd_raw) != self.hwnd_raw)
        {
            self.prev_window = prev.filter(|p| Some(p.hwnd_raw) != self.hwnd_raw);
        }
        self.engine.set_last_external_target(self.prev_window.clone());

        self.apply_theme_from_config(cx);
        self.cancel_search();
        self.search_open = false;
        self.settings_open = false;
        self.security_open = false;
        self.more_open = false;
        self.editor = None;
        self.take_preview(cx);
        self.preview_saved_rect = None;
        self.selection_frame = None;
        self.window_drag = None;
        if !self.multi_select || matches!(self.active_tab, ActiveTab::Accounts | ActiveTab::Snippets) {
            self.active_tab = ActiveTab::All;
        }
        self.leave_accounts_session(window, cx);
        self.prune_expired_quick_login();
        self.filter_open = false;
        self.expanded = None;
        self.attachment_press = None;
        self.merge_preview_cache = None;
        self.batch_delete_deadline = None;
        self.selected_idx = 0;
        self.open_gen = self.open_gen.wrapping_add(1);
        self.search_input
            .update(cx, |inp, cx| inp.clear(window, cx));
        self.refresh_list_with_cx(cx);
        self.refresh_stats();
        if self.multi_select {
            if let Some((id, mut pos)) = self.selection_scroll.take() {
                if pos.item_ix >= self.items.len() && self.has_more {
                    self.replace_feed(self.page_reader(0, pos.item_ix + PAGE_SIZE)());
                    self.list_state.reset(self.items.len());
                }
                if let Some(index) = self.items.iter().position(|it| it.id == id) {
                    pos.item_ix = index;
                    self.list_state.scroll_to(pos);
                }
            }
            if self.merge_panel_open {
                self.refresh_merge_preview(cx);
            }
        }

        self.ctrl_tap_armed = false;
        self.sweep = None;
        self.swept = false;
        self.visible = true;
        self.ensure_quick_login_ticker(cx);
        self.maybe_check_updates_silently(cx);
        self.suppress_blur_until = Some(Instant::now() + Duration::from_millis(120));
        self.reconcile_focus_mode(window, cx);
        if let Some(hwnd) = self.hwnd_raw {
            let generation = self.open_gen;
            let saved_size = self.engine.config().popup_size;
            // SetWindowPos dispatches synchronous WM_MOVE/WM_SIZE. Let GPUI release
            // its mutable borrow and discard stale requests after rapid toggles.
            cx.spawn_in(window, async move |this, cx| {
                let activate = match this.update_in(cx, |view, _, _| {
                    (view.visible && view.open_gen == generation).then(|| view.focus.is_activated())
                }) {
                    Ok(Some(act)) => act,
                    _ => return,
                };
                let anchor = detect_caret_anchor();
                let (w, h) = resize::fit_size(saved_size, anchor.monitor_work_area, anchor.dpi);
                let (x, y) = compute_popup_position(&anchor, w, h);
                let shown = show_popup_hwnd(hwnd, x, y, w, h, activate);
                let _ = this.update_in(cx, |view, window, cx| {
                    if shown.is_ok() {
                        view.sync_outside_click_watch(Some((x, y, x + w, y + h)));
                        window.refresh();
                    } else {
                        view.hide_popup_with_reason(HideReason::ExternalDismiss, window, cx);
                    }
                });
            })
            .detach();
        }
        window.focus(&self.focus_handle, cx);
        cx.notify();
    }

    fn hide_popup(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.hide_popup_with_reason(HideReason::ReturnToTarget, window, cx);
    }

    fn hide_popup_with_reason(
        &mut self,
        reason: HideReason,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.end_sweep(cx);
        if self.visible && self.multi_select && !self.search_open {
            let pos = self.list_state.logical_scroll_top();
            self.selection_scroll = self.items.get(pos.item_ix).map(|it| (it.id, pos));
        }
        let focus_effects = self.focus.on_hide(reason);
        set_outside_click_watch(false, None);
        set_popup_key_capture(false);
        let restore_target = focus_effects
            .restore_target_foreground
            .then(|| {
                self.prev_window
                    .clone()
                    .or_else(|| self.engine.last_external_target())
            })
            .flatten();
        if let Some(hwnd) = self.hwnd_raw {
            hide_popup_hwnd(hwnd);
            if let Some(win) = restore_target {
                let _ = restore_foreground_hwnd(win.hwnd_raw, win.pid, Some(hwnd));
            }
        }
        if focus_effects.reset_gpui_focus_to_root {
            window.focus(&self.focus_handle, cx);
        }
        self.ctrl_tap_armed = false;
        self.wheel.stop();
        self.batch_more = false;
        self.release_long_page(cx);
        self.visible = false;
        self.window_pinned = false;
        self.toast = None;
        self.clear_deadline = None;
        self.cancel_search();
        self.search_open = false;
        self.close_settings_security(window, cx);
        self.settings_open = false;
        self.more_open = false;
        self.editor = None;
        self.expanded = None;
        self.take_preview(cx);
        self.preview_saved_rect = None;
        self.selection_frame = None;
        self.window_drag = None;
        self.leave_accounts_session(window, cx);
        self.attachment_press = None;
        self.merge_preview_cache = None;
        self.batch_delete_deadline = None;
        self.search_input
            .update(cx, |inp, cx| inp.clear(window, cx));
        self.selection_cache = None;
        self.time_labels.clear();
        self.items.clear();
        self.image_rows.clear();
        self.list_state.reset(0);
        self.cool_thumbnails(cx);
        self.file_mtime_cache.clear();
        self.file_mtime_pending.clear();
        self.auth_cache.clear();
        self.image_pending.clear();
        self.image_failed.clear();
        self.expanded_text_cache = None;
        cx.notify();
    }

    fn build_effective_query(&self, raw: &str) -> (String, bool) {
        let mut prefix = String::new();
        let mut include_vault = false;
        match self.active_tab {
            ActiveTab::All | ActiveTab::Accounts | ActiveTab::Snippets => {}
            ActiveTab::Pinned => prefix.push_str("pinned:true "),
            ActiveTab::Media | ActiveTab::Shortcut(_) => {}
            ActiveTab::Vault => {
                prefix.push_str("vault:true ");
                include_vault = true;
            }
        }
        (format!("{prefix}{raw}").trim().to_string(), include_vault)
    }

    fn page_reader(&self, offset:usize, limit:usize) -> impl FnOnce()->(Vec<Arc<ClipItem>>,bool) + Send + 'static + use<> {
        let engine=self.engine.clone();
        let (tab,filter,media)=(self.active_tab,self.feed_filter,self.media_filter);
        let text=self.search_query.clone();
        let raw=text.as_str();
        let (query, vault) = self.build_effective_query(raw);
        move || {
        let raw=text.as_str();
        // Fetch one extra item so an exact page of results does not trigger another scan.
        let store = engine.store();
        let mut items = match tab {
            ActiveTab::All if filter.active() => {
                store.filtered_feed(raw, filter, offset, limit + 1)
            }
            ActiveTab::Media | ActiveTab::Shortcut(_) => {
                let key = if let ActiveTab::Shortcut(k) = tab {
                    Some(k)
                } else {
                    media
                };
                match key {
                    Some(Key::Files) => {
                        store.media_page(raw, Some(ItemKind::Files), offset, limit + 1)
                    }
                    Some(k) => store.category_page(raw, category(k), offset, limit + 1),
                    None => store.media_page(raw, None, offset, limit + 1),
                }
            }
            _ => store.search_page(&query, offset, limit + 1, vault, true),
        }
        .unwrap_or_default();
        let more = items.len() > limit;
        items.truncate(limit);
        (items,more)
        }
    }
    fn replace_feed(&mut self, page: (Vec<Arc<ClipItem>>, bool)) {
        self.wheel.stop();
        (self.items, self.has_more) = page;
        self.image_rows.clear();
        self.index_images_from(0);
    }

    fn index_images_from(&mut self, start: usize) {
        self.selection_cache = None;
        // Index only new rows. Virtualized cards can render in any order.
        let images = self.items[start..].iter().map(|item| {
            item.kind == ItemKind::Image || CoreEngine::is_single_image_file(item)
        });
        index_image_rows(&mut self.image_rows, start, images);
    }

    fn cancel_search(&mut self){
        self.search_epoch=self.search_epoch.wrapping_add(1);
        self.search_job=None;
        self.search_busy=false;
        self.paging=false;
        self.search_query.clear();
    }
    fn schedule_search(&mut self, cx: &mut Context<Self>, typing: bool, append: bool) {
        let old = self.items.len();
        self.search_epoch = self.search_epoch.wrapping_add(1);
        let epoch = self.search_epoch;
        self.paging = append;
        self.search_busy = !append;
        let debounce_ms = if typing && !self.search_query.is_empty() {
            75
        } else {
            0
        };
        let read = self.page_reader(
            if append { old.saturating_sub(1) } else { 0 },
            PAGE_SIZE + usize::from(append),
        );
        let executor = cx.background_executor().clone();
        self.search_job = Some(cx.spawn(async move |this, cx| {
            if debounce_ms > 0 {
                executor.timer(Duration::from_millis(debounce_ms)).await;
            }
            let (rows, more) = executor.spawn(async move { read() }).await;
            let _ = this.update(cx, |view, cx| {
                if view.search_epoch != epoch || !view.visible || !view.search_open {
                    return;
                }
                view.search_busy = false;
                view.paging = false;
                if append {
                    if old != view.items.len()
                        || rows.first().map(|i| i.id) != view.items.last().map(|i| i.id)
                    {
                        view.refresh_list_with_cx(cx);
                        return;
                    }
                    view.items.extend(rows.into_iter().skip(1));
                    view.index_images_from(old);
                    view.list_state.splice(old..old, view.items.len() - old);
                } else {
                    let same = rows.len() == view.items.len()
                        && rows.iter().zip(&view.items).all(|(a, b)| {
                            a.id == b.id && a.last_used_at == b.last_used_at && a.pinned == b.pinned
                        });
                    if !same {
                        view.replace_feed((rows, more));
                        view.list_state.reset(view.items.len());
                    }
                    if typing && !view.items.is_empty() {
                        view.list_state.scroll_to_reveal_item(0);
                    }
                    view.selected_idx = view.selected_idx.min(view.items.len().saturating_sub(1));
                }
                view.has_more = more;
                cx.notify();
            });
        }));
    }
    fn refresh_list_with_cx(&mut self,cx:&mut Context<Self>){
        if self.multi_select && !self.selected_order.is_empty() {
            let old_len = self.selected_order.len();
            self.selected_order.retain(|id| !matches!(self.engine.store().get_item_arc(*id), Err(clip_store::StoreError::NotFound(_))));
            if self.selected_order.len() != old_len {
                self.batch_delete_deadline = None;
                self.merge_preview_cache = None;
                if self.selected_order.is_empty() {
                    self.merge_panel_open = false;
                } else if self.merge_panel_open {
                    self.refresh_merge_preview(cx);
                }
            }
        }
        if self.search_open { self.schedule_search(cx,false,false);return; }
        self.replace_feed(self.page_reader(0, PAGE_SIZE)());
        self.list_state.reset(self.items.len());
        self.selected_idx=self.selected_idx.min(self.items.len().saturating_sub(1));
    }

    fn load_more(&mut self, cx: &mut Context<Self>) {
        if self.search_busy || self.paging {return;}
        if self.search_open {self.schedule_search(cx,false,true);return;}
        let old = self.items.len();
        let (items, more) = self.page_reader(old.saturating_sub(1),PAGE_SIZE+1)();
        if items.first().map(|it| it.id) != self.items.last().map(|it| it.id) {
            self.refresh_list_with_cx(cx);
            return;
        }
        self.items.extend(items.into_iter().skip(1));
        self.index_images_from(old);
        self.list_state.splice(old..old, self.items.len() - old);
        self.has_more = more;
    }

    fn refresh_snippets(&mut self) {
        if let Ok(list) = self.engine.store().list_snippets() {
            self.snippets = list.into_iter().filter(|s| !is_starter(s)).collect();
            if self.selected_snippet_idx >= self.snippets.len() {
                self.selected_snippet_idx = self.snippets.len().saturating_sub(1);
            }
        }
    }

    fn refresh_stats(&mut self) {
        if let Ok(st) = self.engine.stats() {
            self.stats_cache = st;
        }
        if self.settings_open {
            self.policy_status = query_system_policy_status();
        }
    }

    fn set_toast(&mut self, message: impl Into<String>, is_warning: bool, cx: &mut Context<Self>) {
        self.toast_gen = self.toast_gen.wrapping_add(1);
        let generation = self.toast_gen;
        let delay = cx.background_executor().timer(Duration::from_secs(3));
        cx.spawn(async move |this, cx| {
            delay.await;
            let _ = this.update(cx, |view, cx| {
                if view.toast_gen == generation {
                    view.toast = None;
                    cx.notify();
                }
            });
        })
        .detach();
        self.toast = Some((
            message.into(),
            is_warning,
            Instant::now() + Duration::from_secs(3),
        ));
        cx.notify();
    }

    /// Return file modification timestamps (ms) for up to 3 displayed entries of a `Files` item.
    /// Newly captured files carry `modified_at_ms` directly in SQLite; legacy rows without it
    /// are probed asynchronously off the UI thread (fixed local drives only, never blocking UNC).
    fn resolve_file_mtimes(
        &mut self,
        item: &Arc<ClipItem>,
        cx: &mut Context<Self>,
    ) -> Vec<Option<i64>> {
        let count = item.file_entries.len().min(3);
        let direct: Vec<Option<i64>> = item
            .file_entries
            .iter()
            .take(count)
            .map(|f| f.modified_at_ms)
            .collect();
        if count == 0 || direct.iter().all(|m| m.is_some()) {
            return direct;
        }
        if let Some(cached) = self.file_mtime_cache.get(&item.id) {
            return direct
                .into_iter()
                .enumerate()
                .map(|(i, m)| m.or_else(|| cached.get(i).copied().flatten()))
                .collect();
        }
        let id = item.id;
        if self.file_mtime_pending.len() < 4 && self.file_mtime_pending.insert(id) {
            let paths: Vec<String> = item
                .file_entries
                .iter()
                .take(count)
                .map(|f| f.original_path.clone())
                .collect();
            let generation = self.open_gen;
            let task = cx.background_executor().spawn(async move {
                paths
                    .iter()
                    .map(|p| clip_store::probe_local_mtime_ms(std::path::Path::new(p)))
                    .collect::<Vec<_>>()
            });
            cx.spawn(async move |this, cx| {
                let probed = task.await;
                let _ = this.update(cx, |view, cx| {
                    if !view.visible || view.open_gen != generation {
                        return;
                    }
                    view.file_mtime_pending.remove(&id);
                    if view.file_mtime_cache.len() >= 128 {
                        view.file_mtime_cache.clear();
                    }
                    view.file_mtime_cache.insert(id, probed);
                    cx.notify();
                });
            })
            .detach();
        }
        direct
    }

    fn load_full_text_cached(&mut self, item: &ClipItem) -> String {
        if let Some((cid, ref txt)) = self.expanded_text_cache {
            if cid == item.id {
                return txt.clone();
            }
        }
        let full = self
            .engine
            .load_item_text(item)
            .unwrap_or_else(|_| item.preview_text.clone());
        let trimmed: String = full.chars().take(1800).collect();
        self.expanded_text_cache = Some((item.id, trimmed.clone()));
        trimmed
    }

    // ---- Keyboard & Mouse Actions ----

    fn toggle_search_bar(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.security_open {
            self.close_settings_security(window, cx);
        }
        self.settings_open = false;
        self.more_open = false;
        self.editor = None;
        if self.active_tab == ActiveTab::Snippets && !self.search_open {
            self.active_tab = ActiveTab::All;
            self.refresh_list_with_cx(cx);
        }
        self.search_open = !self.search_open;
        if self.search_open {
            let input_fh = self.search_input.read(cx).focus_handle(cx);
            window.focus(&input_fh, cx);
        } else {
            self.cancel_search();
            self.search_input
                .update(cx, |inp, cx| inp.clear(window, cx));
            self.refresh_list_with_cx(cx);
            window.focus(&self.focus_handle, cx);
        }
        self.reconcile_focus_mode(window, cx);
        cx.notify();
    }

    fn on_toggle_search(&mut self, _: &ToggleSearch, window: &mut Window, cx: &mut Context<Self>) {
        self.toggle_search_bar(window, cx);
    }

    fn set_window_pinned(&mut self, pinned: bool, cx: &mut Context<Self>) {
        self.window_pinned = pinned;
        self.sync_outside_click_watch(None);
        self.set_toast(
            if pinned {
                "已钉住浮窗 · 可自由拖放并连续粘贴"
            } else {
                "已取消钉住 · 点击窗外或粘贴后自动收起"
            },
            false,
            cx,
        );
    }

    fn on_toggle_window_pin(
        &mut self,
        _: &ToggleWindowPin,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.set_window_pinned(!self.window_pinned, cx);
    }

    fn set_theme_mode(&mut self, mode: &str, cx: &mut Context<Self>) {
        let mode_owned = mode.to_string();
        self.engine.update_config(|c| {
            c.theme_mode = mode_owned.clone();
            c.dark_mode = mode_owned != "light";
        });
        self.apply_theme_from_config(cx);
        let label = match mode {
            "light" => "已切换至浅色主题",
            "system" => "已跟随 Windows 主题",
            _ => "已切换至深色主题",
        };
        self.set_toast(label, false, cx);
    }

    fn quick_toggle_dark_light(&mut self, cx: &mut Context<Self>) {
        if self.theme.is_dark {
            self.set_theme_mode("light", cx);
        } else {
            self.set_theme_mode("dark", cx);
        }
    }

    fn select_next(&mut self, _: &SelectNext, window: &mut Window, cx: &mut Context<Self>) {
        if self.preview_image.is_some() {
            self.step_image_preview(1, window, cx);
            return;
        }
        if self.active_tab == ActiveTab::Snippets {
            if !self.snippets.is_empty() {
                self.selected_snippet_idx = (self.selected_snippet_idx + 1) % self.snippets.len();
                cx.notify();
            }
            return;
        }
        if !self.items.is_empty() {
            if self.has_more && self.selected_idx + 1 == self.items.len() {
                self.load_more(cx);
                if self.paging || self.items.is_empty() {
                    return;
                }
            }
            self.selected_idx = (self.selected_idx + 1) % self.items.len();
            self.wheel.stop();
            self.list_state.scroll_to_reveal_item(self.selected_idx);
            cx.notify();
        }
    }

    fn select_prev(&mut self, _: &SelectPrev, window: &mut Window, cx: &mut Context<Self>) {
        if self.preview_image.is_some() {
            self.step_image_preview(-1, window, cx);
            return;
        }
        if self.active_tab == ActiveTab::Snippets {
            if !self.snippets.is_empty() {
                self.selected_snippet_idx = if self.selected_snippet_idx == 0 {
                    self.snippets.len() - 1
                } else {
                    self.selected_snippet_idx - 1
                };
                cx.notify();
            }
            return;
        }
        if !self.items.is_empty() {
            self.selected_idx = if self.selected_idx == 0 {
                self.items.len() - 1
            } else {
                self.selected_idx - 1
            };
            self.wheel.stop();
            self.list_state.scroll_to_reveal_item(self.selected_idx);
            cx.notify();
        }
    }

    fn paste_selected(&mut self, _: &PasteSelected, window: &mut Window, cx: &mut Context<Self>) {
        if self.search_input.read(cx).composing()
            || self.custom_sep_input.read(cx).composing()
            || self.accounts.any_composing(cx)
        {
            return;
        }
        if let Some(prev) = self.take_preview(cx) {
            self.window_drag = None;
            if self.window_pinned {
                self.restore_normal_popup_rect(window, cx);
            } else {
                self.preview_saved_rect = None;
            }
            self.execute_paste_item(prev.id, None, window, cx);
            return;
        }
        if self.active_tab == ActiveTab::Accounts || (self.settings_open && self.security_open) {
            if self.accounts.needs_unlock {
                self.trigger_unlock_accounts(window, cx);
            }
            return;
        }
        if self.multi_select && !self.selected_order.is_empty() && self.active_tab != ActiveTab::Snippets {
            if self.selection_summary().supports_image_batch() {
                self.execute_image_batch(false, window, cx);
            } else {
                self.execute_merge_action(false, window, cx);
            }
            return;
        }
        if self.search_busy {
            self.search_epoch = self.search_epoch.wrapping_add(1);
            self.search_job = None;
            self.search_busy = false;
            self.replace_feed(self.page_reader(0, PAGE_SIZE)());
            self.list_state.reset(self.items.len());
            self.selected_idx = self.selected_idx.min(self.items.len().saturating_sub(1));
        }
        if self.active_tab == ActiveTab::Snippets {
            if let Some(snip) = self.snippets.get(self.selected_snippet_idx).cloned() {
                self.execute_paste_snippet(&snip, window, cx);
            }
            return;
        }
        if let Some(item) = self.items.get(self.selected_idx).cloned() {
            self.execute_paste_item(item.id, None, window, cx);
        }
    }

    fn paste_selected_plain(
        &mut self,
        _: &PasteSelectedPlain,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if let Some(item) = self.items.get(self.selected_idx).cloned() {
            self.execute_paste_item(item.id, Some(TransformKind::PlainText), window, cx);
        }
    }

    fn copy_item(&self, id: i64, cx: &mut Context<Self>) {
        let engine = self.engine.clone();
        let task = cx
            .background_executor()
            .spawn(async move { engine.copy_only(id, None) });
        cx.spawn(async move |this, cx| {
            let outcome = task.await;
            let _ = this.update(cx, |view, cx| match outcome {
                Ok(()) => view.set_toast("已复制到剪贴板", false, cx),
                Err(e) => view.set_toast(format!("复制失败 {e}"), true, cx),
            });
        })
        .detach();
    }

    fn copy_selected_only(
        &mut self,
        _: &CopySelectedOnly,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if let Some(ref prev) = self.preview_image {
            self.copy_item_as_image(prev.item.id, cx);
            return;
        }
        if self.multi_select && !matches!(self.active_tab, ActiveTab::Accounts | ActiveTab::Snippets)
            && self.selection_summary().supports_image_batch() {
            self.execute_image_batch(true, _window, cx);
            return;
        }
        if let Some(item) = self.items.get(self.selected_idx).cloned() {
            self.copy_item(item.id, cx);
        }
    }

    fn toggle_pin_selected(
        &mut self,
        _: &TogglePinSelected,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if let Some(item) = self.items.get(self.selected_idx).cloned() {
            let new_pin = !item.pinned;
            if self.engine.store().set_pinned(item.id, new_pin).is_ok() {
                self.refresh_list_with_cx(cx);
                self.set_toast(
                    if new_pin {
                        "已置顶收藏"
                    } else {
                        "已取消置顶"
                    },
                    false,
                    cx,
                );
            }
        }
    }

    fn can_toggle_on_ctrl(&self) -> bool {
        self.visible && !self.settings_open && self.preview_image.is_none()
            && !self.dialog_open && self.image_action == ImageAction::Idle && self.editor.is_none()
            && !matches!(self.active_tab, ActiveTab::Accounts | ActiveTab::Snippets)
    }

    fn toggle_multi_select(
        &mut self,
        _: &ToggleMultiSelect,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.toggle_multi_select_mode(cx);
    }

    fn delete_selected(
        &mut self,
        _: &DeleteSelected,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if let Some(item) = self.items.get(self.selected_idx).cloned() {
            if self.engine.store().delete_item(item.id).is_ok() {
                self.forget_thumbnail(item.id, cx);
                self.file_mtime_cache.remove(&item.id);
                if self.preview_image.as_ref().is_some_and(|p| p.item.id == item.id) {
                    self.take_preview(cx);
                }
                self.expanded = None;
                self.refresh_list_with_cx(cx);
                self.refresh_stats();
                self.set_toast("已删除条目", false, cx);
            }
        }
    }

    fn dismiss_popup(&mut self, _: &DismissPopup, window: &mut Window, cx: &mut Context<Self>) {
        if self.preview_image.is_some() {
            self.close_image_preview(window, cx);
            return;
        }
        if self.more_open && self.editor.take().is_some() {
            cx.notify();
            return;
        }
        if self.settings_open {
            if self.security_open {
                self.close_settings_security(window, cx);
                return;
            }
            self.settings_open = false;
            self.more_open = false;
            self.editor = None;
            self.view_gen = self.view_gen.wrapping_add(1);
            cx.notify();
            return;
        }
        if self.active_tab == ActiveTab::Accounts
            && !matches!(self.accounts.page, AccountsPage::List)
        {
            self.accounts.clear_sensitive_inputs(window, cx);
            self.accounts.page = AccountsPage::List;
            cx.notify();
            return;
        }
        if self.expanded.is_some() {
            self.expanded = None;
            cx.notify();
            return;
        }
        if self.merge_panel_open || self.batch_more {
            self.merge_panel_open = false;
            self.batch_more = false;
            cx.notify();
            return;
        }
        if self.multi_select && !matches!(self.active_tab, ActiveTab::Accounts | ActiveTab::Snippets) {
            self.hide_popup(window, cx);
            return;
        }
        if self.filter_open {
            self.filter_open = false;
            cx.notify();
            return;
        }
        if self.search_open {
            self.toggle_search_bar(window, cx);
            return;
        }
        self.hide_popup(window, cx);
    }

    fn trigger_quick_slot(&mut self, slot: u8, window: &mut Window, cx: &mut Context<Self>) {
        if let Ok(Some(item)) = self.engine.store().find_by_hotkey_slot(slot) {
            self.execute_paste_item(item.id, None, window, cx);
            return;
        }
        if let Some(snip) = self
            .snippets
            .iter()
            .find(|s| s.hotkey_slot == Some(slot))
            .cloned()
        {
            self.execute_paste_snippet(&snip, window, cx);
            return;
        }
        if let Some(item) = self.items.get((slot - 1) as usize).cloned() {
            self.execute_paste_item(item.id, None, window, cx);
        }
    }

    fn execute_paste_item(
        &mut self,
        item_id: i64,
        transform: Option<TransformKind>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let target = self.resolve_paste_target();
        self.prepare_window_for_paste(target.as_ref(), window, cx);
        let engine = Arc::clone(&self.engine);
        std::thread::spawn(move || {
            if let Err(e) = engine.paste_item(item_id, target.as_ref(), transform, None) {
                engine.emit(CoreEvent::Toast {
                    message: format!("粘贴失败: {e}"),
                    is_warning: true,
                });
            }
        });
    }

    fn execute_paste_snippet(
        &mut self,
        snip: &SnippetRecord,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let target = self.resolve_paste_target();
        let snip = snip.clone();
        self.prepare_window_for_paste(target.as_ref(), window, cx);
        let engine = Arc::clone(&self.engine);
        std::thread::spawn(move || {
            if let Err(e) = engine.paste_snippet(&snip, target.as_ref()) {
                engine.emit(CoreEvent::Toast {
                    message: format!("模板粘贴失败: {e}"),
                    is_warning: true,
                });
            }
        });
    }

    pub(super) fn execute_paste_raw_text(
        &mut self,
        text: String,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let target = self.resolve_paste_target();
        self.prepare_window_for_paste(target.as_ref(), window, cx);
        std::thread::spawn(move || {
            if clip_win32::clipboard::write_plain_text(&text, true).is_ok() {
                if let Some(win) = target.as_ref() {
                    let _ = clip_win32::paste::restore_focus_and_paste(win, None);
                }
            }
        });
    }

    // ---- Policy / Settings Toggles ----

    fn toggle_win_v_takeover(&mut self, cx: &mut Context<Self>) {
        let mut next = false;
        self.engine.update_config(|c| {
            c.intercept_win_v = !c.intercept_win_v;
            next = c.intercept_win_v;
        });
        if let Some(svc) = &self.services {
            svc.hotkey.set_intercept_win_v(next);
        }
        if let Some(t) = &self.tray {
            t.state().win_v_takeover.store(next, Ordering::Release);
        }
        self.set_toast(
            if next {
                "已接管 Win + V"
            } else {
                "已还原原生 Win + V"
            },
            false,
            cx,
        );
    }

    fn toggle_capture_paused(&mut self, cx: &mut Context<Self>) {
        if clip_win32::clipboard::accounts_active() {
            self.set_toast("账号窗口开启期间暂停记录", false, cx);
            return;
        }
        let mut paused = false;
        self.engine.update_config(|c| {
            c.capture_paused = !c.capture_paused;
            paused = c.capture_paused;
        });
        if let Some(svc) = &self.services {
            svc.clipboard.set_paused(paused);
        }
        if let Some(t) = &self.tray {
            t.state().capture_paused.store(paused, Ordering::Release);
        }
        self.set_toast(
            if paused {
                "已暂停记录"
            } else {
                "已恢复记录"
            },
            false,
            cx,
        );
    }

    fn toggle_stealth_paste(&mut self, cx: &mut Context<Self>) {
        let mut on = false;
        self.engine.update_config(|c| {
            c.stealth_paste = !c.stealth_paste;
            on = c.stealth_paste;
        });
        if let Some(t) = &self.tray {
            t.state().stealth_paste.store(on, Ordering::Release);
        }
        self.set_toast(
            if on {
                "已开启无痕粘贴"
            } else {
                "已关闭无痕粘贴"
            },
            false,
            cx,
        );
    }

    fn toggle_autostart(&mut self, cx: &mut Context<Self>) {
        let target = !self.policy_status.autostart_enabled;
        match set_autostart(target, None) {
            Ok(()) => {
                self.policy_status = query_system_policy_status();
                if let Some(t) = &self.tray {
                    t.state().autostart.store(target, Ordering::Release);
                }
                self.set_toast(
                    if target {
                        "已开启开机静默驻留"
                    } else {
                        "已关闭开机自启"
                    },
                    false,
                    cx,
                );
            }
            Err(e) => self.set_toast(format!("自启设置失败: {e}"), true, cx),
        }
    }

    fn toggle_windows_history_policy(&mut self, cx: &mut Context<Self>) {
        let currently_disabled = self.policy_status.hkcu_enable_clipboard_history == Some(0);
        let enable_win_native = currently_disabled;
        match set_user_windows_clipboard_history(enable_win_native) {
            Ok(()) => {
                self.policy_status = query_system_policy_status();
                if let Some(t) = &self.tray {
                    t.state()
                        .windows_history_disabled
                        .store(!enable_win_native, Ordering::Release);
                }
                self.set_toast(
                    if enable_win_native {
                        "已还原 Windows 原生历史收集"
                    } else {
                        "已关闭系统原生历史收集"
                    },
                    false,
                    cx,
                );
            }
            Err(e) => self.set_toast(format!("策略切换失败: {e}"), true, cx),
        }
    }

    fn clear_hot_history(&mut self, cx: &mut Context<Self>) {
        if !self
            .clear_deadline
            .take()
            .is_some_and(|d| d > Instant::now())
        {
            self.clear_deadline = Some(Instant::now() + Duration::from_secs(3));
            self.set_toast("再次点击确认清空 · 保留置顶和保险箱", true, cx);
            return;
        }
        if let Ok(removed) = self.engine.store().clear_hot_history() {
            self.engine.collect_unused();
            self.refresh_list_with_cx(cx);
            self.refresh_stats();
            self.set_toast(
                format!("已清空 {removed} 条热历史（保留置顶与保险箱）"),
                false,
                cx,
            );
        }
    }

    // ---- Rendering ----

    fn render_top_bar(&mut self, theme: Theme, cx: &mut Context<Self>) -> impl IntoElement {
        let total = self.stats_cache.total_items;

        let icon_btn =
            |id: &'static str, icon_path: &'static str, active: bool, danger_hover: bool| {
                let hint = match id {
                    "hdr-multi" if active => "退出多选模式 · 轻按 Ctrl",
                    "hdr-multi" => "多选与合并粘贴 · 轻按 Ctrl",
                    "hdr-longshot" => "滚动长截图",
                    "hdr-more" => "菜单设置",
                    "hdr-search" => "搜索历史 · Ctrl+F",
                    "hdr-pin" if active => "取消钉住 · Ctrl+L",
                    "hdr-pin" => "钉住浮窗，连续粘贴 · Ctrl+L",
                    "hdr-theme" if theme.is_dark => "切换到浅色主题",
                    "hdr-theme" => "切换到深色主题",
                    "hdr-settings" if active => "返回剪贴板",
                    "hdr-settings" => "设置与存储",
                    _ => "隐藏浮窗 · Win+V",
                };
                div()
                    .id(id)
                    .role(gpui::Role::Button)
                    .aria_label(hint)
                    .tooltip(tooltip(hint, theme))
                    .size(px(25.0))
                    .rounded(px(7.0))
                    .cursor_pointer()
                    .flex()
                    .items_center()
                    .justify_center()
                    .bg(if active {
                        theme.accent_soft
                    } else {
                        rgba(0x00000000)
                    })
                    .border_1()
                    .border_color(if active {
                        theme.border_accent
                    } else {
                        rgba(0x00000000)
                    })
                    .text_color(if active {
                        theme.accent
                    } else {
                        theme.text_secondary
                    })
                    .hover(move |s| {
                        if danger_hover {
                            s.bg(theme.danger_soft).text_color(theme.danger)
                        } else {
                            s.bg(theme.pill_active).text_color(theme.text_primary)
                        }
                    })
                    .active(move |s| s.bg(theme.card_active))
                    .on_mouse_down(MouseButton::Left, |_, _, cx| {
                        cx.stop_propagation();
                    })
                    .child(svg().path(icon_path).size(px(15.5)).text_color(if active {
                        theme.accent
                    } else {
                        theme.text_secondary
                    }))
            };

        div()
            .id("drag-titlebar")
            .h(px(49.0))
            .flex_shrink_0()
            .w_full()
            .px(px(12.0))
            .bg(theme.header_bg)
            .flex()
            .flex_row()
            .items_center()
            .justify_between()
            .cursor(CursorStyle::OpenHand)
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, ev: &MouseDownEvent, window, cx| {
                    cx.stop_propagation();
                    this.start_window_drag(resize::DragMode::Move, ev, window, cx);
                }),
            )
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap(px(7.0))
                    .child(
                        div()
                            .size(px(27.0))
                            .rounded(px(8.0))
                            .bg(theme.accent)
                            .flex()
                            .items_center()
                            .justify_center()
                            .child(
                                svg()
                                    .path("icons/brand.svg")
                                    .size(px(17.))
                                    .text_color(theme.text_on_accent),
                            ),
                    )
                    .child(
                        div()
                            .text_size(px(15.0))
                            .font_weight(gpui::FontWeight::BOLD)
                            .text_color(theme.text_primary)
                            .child("剪贴板"),
                    )
                    .child(
                        div()
                            .px(px(6.5))
                            .py(px(1.5))
                            .rounded(px(99.0))
                            .bg(if total > 25 {
                                theme.accent_soft
                            } else {
                                theme.pill_active
                            })
                            .font_family("Consolas")
                            .text_size(px(10.5))
                            .font_weight(gpui::FontWeight::SEMIBOLD)
                            .text_color(if total > 25 {
                                theme.accent
                            } else {
                                theme.text_muted
                            })
                            .child(format!("{total}")),
                    )
                    .children(self.render_header_update_badge(theme, cx)),
            )
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap(px(2.5))
                    .child(
                        icon_btn(
                            "hdr-multi",
                            "icons/check-square.svg",
                            self.multi_select && !self.settings_open,
                            false,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.toggle_multi_select_mode(cx);
                        })),
                    )
                    .child(icon_btn("hdr-longshot", "icons/longshot.svg", false, false)
                        .on_click(cx.listener(|this, _, window, cx| this.start_scroll_capture(window, cx))))
                    .children(self.menu.tools.iter().map(|&tool| {
                        let (id, path, on) = match tool {
                            Key::Search => ("hdr-search", "icons/search.svg", self.search_open),
                            Key::Pin => (
                                "hdr-pin",
                                if self.window_pinned {
                                    "icons/pin-filled.svg"
                                } else {
                                    "icons/pin.svg"
                                },
                                self.window_pinned,
                            ),
                            Key::Theme => (
                                "hdr-theme",
                                if theme.is_dark {
                                    "icons/sun.svg"
                                } else {
                                    "icons/moon.svg"
                                },
                                false,
                            ),
                            Key::Settings => (
                                "hdr-settings",
                                "icons/sliders.svg",
                                self.settings_open && !self.more_open && self.editor.is_none(),
                            ),
                            _ => ("hdr-more", "icons/more.svg", self.editor.is_some()),
                        };
                        icon_btn(id, path, on, false).on_click(cx.listener(
                            move |this, _, window, cx| match tool {
                                Key::Search => this.toggle_search_bar(window, cx),
                                Key::Pin => this.set_window_pinned(!this.window_pinned, cx),
                                Key::Theme => this.quick_toggle_dark_light(cx),
                                Key::Settings | Key::More => {
                                    if this.search_open {
                                        this.toggle_search_bar(window, cx)
                                    }
                                    if this.active_tab == ActiveTab::Accounts {
                                        this.leave_accounts_session(window, cx);
                                        this.active_tab = ActiveTab::All;
                                    }
                                    if this.security_open {
                                        this.close_settings_security(window, cx);
                                    }
                                    let menu = tool == Key::More;
                                    let same_page = this.settings_open
                                        && this.editor.is_some() == menu
                                        && (menu || !this.more_open);
                                    this.settings_open = !same_page;
                                    this.more_open = false;
                                    this.editor = (menu && !same_page).then_some(Section::Main);
                                    this.clear_deadline = None;
                                    this.view_gen = this.view_gen.wrapping_add(1);
                                    if this.settings_open && !menu {
                                        this.refresh_stats();
                                        this.maybe_check_updates_silently(cx);
                                    }
                                    cx.notify();
                                }
                                _ => {}
                            },
                        ))
                    }))
                    .child(icon_btn("hdr-close", "icons/x.svg", false, true).on_click(
                        cx.listener(|this, _, window, cx| {
                            this.hide_popup(window, cx);
                        }),
                    )),
            )
    }

    /// Spring-animated collapsible search bar (0px height when folded, smooth spring open
    /// with one-click semantic/time/app quick-recall chips).
    fn render_spring_search_bar(
        &self,
        window: &Window,
        theme: Theme,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let target = if self.search_open && !self.settings_open {
            1.0
        } else {
            0.0
        };
        let show_chips = self.active_tab != ActiveTab::Accounts;
        let open_h = if show_chips { 72.0 } else { 44.0 };
        let chips = if self.search_open && !self.settings_open && show_chips {
            self.engine.store().suggest_search_chips()
        } else {
            Vec::new()
        };
        let active_tokens: Vec<&str> = self.search_query.split_whitespace().collect();
        let search_input = self.search_input.clone();
        let search_focus = search_input.clone();
        let search_focused = search_input.read(cx).focus_handle(cx).is_focused(window);

        div()
            .w_full()
            .overflow_hidden()
            .px(px(12.0))
            .child(
                div()
                    .mt(px(8.0))
                    .h(px(34.0))
                    .px(px(10.0))
                    .rounded(px(9.5))
                    .bg(theme.panel_bg)
                    .border_1()
                    .border_color(if search_focused {
                        theme.border_accent
                    } else {
                        theme.border_strong
                    })
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap(px(8.0))
                    .child(
                        div()
                            .id("search-bar-focus-wrap")
                            .flex_1()
                            .h_full()
                            .min_w_0()
                            .cursor(CursorStyle::IBeam)
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap(px(8.0))
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(move |this, _, window, cx| {
                                    this.reconcile_focus_mode(window, cx);
                                    let fh = search_focus.read(cx).focus_handle(cx);
                                    window.focus(&fh, cx);
                                    window.prevent_default();
                                }),
                            )
                            .child(
                                svg()
                                    .path("icons/search.svg")
                                    .size(px(13.5))
                                    .text_color(theme.accent),
                            )
                            .child(search_input),
                    )
                    .child(
                        div()
                            .id("btn-close-search")
                            .size(px(20.0))
                            .rounded(px(5.0))
                            .cursor_pointer()
                            .flex()
                            .items_center()
                            .justify_center()
                            .hover(move |s| s.bg(theme.pill_active))
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.toggle_search_bar(window, cx);
                            }))
                            .child(
                                svg()
                                    .path("icons/x.svg")
                                    .size(px(12.0))
                                    .text_color(theme.text_muted),
                            ),
                    ),
            )
            .when(!chips.is_empty(), |el| {
                el.child(
                    div()
                        .id("search-quick-chips")
                        .mt(px(5.0))
                        .h(px(23.0))
                        .w_full()
                        .overflow_x_scroll()
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap(px(4.5))
                        .children(chips.into_iter().enumerate().map(|(ix, chip)| {
                            let query_tok = chip.query;
                            let active = active_tokens
                                .iter()
                                .any(|t| t.eq_ignore_ascii_case(query_tok));
                            div()
                                .id(("search-chip", ix))
                                .flex_shrink_0()
                                .px(px(7.0))
                                .py(px(2.0))
                                .rounded(px(6.0))
                                .cursor_pointer()
                                .bg(if active {
                                    theme.accent_soft
                                } else {
                                    theme.card_bg
                                })
                                .border_1()
                                .border_color(if active {
                                    theme.border_accent
                                } else {
                                    theme.border
                                })
                                .hover(move |s| {
                                    s.bg(if active {
                                        theme.accent_soft
                                    } else {
                                        theme.card_hover
                                    })
                                    .border_color(theme.border_accent)
                                })
                                .text_size(px(10.5))
                                .text_color(if active {
                                    theme.accent
                                } else {
                                    theme.text_secondary
                                })
                                .on_click(cx.listener(move |this, _, window, cx| {
                                    let current = this.search_input.read(cx).text().trim().to_string();
                                    let mut parts: Vec<&str> = current.split_whitespace().collect();
                                    let next = if let Some(pos) =
                                        parts.iter().position(|t| t.eq_ignore_ascii_case(query_tok))
                                    {
                                        parts.remove(pos);
                                        parts.join(" ")
                                    } else if current.is_empty() {
                                        query_tok.to_string()
                                    } else {
                                        format!("{current} {query_tok}")
                                    };
                                    this.search_input
                                        .update(cx, |inp, cx| inp.set_text(next, window, cx));
                                    let fh = this.search_input.read(cx).focus_handle(cx);
                                    window.focus(&fh, cx);
                                }))
                                .child(chip.label)
                        })),
                )
            })
            .with_spring(
                "search-fold-spring",
                SpringAnimation::new(SpringConfig::new(840.0, 54.0, 1.0))
                    .to(AnimationPhase(target))
                    .with_epsilon(0.004),
                move |el, phase| {
                    let p = phase.0.clamp(0.0, 1.0);
                    el.h(px(p * open_h)).opacity(p)
                },
            )
    }

    /// Argus-style segmented glass track with a physics-spring sliding capsule indicator.
    fn render_segmented_tabs(&self, width: f32, theme: Theme, cx: &mut Context<Self>) -> impl IntoElement {
        let tabs = self.menu_tabs();
        let active_ix = tabs.iter().position(|t| *t == self.active_tab).unwrap_or(0);
        let tab_width = (width - 32.0) / tabs.len() as f32;
        let target_left = px(TAB_TRACK_INSET + active_ix as f32 * tab_width);

        div().px(px(12.0)).pt(px(4.)).pb(px(11.)).child(
            div()
                .relative()
                .w_full()
                .h(px(31.0))
                .border_b_1()
                .border_color(theme.border_strong)
                .flex()
                .flex_row()
                .items_center()
                .px(px(TAB_TRACK_INSET))
                // A single accent moves with the active filter.
                .child(
                    div()
                        .absolute()
                        .bottom(px(0.))
                        .w(px(27.))
                        .h(px(2.5))
                        .rounded_full()
                        .bg(theme.accent)
                        .with_spring(
                            "tab-indicator-spring",
                            SpringAnimation::new(SpringConfig::new(780.0, 50.0, 1.0))
                                .to(target_left + px((tab_width - 27.) * 0.5))
                                .with_epsilon(0.2),
                            |el, left| el.left(left),
                        ),
                )
                .children(tabs.into_iter().map(|tab| {
                    let active = self.active_tab == tab;
                    div()
                        .id(SharedString::from(format!("pill-{tab:?}")))
                        .w(px(tab_width))
                        .h(px(26.0))
                        .rounded(px(7.5))
                        .cursor_pointer()
                        .flex()
                        .items_center()
                        .justify_center()
                        .text_size(px(12.5))
                        .font_weight(if active {
                            gpui::FontWeight::SEMIBOLD
                        } else {
                            gpui::FontWeight::NORMAL
                        })
                        .text_color(if active {
                            theme.accent
                        } else {
                            theme.text_muted
                        })
                        .hover(move |s| {
                            if active {
                                s
                            } else {
                                s.text_color(theme.text_secondary)
                            }
                        })
                        .on_click(cx.listener(move |this, _, window, cx| {
                            if this.active_tab == tab && tab == ActiveTab::All {
                                this.filter_open = !this.filter_open;
                                cx.notify();
                            } else if this.active_tab != tab {
                                let was_accounts = this.active_tab == ActiveTab::Accounts;
                                this.filter_open = false;
                                if tab == ActiveTab::Snippets && this.search_open {
                                    this.toggle_search_bar(window, cx);
                                }
                                if was_accounts && tab != ActiveTab::Accounts {
                                    this.leave_accounts_session(window, cx);
                                }
                                this.active_tab = tab;
                                this.media_filter = None;
                                this.selected_idx = 0;
                                this.expanded = None;
                                this.view_gen = this.view_gen.wrapping_add(1);
                                if tab == ActiveTab::Accounts {
                                    this.enter_accounts_session(window, cx);
                                } else {
                                    this.refresh_list_with_cx(cx);
                                    if tab == ActiveTab::Snippets {
                                        this.refresh_snippets();
                                    }
                                }
                                cx.notify();
                            }
                        }))
                        .child(tab.label())
                        .when(tab == ActiveTab::All, |v| {
                            let on = self.feed_filter.active();
                            let hint = "点「过滤」临时隐藏文件、图片或文字";
                            v.gap(px(3.))
                                .role(gpui::Role::Button)
                                .aria_label("全部 · 临时过滤")
                                .tooltip(tooltip(hint, theme))
                                .child(
                                    div()
                                        .id("pill-all-filter")
                                        .px(px(4.0))
                                        .py(px(1.5))
                                        .rounded(px(5.0))
                                        .bg(if on {
                                            theme.amber_soft
                                        } else if self.filter_open {
                                            theme.accent_soft
                                        } else {
                                            theme.pill_active
                                        })
                                        .flex()
                                        .items_center()
                                        .gap(px(2.0))
                                        .on_click(cx.listener(|this, _, window, cx| {
                                            cx.stop_propagation();
                                            if this.active_tab == ActiveTab::Accounts {
                                                this.leave_accounts_session(window, cx);
                                            }
                                            if this.active_tab != ActiveTab::All {
                                                this.active_tab = ActiveTab::All;
                                                this.media_filter = None;
                                                this.selected_idx = 0;
                                                this.expanded = None;
                                                this.filter_open = true;
                                                this.view_gen = this.view_gen.wrapping_add(1);
                                                this.refresh_list_with_cx(cx);
                                            } else {
                                                this.filter_open = !this.filter_open;
                                            }
                                            cx.notify();
                                        }))
                                        .child(
                                            svg()
                                                .path(if on {
                                                    "icons/filter-on.svg"
                                                } else {
                                                    "icons/filter.svg"
                                                })
                                                .size(px(10.5))
                                                .text_color(if on {
                                                    theme.amber
                                                } else if active || self.filter_open {
                                                    theme.accent
                                                } else {
                                                    theme.text_muted
                                                }),
                                        )
                                        .child(
                                            div()
                                                .text_size(px(10.0))
                                                .text_color(if on {
                                                    theme.amber
                                                } else if active || self.filter_open {
                                                    theme.accent
                                                } else {
                                                    theme.text_secondary
                                                })
                                                .child(if on { "已过滤" } else { "过滤" }),
                                        ),
                                )
                        })
                })),
        )
    }

    fn apply_feed_filter(&mut self, next: FeedFilter, cx: &mut Context<Self>) {
        if next.files && next.images && next.text {
            self.set_toast("请至少保留一种内容", true, cx);
            return;
        }
        self.feed_filter = next;
        self.selected_idx = 0;
        self.expanded = None;
        self.expanded_text_cache = None;
        self.refresh_list_with_cx(cx);
        cx.notify();
    }

    fn render_feed_filter(&self, theme: Theme, cx: &mut Context<Self>) -> impl IntoElement {
        let hidden = self.feed_filter;
        div()
            .flex()
            .items_center()
            .flex_shrink_0()
            .px(px(14.))
            .pb(px(9.))
            .gap(px(6.))
            .text_size(px(11.5))
            .text_color(theme.text_secondary)
            .child("暂时隐藏")
            .children(
                [
                    (ItemKind::Files, "文件", "icons/file.svg"),
                    (ItemKind::Image, "图片", "icons/photo.svg"),
                    (ItemKind::Text, "文字", "icons/text.svg"),
                ]
                .into_iter()
                .map(|(kind, label, icon)| {
                    let active = hidden.excludes(kind);
                    let color = if active {
                        theme.accent
                    } else {
                        theme.text_secondary
                    };
                    div()
                        .id(SharedString::from(format!("exclude-{label}")))
                        .role(gpui::Role::Button)
                        .aria_label(SharedString::from(format!(
                            "{}{}",
                            if active {
                                "恢复显示"
                            } else {
                                "暂时隐藏"
                            },
                            label
                        )))
                        .flex()
                        .items_center()
                        .justify_center()
                        .gap(px(5.))
                        .w(px(64.))
                        .h(px(25.))
                        .rounded(px(7.))
                        .cursor_pointer()
                        .border_1()
                        .border_color(if active {
                            theme.border_accent
                        } else {
                            theme.border
                        })
                        .bg(if active {
                            theme.accent_soft
                        } else {
                            theme.card_bg
                        })
                        .text_color(color)
                        .hover(move |v| v.border_color(theme.accent))
                        .child(
                            svg()
                                .path(if active { "icons/check.svg" } else { icon })
                                .size(px(12.))
                                .text_color(color),
                        )
                        .child(label)
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.apply_feed_filter(this.feed_filter.toggled(kind), cx)
                        }))
                }),
            )
            .child(div().flex_1())
            .child(
                div()
                    .id("reset-feed")
                    .px(px(4.))
                    .h(px(25.))
                    .flex()
                    .items_center()
                    .cursor_pointer()
                    .text_color(if hidden.active() {
                        theme.accent
                    } else {
                        theme.text_muted
                    })
                    .child("重置")
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.apply_feed_filter(FeedFilter::default(), cx);
                        this.filter_open = false;
                    })),
            )
            .child(
                div()
                    .id("close-filter")
                    .size(px(24.))
                    .rounded(px(6.))
                    .flex()
                    .items_center()
                    .justify_center()
                    .cursor_pointer()
                    .hover(move |v| v.bg(theme.pill_active))
                    .role(gpui::Role::Button)
                    .aria_label("收起过滤栏")
                    .child(
                        svg()
                            .path("icons/x.svg")
                            .size(px(13.))
                            .text_color(theme.text_muted),
                    )
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.filter_open = false;
                        cx.notify()
                    })),
            )
    }

    /// The list measures offscreen elements. Schedule only from the paint pass,
    /// so neither measuring nor a 256-row query runs the metadata parser.
    fn render_auth_preview(
        &self,
        item: &Arc<ClipItem>,
        theme: Theme,
        cx: &Context<Self>,
    ) -> AnyElement {
        let id = item.id;
        let info = self.auth_cache.get(&id);
        let title = info.map_or("2FA 配置", |v| v.title.as_str());
        let description = info.map_or("敏感内容已隐藏", |v| v.description.as_str());
        let live_totp = info.and_then(|_| clip_core::compute_totp_now(&item.preview_text));
        let weak = cx.weak_entity();
        div()
            .relative()
            .w_full()
            .h(px(47.))
            .flex()
            .flex_row()
            .items_center()
            .justify_between()
            .gap(px(8.))
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .flex()
                    .flex_col()
                    .justify_center()
                    .gap(px(4.))
                    .child(
                        div()
                            .text_size(px(13.5))
                            .font_weight(gpui::FontWeight::SEMIBOLD)
                            .text_color(theme.text_primary)
                            .whitespace_nowrap()
                            .overflow_hidden()
                            .child(compact_excerpt(title, 18)),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(6.))
                            .text_size(px(11.))
                            .text_color(theme.text_muted)
                            .child(
                                div()
                                    .rounded(px(5.))
                                    .px(px(6.))
                                    .py(px(1.))
                                    .bg(theme.amber_soft)
                                    .text_color(theme.amber)
                                    .child("2FA"),
                            )
                            .child(description.to_owned()),
                    ),
            )
            .when_some(live_totp, |v, totp| {
                let code_copy = totp.code.clone();
                let formatted = totp.formatted();
                let rem = totp.remaining_secs;
                v.child(
                    div()
                        .id(SharedString::from(format!("feed-totp-{id}")))
                        .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                        .cursor_pointer()
                        .px(px(8.))
                        .py(px(4.))
                        .rounded(px(7.))
                        .bg(theme.accent_soft)
                        .border_1()
                        .border_color(theme.border_accent)
                        .flex()
                        .flex_col()
                        .items_end()
                        .on_click(cx.listener(move |this, _, _, cx| {
                            cx.stop_propagation();
                            if clip_win32::clipboard::write_plain_text(&code_copy, true).is_ok() {
                                this.set_toast("已复制 6 位 2FA 验证码", false, cx);
                            }
                        }))
                        .child(
                            div()
                                .font_family("Consolas")
                                .text_size(px(13.5))
                                .font_weight(gpui::FontWeight::BOLD)
                                .text_color(theme.accent)
                                .child(formatted),
                        )
                        .child(
                            div()
                                .font_family("Consolas")
                                .text_size(px(9.5))
                                .text_color(theme.text_muted)
                                .child(format!("{rem}s · 点复制")),
                        ),
                )
            })
            .when(info.is_none(), |v| {
                let row = Arc::downgrade(item);
                v.child(
                    gpui::canvas(
                        |_, _, _| (),
                        move |_, _, _, cx| {
                            cx.defer(move |cx| {
                                let _ = weak.update(cx, |view, cx| {
                                    if !view.visible
                                        || view.settings_open
                                        || view.auth_cache.contains_key(&id)
                                    {
                                        return;
                                    }
                                    let Some(item) = row.upgrade() else { return };
                                    if let Some(parsed) = auth_preview::describe(&item.preview_text)
                                    {
                                        if view.auth_cache.len() >= 32 {
                                            view.auth_cache.clear();
                                        }
                                        view.auth_cache.insert(id, parsed);
                                        cx.notify();
                                    }
                                });
                            });
                        },
                    )
                    .absolute()
                    .inset_0()
                    .size_full(),
                )
            })
            .into_any_element()
    }

    /// Render one variable-height history card.
    fn render_card(
        &mut self,
        ix: usize,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let theme = self.theme;
        let Some(item) = self.items.get(ix).cloned() else {
            return div().into_any_element();
        };

        let item_id = item.id;
        let auth = matches!(item.kind, ItemKind::Text | ItemKind::RichText)
            && !item.is_encrypted
            && auth_preview::is_auth_link(&item.preview_text);
        let is_pinned = item.pinned;
        let multi_pos = if self.multi_select {
            self.selected_position(item_id)
        } else {
            None
        };
        let selected = if self.multi_select {
            multi_pos.is_some()
        } else {
            ix == self.selected_idx
        };
        let is_actions_open = self.expanded == Some(CardExpansion::Actions(item_id));
        let app = item.source_app.as_deref().unwrap_or("剪贴板");
        let is_image_file = CoreEngine::is_single_image_file(&item);
        let has_image_preview = item.kind == ItemKind::Image || is_image_file;
        let compact = window.viewport_size().width.as_f32() < 400.;
        let preferred = image_card_height(window.viewport_size().width.as_f32());
        let image_height = self.selection_frame.map_or(preferred, |frame| {
            frame.thumbnail_height(window.scale_factor(), preferred)
        });
        let image_number = if has_image_preview && self.active_tab == ActiveTab::All {
            self.image_rows.binary_search(&ix).ok().map(|i| i + 1)
        } else {
            None
        };
        let copy_time_label = self.time_labels.entry((item.last_used_at, has_image_preview))
            .or_insert_with(|| format_copy_timestamp(item.last_used_at, has_image_preview).into())
            .clone();
        let file_mtimes = if item.kind == ItemKind::Files {
            self.resolve_file_mtimes(&item, cx)
        } else {
            Vec::new()
        };
        let (glyph, tint, wash) = match item.kind {
            ItemKind::Image => ("icons/photo.svg", theme.violet, theme.violet_soft),
            ItemKind::Files if is_image_file => {
                ("icons/photo.svg", theme.violet, theme.violet_soft)
            }
            ItemKind::Files => ("icons/folder.svg", theme.amber, theme.amber_soft),
            _ if auth => ("icons/shield.svg", theme.amber, theme.amber_soft),
            _ if item.meta.is_url => ("icons/link.svg", theme.sky, theme.sky_soft),
            _ if item.meta.is_json => ("icons/code.svg", theme.violet, theme.violet_soft),
            _ => ("icons/text.svg", theme.emerald, theme.emerald_soft),
        };
        let has_html = item.formats.iter().any(|f| f.format_kind == "html");
        // ---- Card Primary Visual Content (Direct Inline Media / Rich Preview!) ----
        let body: AnyElement = match item.kind {
            _ if auth => self.render_auth_preview(&item, theme, cx),
            ItemKind::Image => {
                let img_arc = self.load_image_cached(&item, cx);
                let dims = item
                    .formats
                    .iter()
                    .find(|f| f.format_kind == "image")
                    .and_then(|f| Some((f.width?, f.height?, f.raw_size)));

                div()
                    .w_full()
                    .flex()
                    .flex_col()
                    .gap(px(6.0))
                    .child(
                        div()
                            .w_full()
                            .h(px(image_height + 2.))
                            .relative()
                            .rounded(px(8.0))
                            .bg(theme.image_canvas)
                            .border_1()
                            .border_color(theme.image_outline)
                            .overflow_hidden()
                            .flex()
                            .items_center()
                            .justify_center()
                            .child(if let Some(arc_img) = img_arc {
                                img(arc_img)
                                    .opacity(self.thumbnail_opacity(item.id, window, cx))
                                    .w_full()
                                    .h(px(image_height))
                                    .object_fit(ObjectFit::Contain)
                                    .into_any_element()
                            } else if self.image_failed.contains(&item.id) {
                                div().text_size(px(11.5)).text_color(theme.text_muted)
                                    .child("图片暂时无法预览").into_any_element()
                            } else {
                                svg().path("icons/photo.svg").size(px(18.))
                                    .text_color(theme.text_muted).opacity(0.35).into_any_element()
                            })
                            .when_some(image_number, |el, n| el.child(image_number_badge(n)))
                            .when_some(dims, |el, (w, h, raw)| {
                                el.child(
                                    div()
                                        .absolute()
                                        .bottom(px(7.))
                                        .right(px(7.))
                                        .rounded(px(5.))
                                        .px(px(7.))
                                        .py(px(3.))
                                        .bg(rgba(0x0a0d15ce))
                                        .text_color(rgba(0xffffffff))
                                        .font_family("Consolas")
                                        .text_size(px(10.5))
                                        .child(format!("{} × {}  ·  {}", w, h, format_bytes(raw))),
                                )
                            }),
                    )
                    .into_any_element()
            }
            ItemKind::Files if is_image_file => {
                let img_arc = self.load_image_cached(&item, cx);
                let file = &item.file_entries[0];
                let dims = self.image_dims.get(&item.id).copied();
                let badge = match (dims, file.size_bytes > 0) {
                    (Some((w, h)), true) => {
                        format!("{w} × {h}  ·  {}", format_bytes(file.size_bytes))
                    }
                    (Some((w, h)), false) => format!("{w} × {h}"),
                    (None, true) => format_bytes(file.size_bytes),
                    (None, false) => "图片文件".into(),
                };
                let fname = file.file_name.clone();
                let snap = file.snapshotted;
                let file_mtime = file_mtimes.first().copied().flatten();

                div()
                    .w_full()
                    .flex()
                    .flex_col()
                    .gap(px(5.0))
                    // Fit the file name and timestamp inside the same row as a screenshot.
                    .when(self.multi_select, |el| el.h(px(image_height + 2.)))
                    .child(
                        div()
                            .w_full()
                            .when(self.multi_select, |el| el.flex_1().min_h_0())
                            .when(!self.multi_select, |el| el.h(px(image_height - 6.)))
                            .relative()
                            .rounded(px(8.0))
                            .bg(theme.image_canvas)
                            .border_1()
                            .border_color(theme.image_outline)
                            .overflow_hidden()
                            .flex()
                            .items_center()
                            .justify_center()
                            .child(if let Some(arc_img) = img_arc {
                                img(arc_img)
                                    .opacity(self.thumbnail_opacity(item.id, window, cx))
                                    .w_full()
                                    .h_full()
                                    .object_fit(ObjectFit::Contain)
                                    .into_any_element()
                            } else if self.image_failed.contains(&item.id) {
                                div().text_size(px(11.5)).text_color(theme.text_muted)
                                    .child("源文件已移除或暂不支持预览").into_any_element()
                            } else {
                                svg().path("icons/photo.svg").size(px(18.))
                                    .text_color(theme.text_muted).opacity(0.35).into_any_element()
                            })
                            .when_some(image_number, |el, n| el.child(image_number_badge(n)))
                            .child(
                                div()
                                    .absolute()
                                    .bottom(px(7.))
                                    .right(px(7.))
                                    .rounded(px(5.))
                                    .px(px(7.))
                                    .py(px(3.))
                                    .bg(rgba(0x0a0d15ce))
                                    .text_color(rgba(0xffffffff))
                                    .font_family("Consolas")
                                    .text_size(px(10.5))
                                    .child(badge),
                            ),
                    )
                    .child(
                        div()
                            .w_full()
                            .flex_shrink_0()
                            .px(px(7.5))
                            .py(px(4.5))
                            .rounded(px(6.5))
                            .bg(theme.panel_bg)
                            .border_1()
                            .border_color(theme.border)
                            .flex()
                            .flex_col()
                            .gap(px(3.0))
                            .child(
                                div()
                                    .w_full()
                                    .flex()
                                    .flex_row()
                                    .items_center()
                                    .justify_between()
                                    .gap(px(6.0))
                                    .child(
                                        div()
                                            .flex_1()
                                            .min_w_0()
                                            .flex()
                                            .flex_row()
                                            .items_center()
                                            .gap(px(5.0))
                                            .child(
                                                svg()
                                                    .path("icons/file.svg")
                                                    .size(px(11.5))
                                                    .flex_shrink_0()
                                                    .text_color(theme.sky),
                                            )
                                            .child(
                                                div()
                                                    .flex_1()
                                                    .min_w_0()
                                                    .whitespace_nowrap()
                                                    .overflow_hidden()
                                                    .text_size(px(11.0))
                                                    .text_color(theme.text_secondary)
                                                    .child(fname),
                                            ),
                                    )
                                    .when(snap, |r| {
                                        r.child(
                                            div()
                                                .px(px(5.5))
                                                .py(px(1.0))
                                                .rounded(px(4.5))
                                                .bg(theme.emerald_soft)
                                                .flex()
                                                .items_center()
                                                .gap(px(3.0))
                                                .text_size(px(9.5))
                                                .text_color(theme.emerald)
                                                .child(
                                                    svg()
                                                        .path("icons/shield.svg")
                                                        .size(px(9.5))
                                                        .text_color(theme.emerald),
                                                )
                                                .child("已备份"),
                                        )
                                    }),
                            )
                            .when_some(file_mtime, |el, mt| {
                                el.child(
                                    div()
                                        .flex()
                                        .flex_row()
                                        .items_center()
                                        .gap(px(4.5))
                                        .font_family("Consolas")
                                        .text_size(px(10.0))
                                        .text_color(theme.text_muted)
                                        .child(
                                            svg()
                                                .path("icons/clock.svg")
                                                .size(px(10.0))
                                                .text_color(theme.text_muted),
                                        )
                                        .child(format!("文件修改 {}", format_file_mtime(mt))),
                                )
                            }),
                    )
                    .into_any_element()
            }
            ItemKind::Files => {
                let any_snap = item.file_entries.iter().any(|f| f.snapshotted);
                let extra = item
                    .meta
                    .bulk_count
                    .max(item.file_entries.len())
                    .saturating_sub(3);

                div()
                    .w_full()
                    .flex()
                    .flex_col()
                    .gap(px(4.5))
                    .children(item.file_entries.iter().take(3).enumerate().map(|(fi, f)| {
                        let mtime = file_mtimes.get(fi).copied().flatten();
                        let right_meta = if f.is_dir {
                            "目录".into()
                        } else if f.size_bytes == 0 {
                            "仅路径".into()
                        } else if !f.snapshotted {
                            format!("{} · 仅路径", format_bytes(f.size_bytes))
                        } else {
                            format_bytes(f.size_bytes)
                        };
                        div()
                            .w_full()
                            .px(px(8.0))
                            .py(px(5.0))
                            .rounded(px(7.5))
                            .bg(theme.panel_bg)
                            .border_1()
                            .border_color(theme.border)
                            .flex()
                            .flex_col()
                            .gap(px(3.0))
                            .child(
                                div()
                                    .w_full()
                                    .flex()
                                    .flex_row()
                                    .items_center()
                                    .justify_between()
                                    .gap(px(7.0))
                                    .child(
                                        div()
                                            .flex_1()
                                            .min_w_0()
                                            .flex()
                                            .flex_row()
                                            .items_center()
                                            .gap(px(6.0))
                                            .child(
                                                svg()
                                                    .path(if f.is_dir {
                                                        "icons/folder.svg"
                                                    } else {
                                                        "icons/file.svg"
                                                    })
                                                    .size(px(13.0))
                                                    .flex_shrink_0()
                                                    .text_color(if f.is_dir {
                                                        theme.amber
                                                    } else {
                                                        theme.sky
                                                    }),
                                            )
                                            .child(
                                                div()
                                                    .flex_1()
                                                    .min_w_0()
                                                    .whitespace_nowrap()
                                                    .overflow_hidden()
                                                    .text_size(px(12.0))
                                                    .text_color(theme.text_primary)
                                                    .child(f.file_name.clone()),
                                            ),
                                    )
                                    .child(
                                        div()
                                            .font_family("Consolas")
                                            .text_size(px(10.5))
                                            .text_color(theme.text_muted)
                                            .child(right_meta),
                                    ),
                            )
                            .when_some(mtime, |el, mt| {
                                el.child(
                                    div()
                                        .flex()
                                        .flex_row()
                                        .items_center()
                                        .gap(px(4.0))
                                        .pl(px(19.0))
                                        .font_family("Consolas")
                                        .text_size(px(10.0))
                                        .text_color(theme.text_muted)
                                        .child(
                                            svg()
                                                .path("icons/clock.svg")
                                                .size(px(9.5))
                                                .text_color(theme.text_muted),
                                        )
                                        .child(format!("修改 {}", format_file_mtime(mt))),
                                )
                            })
                    }))
                    .when(extra > 0 || any_snap, |el| {
                        el.child(
                            div()
                                .flex()
                                .flex_row()
                                .items_center()
                                .gap(px(6.0))
                                .text_size(px(10.5))
                                .when(extra > 0, |r| {
                                    r.child(
                                        div()
                                            .font_family("Consolas")
                                            .text_color(theme.text_muted)
                                            .child(if item.meta.bulk_count > 0 {
                                                format!(
                                                    "共 {} 项 · 仅保存路径",
                                                    item.meta.bulk_count
                                                )
                                            } else {
                                                format!("另有 {extra} 项")
                                            }),
                                    )
                                })
                                .when(any_snap, |r| {
                                    r.child(
                                        div()
                                            .px(px(6.0))
                                            .py(px(1.5))
                                            .rounded(px(5.0))
                                            .bg(theme.emerald_soft)
                                            .flex()
                                            .flex_row()
                                            .items_center()
                                            .gap(px(4.0))
                                            .text_color(theme.emerald)
                                            .child(
                                                svg()
                                                    .path("icons/shield.svg")
                                                    .size(px(10.5))
                                                    .text_color(theme.emerald),
                                            )
                                            .child(format!(
                                                "已备份 {} / {} 项",
                                                item.file_entries
                                                    .iter()
                                                    .filter(|f| f.snapshotted)
                                                    .count(),
                                                item.file_entries.len()
                                            )),
                                    )
                                }),
                        )
                    })
                    .into_any_element()
            }
            _ => {
                if let Some(rgba_bytes) = item.meta.color_rgba {
                    let hex = item
                        .meta
                        .color_hex
                        .clone()
                        .unwrap_or_else(|| item.preview_text.clone());
                    div()
                        .w_full()
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap(px(10.0))
                        .child(
                            div()
                                .w(px(44.0))
                                .h(px(36.0))
                                .rounded(px(8.0))
                                .border_1()
                                .border_color(theme.image_outline)
                                .bg(Theme::from_rgba_bytes(rgba_bytes)),
                        )
                        .child(
                            div()
                                .flex()
                                .flex_col()
                                .gap(px(1.5))
                                .child(
                                    div()
                                        .font_family("Consolas")
                                        .text_size(px(13.5))
                                        .font_weight(gpui::FontWeight::BOLD)
                                        .text_color(theme.text_primary)
                                        .child(hex),
                                )
                                .child(
                                    div()
                                        .font_family("Consolas")
                                        .text_size(px(10.5))
                                        .text_color(theme.text_muted)
                                        .child(format!(
                                            "rgb({}, {}, {})",
                                            rgba_bytes[0], rgba_bytes[1], rgba_bytes[2]
                                        )),
                                ),
                        )
                        .into_any_element()
                } else {
                    let preview = multiline_excerpt(&item.preview_text, 120, 3);
                    let smart_pill = build_smart_pill(&item, theme);
                    let is_code_like = item.meta.is_json || item.meta.is_jwt;

                    div()
                        .w_full()
                        .flex()
                        .flex_col()
                        .gap(px(5.5))
                        .child(
                            div()
                                .w_full()
                                .when(is_code_like, |el| el.font_family("Consolas"))
                                .text_size(if is_code_like { px(12.5) } else { px(14.0) })
                                .line_height(px(21.0))
                                .text_color(theme.text_primary)
                                .overflow_hidden()
                                .child(preview),
                        )
                        .when_some(smart_pill, |el, (icon, txt, bg, fg)| {
                            el.child(
                                div().flex().flex_row().child(
                                    div()
                                        .px(px(6.5))
                                        .py(px(2.0))
                                        .rounded(px(5.5))
                                        .bg(bg)
                                        .flex()
                                        .flex_row()
                                        .items_center()
                                        .gap(px(4.5))
                                        .text_color(fg)
                                        .text_size(px(10.5))
                                        .child(svg().path(icon).size(px(11.0)).text_color(fg))
                                        .child(txt),
                                ),
                            )
                        })
                        .into_any_element()
                }
            }
        };

        // ---- On-Demand Expandable Actions / Transforms / Full Preview Drawer ----
        let actions_drawer: Option<AnyElement> = if is_actions_open {
            let dgen = self.drawer_gen;
            let full_txt = if auth {
                String::new()
            } else {
                self.load_full_text_cached(&item)
            };
            let is_files = item.kind == ItemKind::Files;
            let file_path_count = item.meta.bulk_count.max(item.file_entries.len()).max(1);
            let transforms = if auth {
                Vec::new()
            } else {
                suggested_transforms_for(item.kind, &item.meta, has_html)
            };
            let jwt_opt = if item.meta.is_jwt {
                decode_jwt_preview(&full_txt)
            } else {
                None
            };
            let txt_for_snip = full_txt.clone();
            let txt_for_vault = full_txt.clone();

            Some(
                div()
                    .id(SharedString::from(format!("act-drawer-{item_id}")))
                    .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                    .w_full()
                    .p(px(9.0))
                    .rounded(px(8.0))
                    .bg(theme.drawer_bg)
                    .border_1()
                    .border_color(theme.border_strong)
                    .flex()
                    .flex_col()
                    .gap(px(7.0))
                    .on_click(|_, _, cx| cx.stop_propagation())
                    .when(auth, |v| {
                        v.child(
                            div()
                                .text_size(px(11.))
                                .text_color(theme.amber)
                                .child("只遮挡预览。复制或粘贴会使用原始配置链接。"),
                        )
                    })
                    .when(
                        matches!(item.kind, ItemKind::Files | ItemKind::Image),
                        |el| {
                            let full_copy_ts = format_full_timestamp(item.last_used_at);
                            let mtime_text = if item.kind == ItemKind::Files
                                && item.file_entries.len() == 1
                            {
                                file_mtimes
                                    .first()
                                    .copied()
                                    .flatten()
                                    .map(|mt| format!("  ·  文件修改 {}", format_full_timestamp(mt)))
                            } else {
                                None
                            };
                            el.child(
                                div()
                                    .font_family("Consolas")
                                    .text_size(px(10.5))
                                    .text_color(theme.text_muted)
                                    .child(format!(
                                        "复制时间 {full_copy_ts}{}",
                                        mtime_text.unwrap_or_default()
                                    )),
                            )
                        },
                    )
                    .when(
                        (matches!(item.kind, ItemKind::Text | ItemKind::RichText)
                            && full_txt.chars().count() > 90)
                            || (is_files && !full_txt.is_empty()),
                        |el| {
                            el.child(
                                div()
                                    .max_h(if is_files { px(84.0) } else { px(120.0) })
                                    .overflow_hidden()
                                    .when(item.meta.is_json || item.meta.is_jwt || is_files, |e| {
                                        e.font_family("Consolas")
                                    })
                                    .text_size(if is_files { px(10.5) } else { px(11.5) })
                                    .line_height(if is_files { px(15.5) } else { px(17.0) })
                                    .text_color(theme.text_secondary)
                                    .child(
                                        jwt_opt
                                            .as_ref()
                                            .map(|(j, _)| j.clone())
                                            .unwrap_or_else(|| full_txt.clone()),
                                    ),
                            )
                        },
                    )
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .flex_wrap()
                            .gap(px(4.5))
                            .when(has_image_preview, |el| el.child(self.save_image_button(item_id, theme, cx)))
                            .children(transforms.into_iter().map(|tf| {
                                let primary_file_path =
                                    is_files && tf == TransformKind::PlainText;
                                let label = tf.label_zh_for(item.kind);
                                div()
                                    .id(SharedString::from(format!("act-tf-{item_id}-{tf:?}")))
                                    .px(px(7.5))
                                    .py(px(3.5))
                                    .rounded(px(6.0))
                                    .cursor_pointer()
                                    .bg(if primary_file_path {
                                        theme.accent_soft
                                    } else {
                                        theme.card_bg
                                    })
                                    .border_1()
                                    .border_color(if primary_file_path {
                                        theme.border_accent
                                    } else {
                                        theme.border
                                    })
                                    .hover(move |s| {
                                        if primary_file_path {
                                            s.bg(theme.pill_active)
                                        } else {
                                            s.bg(theme.card_hover).border_color(theme.border_hover)
                                        }
                                    })
                                    .text_size(px(10.5))
                                    .font_weight(if primary_file_path {
                                        gpui::FontWeight::SEMIBOLD
                                    } else {
                                        gpui::FontWeight::NORMAL
                                    })
                                    .text_color(if primary_file_path {
                                        theme.accent
                                    } else {
                                        theme.text_primary
                                    })
                                    .on_click(cx.listener(move |this, _, window, cx| {
                                        cx.stop_propagation();
                                        this.execute_paste_item(item_id, Some(tf), window, cx);
                                    }))
                                    .child(label)
                            }))
                            .when(is_files && !auth, |el| {
                                el.child(
                                    div()
                                        .id(SharedString::from(format!("act-copy-path-{item_id}")))
                                        .px(px(7.5))
                                        .py(px(3.5))
                                        .rounded(px(6.0))
                                        .cursor_pointer()
                                        .bg(theme.card_bg)
                                        .border_1()
                                        .border_color(theme.border)
                                        .hover(move |s| s.bg(theme.card_hover))
                                        .text_size(px(10.5))
                                        .text_color(theme.text_primary)
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            cx.stop_propagation();
                                            if this
                                                .engine
                                                .copy_only(item_id, Some(TransformKind::PlainText))
                                                .is_ok()
                                            {
                                                let msg = if file_path_count > 1 {
                                                    format!("已复制 {file_path_count} 个绝对路径（可按 Ctrl+V 粘贴）")
                                                } else {
                                                    "已复制绝对路径（可按 Ctrl+V 粘贴）".into()
                                                };
                                                this.set_toast(msg, false, cx);
                                            }
                                        }))
                                        .child("复制路径"),
                                )
                            })
                            .when_some(jwt_opt, |el, (pretty_jwt, _)| {
                                el.child(
                                    div()
                                        .id(SharedString::from(format!("act-jwt-{item_id}")))
                                        .px(px(7.5))
                                        .py(px(3.5))
                                        .rounded(px(6.0))
                                        .cursor_pointer()
                                        .bg(theme.violet_soft)
                                        .text_size(px(10.5))
                                        .text_color(theme.violet)
                                        .on_click(cx.listener(move |this, _, window, cx| {
                                            cx.stop_propagation();
                                            this.execute_paste_raw_text(
                                                pretty_jwt.clone(),
                                                window,
                                                cx,
                                            );
                                        }))
                                        .child("粘贴 JWT 解码"),
                                )
                            })
                            .child(
                                div()
                                    .id(SharedString::from(format!("act-copy-{item_id}")))
                                    .px(px(7.5))
                                    .py(px(3.5))
                                    .rounded(px(6.0))
                                    .cursor_pointer()
                                    .bg(theme.card_bg)
                                    .border_1()
                                    .border_color(theme.border)
                                    .hover(move |s| s.bg(theme.card_hover))
                                    .flex()
                                    .flex_row()
                                    .items_center()
                                    .gap(px(4.0))
                                    .text_size(px(10.5))
                                    .text_color(theme.text_secondary)
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        cx.stop_propagation();
                                        if this.engine.copy_only(item_id, None).is_ok() {
                                            this.set_toast("已写入剪贴板（不自动粘贴）", false, cx);
                                        }
                                    }))
                                    .child(
                                        svg()
                                            .path("icons/copy.svg")
                                            .size(px(10.5))
                                            .text_color(theme.text_secondary),
                                    )
                                    .child(if is_image_file { "复制文件" } else { "仅复制" }),
                            )
                            .child(
                                div()
                                    .id(SharedString::from(format!("act-multi-{item_id}")))
                                    .px(px(7.5))
                                    .py(px(3.5))
                                    .rounded(px(6.0))
                                    .cursor_pointer()
                                    .bg(theme.sky_soft)
                                    .flex()
                                    .flex_row()
                                    .items_center()
                                    .gap(px(4.0))
                                    .text_size(px(10.5))
                                    .text_color(theme.sky)
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        cx.stop_propagation();
                                        this.enter_multi_select(Some(item_id), cx);
                                    }))
                                    .child(
                                        svg()
                                            .path("icons/check-square.svg")
                                            .size(px(10.5))
                                            .text_color(theme.sky),
                                    )
                                    .child("多选"),
                            )
                            .when(
                                !auth && matches!(item.kind, ItemKind::Text | ItemKind::RichText),
                                |el| {
                                    el.child(
                                        div()
                                            .id(SharedString::from(format!("act-snip-{item_id}")))
                                            .px(px(7.5))
                                            .py(px(3.5))
                                            .rounded(px(6.0))
                                            .cursor_pointer()
                                            .bg(theme.violet_soft)
                                            .flex()
                                            .flex_row()
                                            .items_center()
                                            .gap(px(4.0))
                                            .text_size(px(10.5))
                                            .text_color(theme.violet)
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                cx.stop_propagation();
                                                let title = compact_excerpt(&txt_for_snip, 16);
                                                if this
                                                    .engine
                                                    .store()
                                                    .upsert_snippet(
                                                        None,
                                                        &title,
                                                        "收藏片段",
                                                        &txt_for_snip,
                                                        None,
                                                        &[],
                                                    )
                                                    .is_ok()
                                                {
                                                    this.refresh_snippets();
                                                    this.set_toast("已存为动态模板", false, cx);
                                                }
                                            }))
                                            .child(
                                                svg()
                                                    .path("icons/sparkles.svg")
                                                    .size(px(10.5))
                                                    .text_color(theme.violet),
                                            )
                                            .child("存模板"),
                                    )
                                    .when(
                                        !item.is_encrypted,
                                        |r| {
                                            r.child(
                                                div()
                                                    .id(SharedString::from(format!(
                                                        "act-vault-{item_id}"
                                                    )))
                                                    .px(px(7.5))
                                                    .py(px(3.5))
                                                    .rounded(px(6.0))
                                                    .cursor_pointer()
                                                    .bg(theme.amber_soft)
                                                    .flex()
                                                    .flex_row()
                                                    .items_center()
                                                    .gap(px(4.0))
                                                    .text_size(px(10.5))
                                                    .text_color(theme.amber)
                                                    .on_click(cx.listener(move |this, _, _, cx| {
                                                        cx.stop_propagation();
                                                        if this
                                                            .engine
                                                            .save_to_vault(
                                                                &txt_for_vault,
                                                                Some("加密保险箱".into()),
                                                            )
                                                            .is_ok()
                                                        {
                                                            this.refresh_stats();
                                                            this.set_toast(
                                                        "已通过 DPAPI+ChaCha20 加密存入保险箱",
                                                        false,
                                                        cx,
                                                    );
                                                        }
                                                    }))
                                                    .child(
                                                        svg()
                                                            .path("icons/lock.svg")
                                                            .size(px(10.5))
                                                            .text_color(theme.amber),
                                                    )
                                                    .child("存保险箱"),
                                            )
                                        },
                                    )
                                },
                            ),
                    )
                    .with_animation(
                        ElementId::Name(format!("act-anim-{item_id}-{dgen}").into()),
                        Animation::new(Duration::from_millis(115)).with_easing(ease_out_quint()),
                        |el, d| el.mt(px(5.0)).opacity(d),
                    )
                    .into_any_element(),
            )
        } else {
            None
        };

        let match_reasons = if self.search_open
            && !self.search_query.trim().is_empty()
            && !item.is_encrypted
            && !auth
        {
            self.engine
                .store()
                .explain_match(&item, &self.search_query)
                .into_iter()
                .take(2)
                .collect::<Vec<_>>()
        } else {
            Vec::new()
        };
        let match_reason_row: Option<AnyElement> = (!match_reasons.is_empty()).then(|| {
            div()
                .flex()
                .flex_row()
                .flex_wrap()
                .gap(px(4.0))
                .children(match_reasons.into_iter().map(|reason| {
                    let label = if reason.detail.is_empty() {
                        reason.kind.to_string()
                    } else {
                        format!("{} · {}", reason.kind, compact_excerpt(&reason.detail, 18))
                    };
                    div()
                        .px(px(6.0))
                        .py(px(1.5))
                        .rounded(px(5.0))
                        .bg(theme.accent_soft)
                        .text_size(px(10.0))
                        .text_color(theme.accent)
                        .child(label)
                }))
                .into_any_element()
        });

        // ---- Card Shell: Layered Glass Elevation + Fluent 2 Luminous Pill Selection Bar ----
        div()
            .w_full()
            .px(px(12.0))
            .pb(px(10.0))
            .child(
                div()
                    .id(SharedString::from(format!("card-{item_id}")))
                    .relative()
                    .w_full()
                    .rounded(px(11.0))
                    .overflow_hidden()
                    .cursor_pointer()
                    .bg(if selected {
                        theme.card_selected
                    } else {
                        theme.card_bg
                    })
                    .border_1()
                    .border_color(if selected {
                        theme.border_accent
                    } else {
                        theme.border
                    })
                    .shadow(theme.card_shadows(selected))
                    .hover(move |s| {
                        s.bg(if selected {
                            theme.card_selected
                        } else {
                            theme.card_hover
                        })
                        .border_color(if selected {
                            theme.border_accent
                        } else {
                            theme.border_hover
                        })
                    })
                    .active(move |s| s.bg(theme.card_active))
                    .on_mouse_down(MouseButton::Left, cx.listener(move |this, ev, window, cx| {
                        this.arm_sweep(ix, item_id, ev, window, cx);
                    }))
                    .on_click(cx.listener(move |this, ev: &ClickEvent, window, cx| {
                        if this.search_busy || this.swept {
                            return;
                        }
                        if this.multi_select {
                            this.toggle_select_card(ix, item_id, ev.modifiers().shift, cx);
                            return;
                        }
                        if ev.modifiers().control {
                            this.last_multi_anchor = Some(item_id);
                            this.enter_multi_select(Some(item_id), cx);
                            return;
                        }
                        this.selected_idx = ix;
                        this.execute_paste_item(item_id, None, window, cx);
                    }))
                    .flex()
                    .flex_row()
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .px(px(11.0))
                            .py(px(9.5))
                            .flex()
                            .flex_col()
                            .gap(px(6.5))
                            .child(
                                // Source, time and item actions + crisp SVG micro-actions
                                div()
                                    .w_full()
                                    .flex()
                                    .flex_row()
                                    .items_center()
                                    .justify_between()
                                    .gap(px(6.0))
                                    .child(
                                        div()
                                            .flex()
                                            .flex_row()
                                            .items_center()
                                            .gap(px(5.5))
                                            .min_w_0()
                                            .overflow_hidden()
                                            .text_size(px(10.5))
                                            .text_color(theme.text_muted)
                                            .when(self.multi_select, |el| {
                                                el.child(
                                                    div()
                                                        .size(px(18.0))
                                                        .rounded(px(5.5))
                                                        .border_1()
                                                        .border_color(if multi_pos.is_some() {
                                                            theme.accent
                                                        } else {
                                                            theme.border_strong
                                                        })
                                                        .flex()
                                                        .items_center()
                                                        .justify_center()
                                                        .font_family("Consolas")
                                                        .text_size(px(10.5))
                                                        .font_weight(gpui::FontWeight::BOLD)
                                                        .text_color(theme.text_on_accent)
                                                        .when_some(multi_pos, |b, pos| {
                                                            b.child(format!("{}", pos + 1))
                                                        })
                                                        .with_spring(
                                                            "check-fill",
                                                            SpringAnimation::new(SpringConfig::new(1500., 70., 1.))
                                                                .to(AnimationPhase(if multi_pos.is_some() { 1. } else { 0. }))
                                                                .with_epsilon(0.01),
                                                            move |b, phase| {
                                                                let alpha = phase.0.clamp(0., 1.);
                                                                b.bg(theme.panel_bg.blend(theme.accent.opacity(alpha)))
                                                            },
                                                        ),
                                                )
                                            })
                                            .child(
                                                div()
                                                    .size(px(21.))
                                                    .rounded(px(6.))
                                                    .bg(wash)
                                                    .flex()
                                                    .items_center()
                                                    .justify_center()
                                                    .child(
                                                        svg()
                                                            .path(glyph)
                                                            .size(px(13.))
                                                            .text_color(tint),
                                                    ),
                                            )
                                            .child(
                                                div()
                                                    .text_size(px(11.5))
                                                    .font_weight(gpui::FontWeight::SEMIBOLD)
                                                    .text_color(theme.text_secondary)
                                                    .min_w_0().truncate()
                                                    .child(compact_excerpt(
                                                        &short_app_name(app),
                                                        if has_image_preview {
                                                            9
                                                        } else {
                                                            14
                                                        },
                                                    )),
                                            )
                                            .child("·")
                                            .child(
                                                div()
                                                    .font_family("Consolas")
                                                    .text_size(px(10.5))
                                                    .text_color(theme.text_muted)
                                                    .child(copy_time_label),
                                            )
                                            .when_some(item.hotkey_slot, |el, slot| {
                                                el.child(
                                                    div()
                                                        .font_family("Consolas")
                                                        .text_color(theme.accent)
                                                        .child(format!("Alt+{slot}")),
                                                )
                                            }),
                                    )
                                    .child(
                                        div()
                                            .flex()
                                            .flex_row()
                                            .items_center()
                                            .gap(px(2.5))
                                            .flex_shrink_0()
                                            .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                                            .when(has_image_preview, |el| {
                                                let preview_item = item.clone();
                                                el.child(
                                                    div()
                                                        .id(("preview-image", item_id as u64))
                                                        .role(gpui::Role::Button)
                                                        .aria_label("预览大图")
                                                        .cursor_pointer()
                                                        .flex()
                                                        .items_center()
                                                        .gap(px(3.5))
                                                        .px(px(6.))
                                                        .h(px(22.))
                                                        .rounded(px(6.))
                                                        .text_size(px(10.5))
                                                        .text_color(theme.violet)
                                                        .bg(theme.violet_soft)
                                                        .hover(move |s| s.bg(theme.pill_active))
                                                        .on_click(cx.listener(
                                                            move |this, _, window, cx| {
                                                                cx.stop_propagation();
                                                                this.open_image_preview(
                                                                    preview_item.clone(),
                                                                    window,
                                                                    cx,
                                                                );
                                                            },
                                                        ))
                                                        .child(
                                                            svg()
                                                                .path("icons/eye.svg")
                                                                .size(px(11.5))
                                                                .text_color(theme.violet),
                                                        )
                                                        .when(!compact, |el| el.child("预览")),
                                                )
                                                .child(
                                                    div()
                                                        .id(("copy-image", item_id as u64))
                                                        .role(gpui::Role::Button)
                                                        .aria_label(if is_image_file {
                                                            "复制图片"
                                                        } else {
                                                            "复制原图"
                                                        })
                                                        .cursor_pointer()
                                                        .flex()
                                                        .items_center()
                                                        .gap(px(3.5))
                                                        .px(px(6.))
                                                        .h(px(22.))
                                                        .rounded(px(6.))
                                                        .text_size(px(10.5))
                                                        .text_color(theme.accent)
                                                        .bg(theme.accent_soft)
                                                        .hover(move |s| s.bg(theme.pill_active))
                                                        .on_click(cx.listener(
                                                            move |this, _, _, cx| {
                                                                cx.stop_propagation();
                                                                this.copy_item_as_image(
                                                                    item_id, cx,
                                                                );
                                                            },
                                                        ))
                                                        .child(
                                                            svg()
                                                                .path("icons/copy.svg")
                                                                .size(px(11.5))
                                                                .text_color(theme.accent),
                                                        )
                                                        .child(if compact {
                                                            "复制"
                                                        } else if is_image_file {
                                                            "复制图"
                                                        } else {
                                                            "复制原图"
                                                        }),
                                                )
                                            })
                                            .child(
                                                div()
                                                    .id(SharedString::from(format!(
                                                        "chip-pin-{item_id}"
                                                    )))
                                                    .size(px(22.0))
                                                    .rounded(px(5.5))
                                                    .cursor_pointer()
                                                    .flex()
                                                    .items_center()
                                                    .justify_center()
                                                    .hover(move |s| s.bg(theme.pill_active))
                                                    .on_click(cx.listener(move |this, _, _, cx| {
                                                        cx.stop_propagation();
                                                        let _ = this
                                                            .engine
                                                            .store()
                                                            .set_pinned(item_id, !is_pinned);
                                                        this.refresh_list_with_cx(cx);
                                                        cx.notify();
                                                    }))
                                                    .child(
                                                        svg()
                                                            .path(if item.pinned {
                                                                "icons/star-filled.svg"
                                                            } else {
                                                                "icons/star.svg"
                                                            })
                                                            .size(px(12.0))
                                                            .text_color(if item.pinned {
                                                                theme.amber
                                                            } else {
                                                                theme.text_muted
                                                            }),
                                                    ),
                                            )
                                            .child(
                                                div()
                                                    .id(SharedString::from(format!(
                                                        "chip-more-{item_id}"
                                                    )))
                                                    .size(px(22.0))
                                                    .rounded(px(5.5))
                                                    .cursor_pointer()
                                                    .flex()
                                                    .items_center()
                                                    .justify_center()
                                                    .bg(if is_actions_open {
                                                        theme.pill_active
                                                    } else {
                                                        rgba(0x00000000)
                                                    })
                                                    .hover(move |s| s.bg(theme.pill_active))
                                                    .on_click(cx.listener(move |this, _, _, cx| {
                                                        cx.stop_propagation();
                                                        this.selected_idx = ix;
                                                        this.drawer_gen =
                                                            this.drawer_gen.wrapping_add(1);
                                                        this.expanded = if is_actions_open {
                                                            None
                                                        } else {
                                                            Some(CardExpansion::Actions(item_id))
                                                        };
                                                        cx.notify();
                                                    }))
                                                    .child(
                                                        svg()
                                                            .path("icons/more.svg")
                                                            .size(px(13.0))
                                                            .text_color(if is_actions_open {
                                                                theme.text_primary
                                                            } else {
                                                                theme.text_muted
                                                            }),
                                                    ),
                                            )
                                            .child(
                                                div()
                                                    .id(SharedString::from(format!(
                                                        "chip-del-{item_id}"
                                                    )))
                                                    .size(px(22.0))
                                                    .rounded(px(5.5))
                                                    .cursor_pointer()
                                                    .flex()
                                                    .items_center()
                                                    .justify_center()
                                                    .hover(move |s| s.bg(theme.danger_soft))
                                                    .on_click(cx.listener(move |this, _, _, cx| {
                                                        cx.stop_propagation();
                                                        let _ = this
                                                            .engine
                                                            .store()
                                                            .delete_item(item_id);
                                                        this.forget_thumbnail(item_id, cx);
                                                        this.expanded = None;
                                                        this.refresh_list_with_cx(cx);
                                                        this.refresh_stats();
                                                        cx.notify();
                                                    }))
                                                    .child(
                                                        svg()
                                                            .path("icons/trash.svg")
                                                            .size(px(11.5))
                                                            .text_color(theme.text_muted),
                                                    ),
                                            ),
                                    ),
                            )
                            .child(body)
                            .when_some(match_reason_row, |el, row| el.child(row))
                            .when_some(actions_drawer, |el, d| el.child(d)),
                    ),
            )
            .into_any_element()
    }

    fn render_feed_view(&mut self, theme: Theme, cx: &mut Context<Self>) -> AnyElement {
        let quick_login_banner = if self.active_tab == ActiveTab::All {
            self.render_quick_login_banner(theme, cx)
        } else {
            None
        };
        if self.items.is_empty() {
            return div()
                .flex_1()
                .w_full()
                .flex()
                .flex_col()
                .overflow_hidden()
                .when_some(quick_login_banner, |el, banner| {
                    el.child(div().px(px(11.0)).pb(px(6.0)).child(banner))
                })
                .child(
                    div()
                        .flex_1()
                        .w_full()
                        .flex()
                        .flex_col()
                        .items_center()
                        .justify_center()
                        .gap(px(10.0))
                        .p(px(24.0))
                        .child(
                            div()
                                .size(px(40.0))
                                .rounded(px(11.0))
                                .bg(theme.panel_bg)
                                .border_1()
                                .border_color(theme.border)
                                .flex()
                                .items_center()
                                .justify_center()
                                .child(
                                    svg()
                                        .path(if self.active_tab == ActiveTab::Vault {
                                            "icons/lock.svg"
                                        } else {
                                            "icons/clipboard.svg"
                                        })
                                        .size(px(18.0))
                                        .text_color(theme.text_muted),
                                ),
                        )
                        .child(
                            div()
                                .text_size(px(12.5))
                                .text_color(theme.text_muted)
                                .child(if self.active_tab == ActiveTab::Vault {
                                    "保险箱为空 · 点击下方加密保存当前剪贴板"
                                } else if self.active_tab == ActiveTab::All && self.feed_filter.active() {
                                    "当前没有匹配项，点「全部」调整过滤条件"
                                } else if self.search_open {
                                    "没有匹配的剪贴板历史"
                                } else if matches!(
                                    self.active_tab,
                                    ActiveTab::Media | ActiveTab::Shortcut(_)
                                ) {
                                    "这个分类暂时没有记录"
                                } else {
                                    "复制文字、截图或文件后，可在这里找到"
                                }),
                        )
                        .when(self.active_tab == ActiveTab::Vault, |el| {
                            el.child(self.render_vault_save_button(theme, cx))
                        }),
                )
                .into_any_element();
        }

        let entity = cx.entity();
        let max_off = self.list_state.max_offset_for_scrollbar().y.as_f32();
        let cur_off = (-self.list_state.scroll_px_offset_for_scrollbar().y.as_f32()).max(0.0);
        let vp_h = self
            .list_state
            .viewport_bounds()
            .size
            .height
            .as_f32()
            .max(1.0);
        let show_thumb = max_off > 4.0 && vp_h >= 40.0;
        let thumb_h = if show_thumb {
            (vp_h * vp_h / (vp_h + max_off)).clamp(26.0, vp_h * 0.65)
        } else {
            0.0
        };
        let thumb_top = if show_thumb {
            (cur_off / max_off).clamp(0.0, 1.0) * (vp_h - thumb_h)
        } else {
            0.0
        };

        div()
            .flex_1()
            .w_full()
            .flex()
            .flex_col()
            .overflow_hidden()
            .when_some(quick_login_banner, |el, banner| {
                el.child(div().px(px(11.0)).pb(px(7.0)).child(banner))
            })
            .when(self.active_tab == ActiveTab::Vault, |el| {
                el.child(
                    div()
                        .px(px(11.0))
                        .pb(px(7.0))
                        .child(self.render_vault_save_button(theme, cx)),
                )
            })
            .child(
                div()
                    .flex_1()
                    .w_full()
                    .flex()
                    .flex_row()
                    .relative()
                    .overflow_hidden()
                    .child(
                        list(self.list_state.clone(), move |ix, window, cx| {
                            entity.update(cx, |this, cx| this.render_card(ix, window, cx))
                        })
                        .flex_1()
                        .h_full(),
                    )
                    // A non-occluding sibling handles discrete wheel steps before
                    // the list's bubble listener. Precise input passes through.
                    .child(div().absolute().inset_0().on_scroll(cx.listener(Self::handle_feed_wheel)))
                    .when(show_thumb, |el| {
                        el.child(
                            div()
                                .absolute()
                                .right(px(1.5))
                                .top(px(0.0))
                                .w(px(5.0))
                                .h_full()
                                .pr(px(2.0))
                                .child(
                                    div()
                                        .mt(px(thumb_top))
                                        .w(px(3.0))
                                        .h(px(thumb_h))
                                        .rounded(px(99.0))
                                        .bg(theme.scrollbar_thumb),
                                ),
                        )
                    }),
            )
            .into_any_element()
    }

    fn render_vault_save_button(&self, theme: Theme, cx: &mut Context<Self>) -> impl IntoElement {
        div()
            .id("btn-vault-add")
            .w_full()
            .px(px(12.0))
            .py(px(8.0))
            .rounded(px(9.5))
            .cursor_pointer()
            .bg(theme.violet_soft)
            .border_1()
            .border_color(theme.violet)
            .flex()
            .flex_row()
            .items_center()
            .justify_center()
            .gap(px(6.0))
            .text_size(px(12.0))
            .font_weight(gpui::FontWeight::SEMIBOLD)
            .text_color(theme.violet)
            .on_click(cx.listener(|this, _, _, cx| {
                let txt = clip_win32::clipboard::read_current_clipboard(1024 * 1024)
                    .ok()
                    .flatten()
                    .and_then(|c| c.plain_text().map(|s| s.to_string()));
                match txt {
                    Some(t) if !t.trim().is_empty() => {
                        match this.engine.save_to_vault(&t, Some("加密保险箱".into())) {
                            Ok(_) => {
                                this.refresh_list_with_cx(cx);
                                this.refresh_stats();
                                this.set_toast("已加密存入保险箱（DPAPI + ChaCha20）", false, cx);
                            }
                            Err(e) => this.set_toast(format!("加密失败: {e}"), true, cx),
                        }
                    }
                    _ => this.set_toast("当前剪贴板无文本可存入", true, cx),
                }
            }))
            .child(
                svg()
                    .path("icons/lock.svg")
                    .size(px(13.0))
                    .text_color(theme.violet),
            )
            .child("加密保存当前剪贴板内容（Windows DPAPI）")
    }

    fn render_snippets_view(&self, theme: Theme, cx: &mut Context<Self>) -> AnyElement {
        div()
            .flex_1()
            .w_full()
            .px(px(11.0))
            .pb(px(8.0))
            .flex()
            .flex_col()
            .gap(px(7.0))
            .id("snippets-scroll")
            .overflow_y_scroll()
            .children(self.snippets.iter().enumerate().map(|(ix, snip)| {
                let active = ix == self.selected_snippet_idx;
                let snip_clone = snip.clone();
                let preview = expand_snippet_variables(&snip.template, Some("<剪贴板>"));
                div()
                    .id(SharedString::from(format!("snip-card-{}", snip.id)))
                    .w_full()
                    .px(px(11.0))
                    .py(px(9.5))
                    .rounded(px(11.0))
                    .cursor_pointer()
                    .bg(if active {
                        theme.card_selected
                    } else {
                        theme.card_bg
                    })
                    .border_1()
                    .border_color(if active {
                        theme.border_accent
                    } else {
                        theme.border
                    })
                    .shadow(theme.card_shadows(active))
                    .hover(move |s| s.bg(theme.card_hover))
                    .active(move |s| s.bg(theme.card_active))
                    .on_click(cx.listener(move |this, _, window, cx| {
                        this.selected_snippet_idx = ix;
                        this.execute_paste_snippet(&snip_clone, window, cx);
                    }))
                    .flex()
                    .flex_col()
                    .gap(px(4.0))
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .justify_between()
                            .items_center()
                            .child(
                                div()
                                    .flex()
                                    .flex_row()
                                    .items_center()
                                    .gap(px(6.0))
                                    .child(
                                        svg()
                                            .path("icons/sparkles.svg")
                                            .size(px(12.5))
                                            .text_color(theme.accent),
                                    )
                                    .child(
                                        div()
                                            .text_size(px(12.5))
                                            .font_weight(gpui::FontWeight::SEMIBOLD)
                                            .text_color(theme.text_primary)
                                            .child(snip.title.clone()),
                                    ),
                            )
                            .when_some(snip.hotkey_slot, |el, slot| {
                                el.child(
                                    div()
                                        .px(px(5.5))
                                        .py(px(1.5))
                                        .rounded(px(5.0))
                                        .bg(theme.accent_soft)
                                        .font_family("Consolas")
                                        .text_size(px(10.0))
                                        .font_weight(gpui::FontWeight::BOLD)
                                        .text_color(theme.accent)
                                        .child(format!("Alt+{slot}")),
                                )
                            }),
                    )
                    .child(
                        div()
                            .font_family("Consolas")
                            .text_size(px(11.0))
                            .text_color(theme.text_muted)
                            .child(compact_excerpt(&preview, 52)),
                    )
            }))
            .into_any_element()
    }

    fn render_settings_view(
        &self,
        window: &Window,
        theme: Theme,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let cfg = self.engine.config();
        let st = &self.stats_cache;
        let pol = &self.policy_status;
        let win_native_disabled = pol.hkcu_enable_clipboard_history == Some(0);
        let budget = cfg.file_snapshot_budget_mb.saturating_mul(1 << 20);
        let at_limit = st.cas_disk_bytes >= budget;
        let row = |id: &'static str, title: &'static str, sub: &str, on: bool| {
            div()
                .id(id)
                .w_full()
                .px(px(11.0))
                .py(px(7.5))
                .rounded(px(9.5))
                .cursor_pointer()
                .bg(theme.card_bg)
                .border_1()
                .border_color(theme.border)
                .hover(move |s| s.bg(theme.card_hover).border_color(theme.border_hover))
                .active(move |s| s.bg(theme.card_active))
                .flex()
                .flex_row()
                .items_center()
                .justify_between()
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .child(
                            div()
                                .text_size(px(12.0))
                                .font_weight(gpui::FontWeight::MEDIUM)
                                .text_color(theme.text_primary)
                                .child(title),
                        )
                        .child(
                            div()
                                .text_size(px(10.0))
                                .text_color(theme.text_muted)
                                .child(sub.to_owned()),
                        ),
                )
                .child(
                    // Fluent 2 tactile toggle switch pill
                    div()
                        .w(px(34.0))
                        .h(px(18.0))
                        .rounded(px(99.0))
                        .bg(if on { theme.accent } else { theme.track_bg })
                        .border_1()
                        .border_color(if on {
                            theme.accent
                        } else {
                            theme.border_strong
                        })
                        .flex()
                        .items_center()
                        .px(px(2.0))
                        .justify_end()
                        .when(!on, |el| el.justify_start())
                        .child(div().size(px(12.0)).rounded(px(99.0)).bg(if on {
                            theme.text_on_accent
                        } else {
                            theme.text_muted
                        })),
                )
        };

        if let Some(part) = self.editor {
            return self.render_editor(part, theme, cx);
        }
        if self.security_open {
            return self.render_settings_security_view(window, theme, cx);
        }
        if self.more_open {
            return div()
                .flex_1()
                .w_full()
                .flex()
                .flex_col()
                .px(px(13.))
                .py(px(10.))
                .gap(px(8.))
                .id("more-scroll")
                .overflow_y_scroll()
                .child(
                    div()
                        .text_size(px(14.))
                        .font_weight(gpui::FontWeight::SEMIBOLD)
                        .child("更多操作"),
                )
                .child(
                    div()
                        .id("open-multi-select")
                        .cursor_pointer()
                        .rounded(px(9.))
                        .flex()
                        .items_center()
                        .justify_between()
                        .px(px(12.))
                        .py(px(10.))
                        .bg(theme.accent_soft)
                        .text_size(px(12.))
                        .text_color(theme.accent)
                        .hover(move |v| v.bg(theme.card_hover))
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.enter_multi_select(None, cx);
                        }))
                        .child("历史多选与合并粘贴")
                        .child("合并 · 拼长图 · 依次粘贴  ›"),
                )
                .child(
                    div()
                        .id("open-accounts")
                        .cursor_pointer()
                        .rounded(px(9.))
                        .flex()
                        .items_center()
                        .justify_between()
                        .px(px(12.))
                        .py(px(10.))
                        .bg(theme.sky_soft)
                        .text_size(px(12.))
                        .text_color(theme.sky)
                        .hover(move |v| v.bg(theme.card_hover))
                        .on_click(cx.listener(|this, _, window, cx| {
                            this.open_accounts_tab(window, cx);
                        }))
                        .child("账号管理")
                        .child("免密 DPAPI · 2FA 动态码 · 额度  ›"),
                )
                .child(
                    div()
                        .id("edit-menu")
                        .cursor_pointer()
                        .rounded(px(9.))
                        .flex()
                        .items_center()
                        .justify_between()
                        .px(px(12.))
                        .py(px(10.))
                        .bg(theme.sky_soft)
                        .text_size(px(12.))
                        .text_color(theme.sky)
                        .hover(move |s| s.bg(theme.card_hover))
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.editor = Some(Section::Main);
                            cx.notify()
                        }))
                        .child("编辑菜单栏")
                        .child("主菜单 · 分类标签 · 工具栏  ›"),
                )
                .when(!self.menu.tools.contains(&Key::Settings), |v| {
                    v.child(
                        div()
                            .id("open-settings")
                            .cursor_pointer()
                            .rounded(px(9.))
                            .p(px(10.))
                            .bg(theme.card_bg)
                            .text_size(px(12.))
                            .child("设置与存储  ›")
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.more_open = false;
                                this.refresh_stats();
                                cx.notify()
                            })),
                    )
                })
                .child(
                    div()
                        .mt(px(4.))
                        .p(px(11.))
                        .rounded(px(9.))
                        .bg(theme.panel_bg)
                        .border_1()
                        .border_color(theme.border)
                        .flex()
                        .flex_col()
                        .gap(px(4.))
                        .child(
                            div()
                                .text_size(px(11.5))
                                .font_weight(gpui::FontWeight::SEMIBOLD)
                                .text_color(theme.text_primary)
                                .child("多选与依次粘贴提示"),
                        )
                        .child(
                            div()
                                .text_size(px(11.))
                                .line_height(px(16.5))
                                .text_color(theme.text_muted)
                                .child("轻按 Ctrl 进入多选，再按一次清除勾选并退出。也可以用 Ctrl+M 或 Ctrl+点击卡片开始多选。"),
                        ),
                )
                .into_any_element();
        }
        let updater_card = self.render_updater_card(theme, cx);
        let theme_chip = |id: &'static str, label: &'static str, mode: &'static str| {
            let active = cfg.theme_mode == mode;
            div()
                .id(id)
                .flex_1()
                .py(px(5.0))
                .rounded(px(7.0))
                .cursor_pointer()
                .flex()
                .items_center()
                .justify_center()
                .bg(if active {
                    theme.pill_bg
                } else {
                    rgba(0x00000000)
                })
                .border_1()
                .border_color(if active {
                    theme.border_strong
                } else {
                    rgba(0x00000000)
                })
                .text_size(px(11.0))
                .font_weight(if active {
                    gpui::FontWeight::SEMIBOLD
                } else {
                    gpui::FontWeight::NORMAL
                })
                .text_color(if active {
                    theme.text_primary
                } else {
                    theme.text_muted
                })
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.set_theme_mode(mode, cx);
                }))
                .child(label)
        };

        div()
            .flex_1()
            .w_full()
            .px(px(12.0))
            .py(px(9.0))
            .flex()
            .flex_col()
            .gap(px(5.5))
            .id("settings-scroll")
            .overflow_y_scroll()
            .child(
                // Compact Storage Telemetry Card
                div()
                    .w_full()
                    .p(px(10.0))
                    .rounded(px(10.5))
                    .bg(theme.panel_bg)
                    .border_1()
                    .border_color(theme.border_strong)
                    .shadow(theme.card_shadows(false))
                    .flex()
                    .flex_col()
                    .gap(px(4.0))
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .justify_between()
                            .items_center()
                            .text_size(px(11.5))
                            .child(
                                div()
                                    .font_weight(gpui::FontWeight::SEMIBOLD)
                                    .text_color(theme.accent)
                                    .child(format!(
                                        "本地历史 · {} 条 / {} 天",
                                        cfg.max_hot_items, cfg.max_age_days
                                    )),
                            )
                            .child(
                                div()
                                    .font_family("Consolas")
                                    .font_weight(gpui::FontWeight::BOLD)
                                    .text_color(if at_limit { theme.amber } else { theme.emerald })
                                    .child(if at_limit {
                                        "备份已达上限"
                                    } else {
                                        "本地存储"
                                    }),
                            ),
                    )
                    .child(
                        div()
                            .text_size(px(11.0))
                            .text_color(theme.text_secondary)
                            .child(format!(
                                "共 {} 条（置顶 {} · 图片 {} · 文件 {} · 保险箱 {}）",
                                st.total_items,
                                st.pinned_items,
                                st.image_items,
                                st.file_items,
                                st.vault_items
                            )),
                    )
                    .child(
                        div()
                            .font_family("Consolas")
                            .text_size(px(10.0))
                            .text_color(theme.text_muted)
                            .child(format!(
                                "对象仓 {} / {} · 数据库 {}",
                                format_bytes(st.cas_disk_bytes),
                                format_bytes(budget),
                                format_bytes(st.db_size_bytes),
                            )),
                    ),
            )
            .child(updater_card)
            // Segmented Theme Mode Switcher (Dark / Light / System)
            .child(
                div()
                    .w_full()
                    .p(px(3.0))
                    .rounded(px(9.5))
                    .bg(theme.track_bg)
                    .border_1()
                    .border_color(theme.border)
                    .flex()
                    .flex_row()
                    .gap(px(3.0))
                    .child(theme_chip("th-dark", "深色", "dark"))
                    .child(theme_chip("th-light", "浅色", "light"))
                    .child(theme_chip("th-sys", "跟随系统", "system")),
            )
            .child(
                row(
                    "s-winv",
                    "接管 Win + V",
                    "随时可无损切换回系统原生",
                    cfg.intercept_win_v,
                )
                .on_click(cx.listener(|this, _, _, cx| this.toggle_win_v_takeover(cx))),
            )
            .child(
                row(
                    "s-auto",
                    "开机静默驻留",
                    "登录 Windows 后自动在托盘运行",
                    pol.autostart_enabled,
                )
                .on_click(cx.listener(|this, _, _, cx| this.toggle_autostart(cx))),
            )
            .child(
                row(
                    "s-win-hist",
                    "关闭系统原生 Win+V 记录",
                    "关闭 Windows 自带的剪贴板历史收集",
                    win_native_disabled,
                )
                .on_click(cx.listener(|this, _, _, cx| this.toggle_windows_history_policy(cx))),
            )
            .child(
                row(
                    "s-snap",
                    "备份小文件",
                    &format!(
                        "每个 ≤ {} MB · 每批 ≤ 30 MB · 超过 10 项仅记路径",
                        cfg.file_snapshot_max_mb
                    ),
                    cfg.file_snapshot_enabled,
                )
                .on_click(cx.listener(|this, _, _, cx| {
                    this.engine
                        .update_config(|c| c.file_snapshot_enabled = !c.file_snapshot_enabled);
                    cx.notify();
                })),
            )
            .when(cfg.file_snapshot_enabled, |el| {
                el.child(
                    div()
                        .flex()
                        .flex_col()
                        .gap(px(6.))
                        .px(px(8.))
                        .py(px(4.))
                        .children(
                            [
                                ("单个文件", false, [1u64, 5, 10, 30]),
                                ("备份上限", true, [256u64, 512, 1024, 2048]),
                            ]
                            .into_iter()
                            .map(|(label, total, choices)| {
                                let current = if total {
                                    cfg.file_snapshot_budget_mb
                                } else {
                                    cfg.file_snapshot_max_mb
                                };
                                div()
                                    .flex()
                                    .flex_row()
                                    .items_center()
                                    .gap(px(4.))
                                    .child(
                                        div()
                                            .w(px(75.))
                                            .text_size(px(11.))
                                            .text_color(theme.text_secondary)
                                            .child(label),
                                    )
                                    .children(choices.into_iter().map(|mb| {
                                        div()
                                            .id(SharedString::from(format!("cap-{total}-{mb}")))
                                            .flex_1()
                                            .flex()
                                            .justify_center()
                                            .py(px(4.))
                                            .rounded(px(6.))
                                            .text_size(px(11.))
                                            .cursor_pointer()
                                            .bg(if mb == current {
                                                theme.sky_soft
                                            } else {
                                                theme.card_bg
                                            })
                                            .text_color(if mb == current {
                                                theme.sky
                                            } else {
                                                theme.text_secondary
                                            })
                                            .hover(move |a| a.bg(theme.card_hover))
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                this.engine.update_config(|c| {
                                                    if total {
                                                        c.file_snapshot_budget_mb = mb
                                                    } else {
                                                        c.file_snapshot_max_mb = mb
                                                    }
                                                });
                                                cx.notify();
                                            }))
                                            .child(if mb >= 1024 {
                                                format!("{} GB", mb / 1024)
                                            } else {
                                                format!("{mb} MB")
                                            })
                                    }))
                            }),
                        )
                        .child(
                            div()
                                .text_size(px(10.5))
                                .text_color(theme.text_muted)
                                .child("对象仓到达上限后停止新增备份，历史和图片仍可记录。"),
                        ),
                )
            })
            .child(
                div()
                    .id("s-account-security")
                    .w_full()
                    .px(px(11.0))
                    .py(px(7.5))
                    .rounded(px(9.5))
                    .cursor_pointer()
                    .bg(theme.card_bg)
                    .border_1()
                    .border_color(theme.border)
                    .hover(move |s| s.bg(theme.card_hover).border_color(theme.border_hover))
                    .active(move |s| s.bg(theme.card_active))
                    .flex()
                    .flex_row()
                    .items_center()
                    .justify_between()
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.open_settings_security(window, cx);
                    }))
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .child(
                                div()
                                    .text_size(px(12.0))
                                    .font_weight(gpui::FontWeight::MEDIUM)
                                    .text_color(theme.text_primary)
                                    .child("账号安全与解锁"),
                            )
                            .child(
                                div()
                                    .text_size(px(10.0))
                                    .text_color(theme.text_muted)
                                    .child("管理本机 DPAPI 免密或主密码 / PIN 保护"),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(5.0))
                            .text_size(px(11.0))
                            .text_color(theme.text_secondary)
                            .child(
                                svg()
                                    .path("icons/shield.svg")
                                    .size(px(12.5))
                                    .text_color(theme.accent),
                            )
                            .child("›"),
                    ),
            )
            .child(
                row(
                    "s-stealth",
                    "无痕粘贴",
                    "粘贴历史条目后自动恢复原剪贴板",
                    cfg.stealth_paste,
                )
                .on_click(cx.listener(|this, _, _, cx| this.toggle_stealth_paste(cx))),
            )
            .child(
                row(
                    "s-mcp",
                    "本地只读 MCP Server",
                    "默认关闭；硬屏蔽保险箱与敏感凭据",
                    cfg.mcp_enabled,
                )
                .on_click(cx.listener(|this, _, _, cx| {
                    this.engine
                        .update_config(|c| c.mcp_enabled = !c.mcp_enabled);
                    cx.notify();
                })),
            )
            .child(
                div()
                    .mt(px(2.0))
                    .flex()
                    .flex_row()
                    .gap(px(6.0))
                    .child(
                        div()
                            .id("s-gc")
                            .flex_1()
                            .py(px(6.0))
                            .rounded(px(8.0))
                            .cursor_pointer()
                            .bg(theme.sky_soft)
                            .text_color(theme.sky)
                            .text_size(px(11.0))
                            .font_weight(gpui::FontWeight::SEMIBOLD)
                            .flex()
                            .justify_center()
                            .on_click(cx.listener(|this, _, _, _cx| {
                                this.engine.collect_unused();
                            }))
                            .child("回收未使用的文件"),
                    )
                    .child(
                        div()
                            .id("s-clear")
                            .flex_1()
                            .py(px(6.0))
                            .rounded(px(8.0))
                            .cursor_pointer()
                            .bg(theme.danger_soft)
                            .text_color(theme.danger)
                            .text_size(px(11.0))
                            .font_weight(gpui::FontWeight::SEMIBOLD)
                            .flex()
                            .justify_center()
                            .on_click(cx.listener(|this, _, _, cx| this.clear_hot_history(cx)))
                            .child("清空普通历史"),
                    ),
            )
            .into_any_element()
    }

    // Short-lived feedback floats over the panel and never changes the list height.
    fn render_feedback(&self, theme: Theme) -> Option<impl IntoElement> {
        let (msg, warn, _) = self.toast.as_ref().filter(|(_, _, until)| Instant::now() < *until)?;
        let color = if *warn { theme.amber } else { theme.emerald };
        Some(
            div().absolute().top(px(48.)).left(px(12.)).right(px(12.))
                .flex().justify_center()
                .child(
                    div().flex().items_center().gap(px(6.)).min_w_0()
                        .px(px(10.)).py(px(6.)).rounded(px(9.))
                        .bg(theme.panel_bg).border_1().border_color(theme.border_strong)
                        .shadow(theme.card_shadows(false))
                        .child(svg().path(if *warn { "icons/alert.svg" } else { "icons/check.svg" })
                            .size(px(13.)).flex_shrink_0().text_color(color))
                        .child(div().min_w_0().text_size(px(11.)).line_height(px(16.))
                            .text_color(theme.text_primary).child(msg.clone()))
                        .with_animation(
                            ElementId::Name(format!("toast-anim-{}", self.toast_gen).into()),
                            Animation::new(Duration::from_millis(120)).with_easing(ease_out_quint()),
                            |el, d| el.opacity(d),
                        ),
                )
        )
    }
}

impl Render for ClipboardPopup {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        self.reconcile_focus_mode(window, cx);
        let theme = self.theme;
        if self.visible && self.long_page.is_some() {
            return self.render_long_image(window, theme, cx);
        }
        let open_gen = self.open_gen;
        let view_gen = self.view_gen;
        let minute = chrono::Utc::now().timestamp().div_euclid(60);
        if minute != self.label_minute || self.time_labels.len() > 512 {
            self.time_labels.clear();
            self.label_minute = minute;
        }

        let width = window.viewport_size().width.as_f32();
        let body: AnyElement = if !self.visible {
            div().into_any_element()
        } else if self.settings_open {
            self.render_settings_view(window, theme, cx)
        } else if self.preview_image.is_some() {
            self.render_image_preview_view(theme, window, cx)
        } else if self.active_tab == ActiveTab::Accounts {
            self.render_accounts_view(window, theme, cx)
        } else if self.active_tab == ActiveTab::Snippets {
            self.render_snippets_view(theme, cx)
        } else {
            self.render_feed_view(theme, cx)
        };

        let animated_body = div()
            .flex_1()
            .w_full()
            .flex()
            .flex_col()
            .overflow_hidden()
            .child(body)
            .with_animation(
                ElementId::Name(format!("view-glide-{view_gen}").into()),
                Animation::new(Duration::from_millis(115)).with_easing(ease_out_quint()),
                |el, d| el.opacity(0.72 + 0.28 * d),
            );

        let panel = div()
            .id("clipboard-popup")
            .role(gpui::Role::Dialog)
            .aria_label("剪贴板历史")
            .key_context(if self.settings_open {
                "ClipSettings"
            } else {
                "ClipPopup"
            })
            .track_focus(&self.focus_handle)
            .on_action(cx.listener(Self::select_next))
            .on_action(cx.listener(Self::select_prev))
            .on_action(cx.listener(Self::paste_selected))
            .on_action(cx.listener(Self::paste_selected_plain))
            .on_action(cx.listener(Self::copy_selected_only))
            .on_action(cx.listener(Self::toggle_pin_selected))
            .on_action(cx.listener(Self::toggle_multi_select))
            // GPUI emits the standalone Ctrl binding on release and excludes
            // keyboard chords. Also exclude pointer gestures and focus changes.
            .on_modifiers_changed(cx.listener(|this, ev: &gpui::ModifiersChangedEvent, _, _| {
                this.ctrl_tap_armed = ev.modifiers == gpui::Modifiers::control()
                    && this.can_toggle_on_ctrl();
            }))
            .capture_any_mouse_down(cx.listener(|this, ev: &MouseDownEvent, _, cx| {
                this.ctrl_tap_armed = false;
                if ev.button == MouseButton::Left {
                    this.wheel.stop();
                    this.end_sweep(cx);
                    this.swept = false;
                    this.finish_window_drag(cx);
                }
            }))
            .capture_any_mouse_up(cx.listener(|this, ev: &gpui::MouseUpEvent, window, cx| {
                this.ctrl_tap_armed = false;
                if ev.button == MouseButton::Left {
                    this.sweep_tick(window, cx);
                    this.end_sweep(cx);
                }
                if ev.button == MouseButton::Left && this.finish_window_drag(cx) {
                    cx.stop_propagation();
                }
            }))
            // GPUI retains capture when the pointer leaves the client area or crosses a blocking hitbox.
            .on_mouse_up_out(MouseButton::Left, cx.listener(|this, _, window, cx| {
                this.sweep_tick(window, cx);
                this.end_sweep(cx);
                if this.finish_window_drag(cx) {
                    cx.stop_propagation();
                }
            }))
            .on_scroll(cx.listener(|this, _, _, _| this.ctrl_tap_armed = false))
            .on_action(cx.listener(|this, _: &ToggleOnCtrlTap, _, cx| {
                if std::mem::take(&mut this.ctrl_tap_armed) && this.sweep.is_none() && this.can_toggle_on_ctrl() {
                    this.toggle_multi_select_mode(cx);
                }
            }))
            .on_action(cx.listener(Self::delete_selected))
            .on_action(cx.listener(Self::on_toggle_search))
            .on_action(cx.listener(Self::on_toggle_window_pin))
            .on_action(cx.listener(Self::dismiss_popup))
            .on_action(cx.listener(|this, _: &QuickSlot1, w, cx| this.trigger_quick_slot(1, w, cx)))
            .on_action(cx.listener(|this, _: &QuickSlot2, w, cx| this.trigger_quick_slot(2, w, cx)))
            .on_action(cx.listener(|this, _: &QuickSlot3, w, cx| this.trigger_quick_slot(3, w, cx)))
            .on_action(cx.listener(|this, _: &QuickSlot4, w, cx| this.trigger_quick_slot(4, w, cx)))
            .on_action(cx.listener(|this, _: &QuickSlot5, w, cx| this.trigger_quick_slot(5, w, cx)))
            .on_action(cx.listener(|this, _: &QuickSlot6, w, cx| this.trigger_quick_slot(6, w, cx)))
            .on_action(cx.listener(|this, _: &QuickSlot7, w, cx| this.trigger_quick_slot(7, w, cx)))
            .on_action(cx.listener(|this, _: &QuickSlot8, w, cx| this.trigger_quick_slot(8, w, cx)))
            .on_action(cx.listener(|this, _: &QuickSlot9, w, cx| this.trigger_quick_slot(9, w, cx)))
            .on_key_down(cx.listener(|this, ev: &gpui::KeyDownEvent, window, cx| {
                let no_ctrl_alt = !ev.keystroke.modifiers.control
                    && !ev.keystroke.modifiers.alt
                    && !ev.keystroke.modifiers.platform;
                if this.preview_image.is_some() && no_ctrl_alt {
                    match ev.keystroke.key.as_str() {
                        "space" => {
                            this.close_image_preview(window, cx);
                            return;
                        }
                        "=" | "+" => {
                            this.zoom_preview_by_factor(1.25, None, cx);
                            return;
                        }
                        "-" => {
                            this.zoom_preview_by_factor(1.0 / 1.25, None, cx);
                            return;
                        }
                        "0" => {
                            this.reset_preview_zoom(cx);
                            return;
                        }
                        "]" => {
                            this.step_preview_window_size(true, window, cx);
                            return;
                        }
                        "[" => {
                            this.step_preview_window_size(false, window, cx);
                            return;
                        }
                        _ => {}
                    }
                }
                if ev.keystroke.key == "space"
                    && no_ctrl_alt
                    && !ev.keystroke.modifiers.shift
                    && !this.settings_open
                    && this.active_tab != ActiveTab::Accounts
                    && this.active_tab != ActiveTab::Snippets
                    && !this.search_input.read(cx).focus_handle(cx).is_focused(window)
                    && !this.custom_sep_input.read(cx).focus_handle(cx).is_focused(window)
                {
                    if let Some(item) = this.items.get(this.selected_idx).cloned() {
                        if Self::is_previewable_image(&item) {
                            this.open_image_preview(item, window, cx);
                        }
                    }
                }
            }))
            .on_mouse_move(cx.listener(|this, ev: &gpui::MouseMoveEvent, _, cx| {
                this.handle_attachment_move(ev, cx);
                this.handle_preview_mouse_move(ev, cx);
            }))
            .on_mouse_up(
                MouseButton::Left,
                cx.listener(|this, _, _, cx| {
                    this.end_preview_pan(cx);
                }),
            )
            .relative()
            .size_full()
            .flex()
            .flex_col()
            .font_family("Microsoft YaHei UI")
            .bg(theme.window_bg)
            .border_1()
            .border_color(theme.border_strong)
            .rounded(px(14.0))
            .shadow(theme.window_shadows())
            .text_color(theme.text_primary)
            .overflow_hidden()
            .child(
                div()
                    .size_full()
                    .flex()
                    .flex_col()
                    .overflow_hidden()
                    .child(self.render_top_bar(theme, cx))
                    .when(self.preview_image.is_none(), |el| {
                        el.child(self.render_spring_search_bar(window, theme, cx))
                    })
                    .when(!self.settings_open && self.preview_image.is_none(), |el| {
                        el.child(self.render_segmented_tabs(width, theme, cx))
                    })
                    .when(
                        !self.settings_open
                            && self.preview_image.is_none()
                            && self.active_tab == ActiveTab::All
                            && self.filter_open,
                        |el| el.child(self.render_feed_filter(theme, cx)),
                    )
                    .when(
                        !self.settings_open
                            && self.preview_image.is_none()
                            && self.active_tab == ActiveTab::Media
                            && !self.menu.filters.is_empty(),
                        |el| el.child(self.render_media_filters(width, theme, cx)),
                    )
                    .child(animated_body)
                    .when(self.preview_image.is_none(), |el| {
                        el.child(self.render_selection_slot(width, window, theme, cx))
                    })
                    .when_some(self.render_sequential_paste_bar(theme, cx), |el, bar| {
                        el.child(bar)
                    })
                    .with_animation(
                        ElementId::Name(format!("popup-open-{open_gen}").into()),
                        Animation::new(Duration::from_millis(100)).with_easing(ease_out_quint()),
                        |el, d| el.opacity(0.82 + 0.18 * d),
                    ),
            );

        // Anchor grips to the client boundary, outside the panel's 1 px content inset.
        div()
            .relative()
            .size_full()
            .child(panel)
            .font_family("Microsoft YaHei UI")
            .children(self.render_feedback(theme))
            .children(self.render_window_handles(theme, cx))
            .into_any_element()
    }
}

impl Focusable for ClipboardPopup {
    fn focus_handle(&self, _: &App) -> FocusHandle {
        self.focus_handle.clone()
    }
}

fn resolve_backdrop(name: &str) -> SystemBackdrop {
    match name {
        "mica" => SystemBackdrop::Mica,
        "solid" => SystemBackdrop::Auto,
        _ => SystemBackdrop::Acrylic,
    }
}

fn build_smart_pill(
    item: &ClipItem,
    theme: Theme,
) -> Option<(&'static str, String, gpui::Rgba, gpui::Rgba)> {
    if item.is_encrypted {
        return Some((
            "icons/lock.svg",
            "加密保险箱".into(),
            theme.violet_soft,
            theme.violet,
        ));
    }
    if item.meta.is_jwt {
        return Some((
            "icons/key.svg",
            "JWT 令牌 · 点更多离线解码".into(),
            theme.violet_soft,
            theme.violet,
        ));
    }
    if let Some(ref human) = item.meta.timestamp_human {
        return Some(("icons/clock.svg", human.clone(), theme.sky_soft, theme.sky));
    }
    if item.meta.is_url && item.meta.has_tracking_params {
        return Some((
            "icons/link.svg",
            "含追踪参数 · 点更多一键净化".into(),
            theme.emerald_soft,
            theme.emerald,
        ));
    }
    if item.meta.is_json {
        return Some(("icons/code.svg", "JSON".into(), theme.sky_soft, theme.sky));
    }
    if item.kind == ItemKind::RichText {
        return Some((
            "icons/code.svg",
            "HTML 富文本".into(),
            theme.amber_soft,
            theme.amber,
        ));
    }
    if item.is_sensitive {
        return Some((
            "icons/shield.svg",
            "敏感凭据 · MCP 已屏蔽".into(),
            theme.amber_soft,
            theme.amber,
        ));
    }
    None
}

fn short_app_name(app: &str) -> String {
    app.strip_suffix(".exe")
        .or_else(|| app.strip_suffix(".EXE"))
        .unwrap_or(app)
        .to_string()
}

fn compact_excerpt(s: &str, max_chars: usize) -> String {
    let cleaned = s.replace(['\r', '\n', '\t'], " ");
    let trimmed = cleaned.trim();
    let mut out = String::new();
    for (i, ch) in trimmed.chars().enumerate() {
        if i >= max_chars {
            out.push('…');
            break;
        }
        out.push(ch);
    }
    out
}

fn multiline_excerpt(s: &str, max_chars: usize, max_lines: usize) -> String {
    let mut out = String::new();
    let mut chars_used = 0usize;
    let mut lines_used = 0usize;
    let mut truncated = false;

    for raw_line in s.trim().lines() {
        let line = raw_line.trim_end();
        if lines_used >= max_lines {
            truncated = true;
            break;
        }
        if lines_used > 0 {
            out.push('\n');
        }
        for ch in line.chars() {
            if chars_used >= max_chars {
                truncated = true;
                break;
            }
            out.push(ch);
            chars_used += 1;
        }
        if truncated {
            break;
        }
        lines_used += 1;
    }

    if truncated {
        out.push('…');
    }
    out
}

fn format_bytes(b: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = 1024.0 * 1024.0;
    if b as f64 >= MB * 1024. {
        format!("{:.1} GB", b as f64 / (MB * 1024.))
    } else if b as f64 >= MB {
        format!("{:.1} MB", b as f64 / MB)
    } else if b as f64 >= KB {
        format!("{:.1} KB", b as f64 / KB)
    } else {
        format!("{b} B")
    }
}

/// Exact local copy timestamp shown on every card header (down to the second for today).
fn format_copy_timestamp(ts_ms: i64, compact: bool) -> String {
    let Some(date) = chrono::DateTime::from_timestamp_millis(ts_ms) else {
        return String::new();
    };
    let date = date.with_timezone(&Local);
    let now = Local::now();
    if date.date_naive() == now.date_naive() {
        date.format("%H:%M:%S").to_string()
    } else if date.year() == now.year() {
        if compact {
            date.format("%m-%d %H:%M").to_string()
        } else {
            date.format("%m-%d %H:%M:%S").to_string()
        }
    } else if compact {
        date.format("%y-%m-%d %H:%M").to_string()
    } else {
        date.format("%Y-%m-%d %H:%M").to_string()
    }
}

/// Concise local file modification timestamp displayed inside file cards & preview strips.
fn format_file_mtime(ts_ms: i64) -> String {
    let Some(date) = chrono::DateTime::from_timestamp_millis(ts_ms) else {
        return String::new();
    };
    let date = date.with_timezone(&Local);
    let now = Local::now();
    if date.date_naive() == now.date_naive() {
        date.format("%H:%M:%S").to_string()
    } else if date.year() == now.year() {
        date.format("%m-%d %H:%M").to_string()
    } else {
        date.format("%Y-%m-%d %H:%M").to_string()
    }
}

/// Full local timestamp (`YYYY-MM-DD HH:MM:SS`) for expanded drawers.
fn format_full_timestamp(ts_ms: i64) -> String {
    let Some(date) = chrono::DateTime::from_timestamp_millis(ts_ms) else {
        return String::new();
    };
    date.with_timezone(&Local)
        .format("%Y-%m-%d %H:%M:%S")
        .to_string()
}

#[cfg(test)]
mod starter_tests {
    use super::*;
    #[test]
    fn edited_snippets_are_visible() {
        let mut snippet = SnippetRecord {
            id: 1,
            title: "当前日期时间".into(),
            group_name: "常用模板".into(),
            template: "{{datetime}}".into(),
            hotkey_slot: Some(1),
            tags: vec![],
            use_count: 0,
            updated_at: 0,
        };
        assert!(is_starter(&snippet));
        snippet.template.push_str(" 评审");
        assert!(!is_starter(&snippet));
    }
}

fn index_image_rows(rows: &mut Vec<usize>, start: usize, images: impl Iterator<Item = bool>) {
    rows.extend(images.enumerate().filter_map(|(i, image)| image.then_some(start + i)));
}

fn image_number_badge(number: usize) -> impl IntoElement {
    div()
        .absolute()
        .top(px(7.))
        .left(px(7.))
        .rounded(px(6.))
        .px(px(7.))
        .py(px(3.))
        .bg(rgba(0x0a0d15d9))
        .border_1()
        .border_color(rgba(0xffffff36))
        .text_color(rgba(0xffffffff))
        .font_family("Consolas")
        .font_weight(gpui::FontWeight::SEMIBOLD)
        .text_size(px(12.))
        .child(format!("#{number}"))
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
