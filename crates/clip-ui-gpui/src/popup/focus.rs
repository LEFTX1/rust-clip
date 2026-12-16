//! Non-activating Win32 focus state machine for RustClip's Win+V popup.
//!
//! Keeps the popup in strict `WS_EX_NOACTIVATE` + `MA_NOACTIVATE` mode during normal
//! browsing, navigation, tab switching, multi-select, and pasting so the active app's
//! input caret and IME never lose focus — while seamlessly activating on demand when
//! the user enters RustClip's own Search, Accounts, or Settings text inputs.

use super::*;
use clip_win32::dwm::{
    activate_popup_hwnd, restore_foreground_hwnd, set_popup_activatable,
    set_popup_allow_activate_flag,
};
use clip_win32::hotkey::{PopupKeyAction, set_popup_key_capture};

/// Explicit Win32 activation mode of the RustClip popup window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PopupFocusMode {
    /// Popup is hidden (`SW_HIDE`). `WS_EX_NOACTIVATE` is armed; key capture is off.
    Hidden,
    /// Popup is visible without stealing foreground activation (`WS_EX_NOACTIVATE` +
    /// `MA_NOACTIVATE` + `SW_SHOWNOACTIVATE`). The target window keeps its caret & IME.
    NonActivating,
    /// Popup temporarily removed `WS_EX_NOACTIVATE` and acquired Win32 foreground focus
    /// so full Chinese IME works natively inside Search, Accounts, Settings, or LongPage.
    TextInput,
}

/// Why the popup is being hidden, controlling whether Win32 foreground should be
/// explicitly returned to `prev_window` when exiting `TextInput` mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum HideReason {
    /// Dismissed via `Win+V`, `Esc`, close button, or after triggering a paste.
    /// If the popup had acquired Win32 foreground (`TextInput` mode), restore `prev_window`.
    ReturnToTarget,
    /// Dismissed because the user clicked outside or Alt+Tabbed to another app.
    /// Never yank focus away from the newly clicked external window!
    ExternalDismiss,
}

/// Pure UI-state snapshot used to derive the desired Win32 activation mode and hooks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(super) struct PopupFocusSnapshot {
    pub visible: bool,
    pub window_pinned: bool,
    pub dialog_open: bool,
    pub preview_locked: bool,
    pub long_page_open: bool,
    pub search_open: bool,
    pub settings_open: bool,
    pub security_open: bool,
    pub image_preview_open: bool,
    pub accounts_tab: bool,
    pub accounts_needs_unlock: bool,
    pub accounts_text_page: bool,
    pub custom_sep_open: bool,
}

impl PopupFocusSnapshot {
    /// Whether the popup currently hosts an active RustClip text input (requiring full
    /// Win32 foreground activation for native Chinese IME) or the long-image crop page.
    pub(super) fn needs_activation(&self) -> bool {
        if !self.visible || self.dialog_open {
            return false;
        }
        if self.long_page_open {
            return true;
        }
        let search_visible = self.search_open && !self.settings_open && !self.image_preview_open;
        let security_visible = self.settings_open && self.security_open;
        let accounts_input_visible =
            self.accounts_tab && (self.accounts_needs_unlock || self.accounts_text_page);
        search_visible || security_visible || accounts_input_visible || self.custom_sep_open
    }

    pub(super) fn desired_mode(&self) -> PopupFocusMode {
        if !self.visible {
            PopupFocusMode::Hidden
        } else if self.needs_activation() {
            PopupFocusMode::TextInput
        } else {
            PopupFocusMode::NonActivating
        }
    }

    /// Low-level popup navigation key forwarding is armed ONLY when the popup is visible,
    /// non-activated, unpinned, not hosting a native OS dialog, and not preview-locked.
    /// Disarming while pinned lets the user keep typing in the target editor unobstructed.
    pub(super) fn should_capture_popup_keys(&self) -> bool {
        self.visible
            && !self.needs_activation()
            && !self.window_pinned
            && !self.dialog_open
            && !self.preview_locked
    }

    /// Outside-click light-dismiss works reliably in BOTH `NonActivating` and `TextInput`
    /// modes whenever the popup is visible and unpinned.
    pub(super) fn should_watch_outside_click(&self) -> bool {
        self.visible
            && !self.window_pinned
            && !self.dialog_open
            && !self.long_page_open
            && !self.preview_locked
    }
}

/// Pure side-effect commands emitted by `PopupFocusMachine` transitions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct FocusEffects {
    /// If `Some(b)`, update Win32 `WS_EX_NOACTIVATE` + `WM_MOUSEACTIVATE` policy.
    pub set_activatable: Option<bool>,
    /// Bring the popup HWND to Win32 foreground (entering `TextInput` mode).
    pub activate_popup: bool,
    /// Return Win32 foreground focus to the saved target window (leaving `TextInput`).
    pub restore_target_foreground: bool,
    /// Whether to arm `WH_KEYBOARD_LL` popup navigation key forwarding.
    pub popup_key_capture: bool,
    /// Whether to arm `WH_MOUSE_LL` outside-click dismissal.
    pub outside_click_watch: bool,
    /// Move GPUI internal focus off any closed text input back to root `focus_handle`.
    pub reset_gpui_focus_to_root: bool,
    /// Refresh `prev_window` from current external foreground before stealing activation.
    pub snapshot_external_target: bool,
}

/// Deterministic focus mode state machine with monotonic transition epochs.
#[derive(Debug, Clone)]
pub(super) struct PopupFocusMachine {
    mode: PopupFocusMode,
    epoch: u64,
}

impl PopupFocusMachine {
    pub(super) fn new(start_visible: bool) -> Self {
        Self {
            mode: if start_visible {
                PopupFocusMode::NonActivating
            } else {
                PopupFocusMode::Hidden
            },
            epoch: 1,
        }
    }

    #[cfg(test)]
    pub(super) fn mode(&self) -> PopupFocusMode {
        self.mode
    }

    pub(super) fn epoch(&self) -> u64 {
        self.epoch
    }

    pub(super) fn is_activated(&self) -> bool {
        self.mode == PopupFocusMode::TextInput
    }

    /// Transition to match `snapshot`, returning exact Win32/GPUI side effects.
    pub(super) fn reconcile(&mut self, snapshot: PopupFocusSnapshot) -> FocusEffects {
        let prev = self.mode;
        let next = snapshot.desired_mode();
        let popup_key_capture = snapshot.should_capture_popup_keys();
        let outside_click_watch = snapshot.should_watch_outside_click();

        if prev == next {
            return FocusEffects {
                set_activatable: None,
                activate_popup: false,
                restore_target_foreground: false,
                popup_key_capture,
                outside_click_watch,
                reset_gpui_focus_to_root: false,
                snapshot_external_target: false,
            };
        }

        self.mode = next;
        self.epoch = self.epoch.wrapping_add(1);

        match (prev, next) {
            (PopupFocusMode::Hidden, PopupFocusMode::NonActivating) => FocusEffects {
                set_activatable: Some(false),
                activate_popup: false,
                restore_target_foreground: false,
                popup_key_capture,
                outside_click_watch,
                reset_gpui_focus_to_root: false,
                snapshot_external_target: false,
            },
            (PopupFocusMode::Hidden, PopupFocusMode::TextInput)
            | (PopupFocusMode::NonActivating, PopupFocusMode::TextInput) => FocusEffects {
                set_activatable: Some(true),
                activate_popup: true,
                restore_target_foreground: false,
                popup_key_capture: false,
                outside_click_watch,
                reset_gpui_focus_to_root: false,
                snapshot_external_target: true,
            },
            (PopupFocusMode::TextInput, PopupFocusMode::NonActivating) => FocusEffects {
                set_activatable: Some(false),
                activate_popup: false,
                restore_target_foreground: true,
                popup_key_capture,
                outside_click_watch,
                reset_gpui_focus_to_root: true,
                snapshot_external_target: false,
            },
            (PopupFocusMode::NonActivating, PopupFocusMode::Hidden) => FocusEffects {
                set_activatable: Some(false),
                activate_popup: false,
                restore_target_foreground: false,
                popup_key_capture: false,
                outside_click_watch: false,
                reset_gpui_focus_to_root: false,
                snapshot_external_target: false,
            },
            (PopupFocusMode::TextInput, PopupFocusMode::Hidden) => FocusEffects {
                set_activatable: Some(false),
                activate_popup: false,
                restore_target_foreground: true,
                popup_key_capture: false,
                outside_click_watch: false,
                reset_gpui_focus_to_root: true,
                snapshot_external_target: false,
            },
            _ => unreachable!(),
        }
    }

    /// Explicit hide transition respecting `HideReason`.
    pub(super) fn on_hide(&mut self, reason: HideReason) -> FocusEffects {
        let was_activated = self.mode == PopupFocusMode::TextInput;
        if self.mode != PopupFocusMode::Hidden {
            self.mode = PopupFocusMode::Hidden;
            self.epoch = self.epoch.wrapping_add(1);
        }
        FocusEffects {
            set_activatable: Some(false),
            activate_popup: false,
            restore_target_foreground: was_activated && reason == HideReason::ReturnToTarget,
            popup_key_capture: false,
            outside_click_watch: false,
            reset_gpui_focus_to_root: was_activated,
            snapshot_external_target: false,
        }
    }

    /// Decide whether a GPUI `WA_INACTIVE` deactivation event should hide the popup.
    ///
    /// In `NonActivating` mode the popup is intentionally inactive, so deactivation
    /// notifications (including the async `WA_INACTIVE` emitted right after exiting
    /// `TextInput` mode) MUST NOT dismiss the popup — `WH_MOUSE_LL` handles outside clicks.
    pub(super) fn should_dismiss_on_blur(
        &self,
        snapshot: PopupFocusSnapshot,
        blur_suppressed: bool,
    ) -> bool {
        self.mode == PopupFocusMode::TextInput
            && snapshot.visible
            && !snapshot.window_pinned
            && !snapshot.long_page_open
            && !snapshot.dialog_open
            && !snapshot.preview_locked
            && !blur_suppressed
    }
}

impl ClipboardPopup {
    pub(super) fn focus_snapshot(&self) -> PopupFocusSnapshot {
        PopupFocusSnapshot {
            visible: self.visible,
            window_pinned: self.window_pinned,
            dialog_open: self.dialog_open,
            preview_locked: self.preview_locked,
            long_page_open: self.long_page.is_some(),
            search_open: self.search_open,
            settings_open: self.settings_open,
            security_open: self.security_open,
            image_preview_open: self.preview_image.is_some(),
            accounts_tab: self.active_tab == ActiveTab::Accounts,
            accounts_needs_unlock: self.accounts.needs_unlock,
            accounts_text_page: matches!(
                self.accounts.page,
                AccountsPage::Edit { .. } | AccountsPage::PasteImport { .. }
            ),
            custom_sep_open: self.selection_bar_visible()
                && self.merge_panel_open
                && self.merge_sep == MergeSeparator::Custom,
        }
    }

    /// Resolve the live external paste target window.
    ///
    /// Because RustClip runs in `WS_EX_NOACTIVATE` mode, `capture_foreground_window()`
    /// directly returns the currently active external app (even if the user switched
    /// windows while the popup was pinned!). When RustClip temporarily owns foreground
    /// (`TextInput` mode), falls back to the saved `prev_window` snapshot.
    pub(super) fn resolve_paste_target(&self) -> Option<WindowSnapshot> {
        if let Some(fg) = capture_foreground_window() {
            if fg.pid != 0 && fg.pid != std::process::id() && Some(fg.hwnd_raw) != self.hwnd_raw {
                return Some(fg);
            }
        }
        self.prev_window
            .clone()
            .or_else(|| self.engine.last_external_target())
    }

    /// Reconcile Win32 non-activating / text-input focus state with current UI state.
    ///
    /// Safe to invoke from `render()` and event handlers: lock-free hook atomics update
    /// synchronously, while Win32 `SetWindowLongPtrW` / `SetForegroundWindow` transitions
    /// run deferred on the main UI thread so GPUI's `RefCell` borrows are never re-entered.
    pub(super) fn reconcile_focus_mode(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let snap = self.focus_snapshot();
        let effects = self.focus.reconcile(snap);

        set_popup_key_capture(effects.popup_key_capture);
        if let Some(act) = effects.set_activatable {
            if let Some(hwnd) = self.hwnd_raw {
                set_popup_allow_activate_flag(hwnd, act);
            }
        }

        if effects.snapshot_external_target {
            if let Some(fg) = capture_foreground_window() {
                if fg.pid != 0 && fg.pid != std::process::id() && Some(fg.hwnd_raw) != self.hwnd_raw
                {
                    self.prev_window = Some(fg.clone());
                    self.engine.set_last_external_target(Some(fg));
                }
            }
        }

        if effects.activate_popup || effects.restore_target_foreground {
            self.suppress_blur_until = Some(Instant::now() + Duration::from_millis(260));
        }

        if effects.set_activatable.is_none()
            && !effects.activate_popup
            && !effects.restore_target_foreground
            && !effects.reset_gpui_focus_to_root
        {
            return;
        }

        let hwnd = self.hwnd_raw;
        let epoch = self.focus.epoch();
        let target = effects
            .restore_target_foreground
            .then(|| {
                self.prev_window
                    .clone()
                    .or_else(|| self.engine.last_external_target())
            })
            .flatten();

        cx.spawn_in(window, async move |this, cx| {
            let still_current = this
                .update_in(cx, |view, window, cx| {
                    if view.focus.epoch() != epoch {
                        return false;
                    }
                    if effects.reset_gpui_focus_to_root {
                        window.focus(&view.focus_handle, cx);
                    }
                    true
                })
                .ok()
                == Some(true);
            if !still_current {
                return;
            }
            if let Some(hwnd) = hwnd {
                if let Some(act) = effects.set_activatable {
                    let _ = set_popup_activatable(hwnd, act);
                }
                if effects.activate_popup {
                    let _ = activate_popup_hwnd(hwnd);
                    let _ = this.update_in(cx, |_, window, _| {
                        window.refresh();
                    });
                } else if effects.restore_target_foreground {
                    if let Some(win) = target {
                        let _ = restore_foreground_hwnd(win.hwnd_raw, win.pid, Some(hwnd));
                    }
                }
            }
        })
        .detach();
    }

    /// Synchronously ensure `prev_window` owns foreground when pasting while pinned and
    /// currently in `TextInput` mode; when unpinned, hides the popup cleanly first.
    pub(super) fn prepare_window_for_paste(
        &mut self,
        target: Option<&WindowSnapshot>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if !self.window_pinned {
            self.hide_popup_with_reason(HideReason::ReturnToTarget, window, cx);
        } else {
            self.suppress_blur_until = Some(Instant::now() + Duration::from_millis(600));
            if self.focus.is_activated() {
                if let (Some(hwnd), Some(win)) = (self.hwnd_raw, target) {
                    let _ = restore_foreground_hwnd(win.hwnd_raw, win.pid, Some(hwnd));
                }
            }
        }
    }

    /// Handle GPUI's `observe_window_activation` callback without falsely closing a
    /// non-activating popup.
    pub(super) fn handle_window_activation_change(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.ctrl_tap_armed = false;
        if !window.is_window_active() {
            self.finish_window_drag(cx);
            self.end_sweep(cx);
            let snap = self.focus_snapshot();
            let blur_suppressed = self
                .suppress_blur_until
                .is_some_and(|until| Instant::now() < until);
            if self.focus.should_dismiss_on_blur(snap, blur_suppressed) {
                self.hide_popup_with_reason(HideReason::ExternalDismiss, window, cx);
            }
        }
    }

    /// Dispatch a navigation or command key forwarded by `WH_KEYBOARD_LL` while the popup
    /// is visible in `WS_EX_NOACTIVATE` mode (zero foreground activation required!).
    pub(super) fn handle_popup_key_action(
        &mut self,
        action: PopupKeyAction,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if !self.visible || self.focus.is_activated() || self.dialog_open || self.preview_locked {
            return;
        }
        match action {
            PopupKeyAction::SelectNext => {
                if !self.settings_open {
                    self.select_next(&SelectNext, window, cx);
                }
            }
            PopupKeyAction::SelectPrev => {
                if !self.settings_open {
                    self.select_prev(&SelectPrev, window, cx);
                }
            }
            PopupKeyAction::PasteSelected => {
                if !self.settings_open {
                    self.paste_selected(&PasteSelected, window, cx);
                }
            }
            PopupKeyAction::PasteSelectedPlain => {
                if !self.settings_open {
                    self.paste_selected_plain(&PasteSelectedPlain, window, cx);
                }
            }
            PopupKeyAction::DismissPopup => {
                self.dismiss_popup(&DismissPopup, window, cx);
            }
            PopupKeyAction::CtrlTap => {
                if self.sweep.is_none() && self.can_toggle_on_ctrl() {
                    self.toggle_multi_select_mode(cx);
                }
            }
            PopupKeyAction::ToggleMultiSelect => {
                if !self.settings_open {
                    self.toggle_multi_select_mode(cx);
                }
            }
            PopupKeyAction::ToggleSearch => {
                self.toggle_search_bar(window, cx);
            }
            PopupKeyAction::TogglePinSelected => {
                if !self.settings_open {
                    self.toggle_pin_selected(&TogglePinSelected, window, cx);
                }
            }
            PopupKeyAction::CopySelectedOnly => {
                if !self.settings_open {
                    self.copy_selected_only(&CopySelectedOnly, window, cx);
                }
            }
            PopupKeyAction::ToggleWindowPin => {
                self.set_window_pinned(!self.window_pinned, cx);
            }
            PopupKeyAction::SaveSelected => {
                if let Some(ref prev) = self.preview_image {
                    self.save_images_as(vec![prev.item.id], cx);
                } else if self.multi_select
                    && !self.settings_open
                    && !matches!(self.active_tab, ActiveTab::Accounts | ActiveTab::Snippets)
                    && self.selection_summary().supports_image_batch()
                {
                    self.save_images_as(self.selected_order.clone(), cx);
                } else if !self.settings_open
                    && !matches!(self.active_tab, ActiveTab::Accounts | ActiveTab::Snippets)
                {
                    if let Some(item) = self.items.get(self.selected_idx).cloned() {
                        if Self::is_previewable_image(&item) {
                            self.save_images_as(vec![item.id], cx);
                        }
                    }
                }
            }
            PopupKeyAction::DeleteSelected => {
                if !self.settings_open
                    && self.preview_image.is_none()
                    && !matches!(self.active_tab, ActiveTab::Accounts | ActiveTab::Snippets)
                {
                    self.delete_selected(&DeleteSelected, window, cx);
                }
            }
            PopupKeyAction::SpacePreview => {
                if self.preview_image.is_some() {
                    self.close_image_preview(window, cx);
                } else if !self.settings_open
                    && !matches!(self.active_tab, ActiveTab::Accounts | ActiveTab::Snippets)
                {
                    if let Some(item) = self.items.get(self.selected_idx).cloned() {
                        if Self::is_previewable_image(&item) {
                            self.open_image_preview(item, window, cx);
                        }
                    }
                }
            }
            PopupKeyAction::QuickSlot(slot) => {
                if !self.settings_open
                    && self.preview_image.is_none()
                    && self.active_tab != ActiveTab::Accounts
                {
                    self.trigger_quick_slot(slot, window, cx);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn visible_default() -> PopupFocusSnapshot {
        PopupFocusSnapshot {
            visible: true,
            ..Default::default()
        }
    }

    #[test]
    fn opening_win_v_stays_strictly_non_activating_and_arms_hooks() {
        let mut sm = PopupFocusMachine::new(false);
        assert_eq!(sm.mode(), PopupFocusMode::Hidden);

        let eff = sm.reconcile(visible_default());
        assert_eq!(sm.mode(), PopupFocusMode::NonActivating);
        assert_eq!(eff.set_activatable, Some(false));
        assert!(!eff.activate_popup);
        assert!(!eff.restore_target_foreground);
        assert!(eff.popup_key_capture);
        assert!(eff.outside_click_watch);
    }

    #[test]
    fn entering_and_leaving_search_switches_ime_activation_and_restores_target() {
        let mut sm = PopupFocusMachine::new(false);
        sm.reconcile(visible_default());

        // Press Ctrl+F -> activate popup for Chinese IME and disarm LL key capture.
        let search_snap = PopupFocusSnapshot {
            search_open: true,
            ..visible_default()
        };
        let enter = sm.reconcile(search_snap);
        assert_eq!(sm.mode(), PopupFocusMode::TextInput);
        assert_eq!(enter.set_activatable, Some(true));
        assert!(enter.activate_popup);
        assert!(!enter.restore_target_foreground);
        assert!(!enter.popup_key_capture);
        assert!(enter.outside_click_watch);
        assert!(enter.snapshot_external_target);

        // Press Esc to close search -> immediately restore WS_EX_NOACTIVATE + target focus!
        let leave = sm.reconcile(visible_default());
        assert_eq!(sm.mode(), PopupFocusMode::NonActivating);
        assert_eq!(leave.set_activatable, Some(false));
        assert!(!leave.activate_popup);
        assert!(leave.restore_target_foreground);
        assert!(leave.popup_key_capture);
        assert!(leave.outside_click_watch);
        assert!(leave.reset_gpui_focus_to_root);
    }

    #[test]
    fn accounts_edit_import_unlock_security_and_custom_sep_all_activate_on_demand() {
        let cases = [
            PopupFocusSnapshot {
                accounts_tab: true,
                accounts_needs_unlock: true,
                ..visible_default()
            },
            PopupFocusSnapshot {
                accounts_tab: true,
                accounts_text_page: true,
                ..visible_default()
            },
            PopupFocusSnapshot {
                settings_open: true,
                security_open: true,
                ..visible_default()
            },
            PopupFocusSnapshot {
                custom_sep_open: true,
                ..visible_default()
            },
        ];

        for snap in cases {
            let mut sm = PopupFocusMachine::new(false);
            sm.reconcile(visible_default());
            let eff = sm.reconcile(snap);
            assert_eq!(sm.mode(), PopupFocusMode::TextInput);
            assert!(eff.activate_popup);
            assert!(!eff.popup_key_capture);
        }

        // Browsing Accounts List (DPAPI auto-unlocked) stays non-activating!
        let mut sm = PopupFocusMachine::new(false);
        sm.reconcile(visible_default());
        let list_snap = PopupFocusSnapshot {
            accounts_tab: true,
            ..visible_default()
        };
        let eff = sm.reconcile(list_snap);
        assert_eq!(sm.mode(), PopupFocusMode::NonActivating);
        assert!(!eff.activate_popup);
        assert!(eff.popup_key_capture);
    }

    #[test]
    fn pinning_disarms_global_key_capture_and_outside_click_without_stealing_focus() {
        let mut sm = PopupFocusMachine::new(false);
        sm.reconcile(visible_default());

        let pinned = PopupFocusSnapshot {
            window_pinned: true,
            ..visible_default()
        };
        let eff = sm.reconcile(pinned);
        assert_eq!(sm.mode(), PopupFocusMode::NonActivating);
        assert!(!eff.activate_popup);
        assert!(!eff.popup_key_capture);
        assert!(!eff.outside_click_watch);
    }

    #[test]
    fn hide_reason_controls_target_foreground_restoration() {
        // Non-activating paste/hide -> target never lost focus, so no restore needed.
        let mut sm = PopupFocusMachine::new(false);
        sm.reconcile(visible_default());
        let hide_non_act = sm.on_hide(HideReason::ReturnToTarget);
        assert_eq!(sm.mode(), PopupFocusMode::Hidden);
        assert!(!hide_non_act.restore_target_foreground);
        assert!(!hide_non_act.popup_key_capture);
        assert!(!hide_non_act.outside_click_watch);

        // Text-input paste/Esc hide -> MUST restore foreground to target.
        sm.reconcile(visible_default());
        sm.reconcile(PopupFocusSnapshot {
            search_open: true,
            ..visible_default()
        });
        let hide_return = sm.on_hide(HideReason::ReturnToTarget);
        assert!(hide_return.restore_target_foreground);
        assert_eq!(hide_return.set_activatable, Some(false));

        // Text-input outside-click / Alt+Tab hide -> NEVER yank focus back from clicked app!
        sm.reconcile(visible_default());
        sm.reconcile(PopupFocusSnapshot {
            search_open: true,
            ..visible_default()
        });
        let hide_ext = sm.on_hide(HideReason::ExternalDismiss);
        assert!(!hide_ext.restore_target_foreground);
        assert_eq!(hide_ext.set_activatable, Some(false));
    }

    #[test]
    fn blur_never_dismisses_non_activating_or_preview_locked_popup() {
        let mut sm = PopupFocusMachine::new(false);
        let non_act = visible_default();
        sm.reconcile(non_act);
        assert!(!sm.should_dismiss_on_blur(non_act, false));

        // In TextInput mode, genuine blur dismisses when unpinned and unsuppressed.
        let search = PopupFocusSnapshot {
            search_open: true,
            ..visible_default()
        };
        sm.reconcile(search);
        assert!(sm.should_dismiss_on_blur(search, false));
        assert!(!sm.should_dismiss_on_blur(search, true));
        assert!(!sm.should_dismiss_on_blur(
            PopupFocusSnapshot {
                window_pinned: true,
                ..search
            },
            false
        ));
        assert!(!sm.should_dismiss_on_blur(
            PopupFocusSnapshot {
                preview_locked: true,
                ..search
            },
            false
        ));
    }
}
