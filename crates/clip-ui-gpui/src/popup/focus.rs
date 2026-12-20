//! Non-activating Win32 focus state machine for RustClip's Win+V popup.
use super::*;
use clip_win32::dwm::{activate_popup_hwnd, restore_foreground_hwnd, set_popup_activatable, set_popup_allow_activate_flag};
use clip_win32::hotkey::{PopupKeyAction, set_popup_key_capture};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PopupFocusMode { Hidden, NonActivating, TextInput }

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum HideReason { ReturnToTarget, ExternalDismiss }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(super) struct PopupFocusSnapshot {
    pub visible: bool, pub window_pinned: bool, pub dialog_open: bool, pub preview_locked: bool,
    pub long_page_open: bool, pub search_open: bool, pub settings_open: bool, pub security_open: bool,
    pub image_preview_open: bool, pub accounts_tab: bool, pub accounts_needs_unlock: bool,
    pub accounts_text_page: bool, pub custom_sep_open: bool,
}

impl PopupFocusSnapshot {
    pub(super) fn needs_activation(&self) -> bool {
        if !self.visible || self.dialog_open { return false; }
        if self.long_page_open { return true; }
        (self.search_open && !self.settings_open && !self.image_preview_open)
            || (self.settings_open && self.security_open)
            || (self.accounts_tab && (self.accounts_needs_unlock || self.accounts_text_page))
            || self.custom_sep_open
    }
    pub(super) fn desired_mode(&self) -> PopupFocusMode {
        if !self.visible { PopupFocusMode::Hidden }
        else if self.needs_activation() { PopupFocusMode::TextInput }
        else { PopupFocusMode::NonActivating }
    }
    pub(super) fn should_capture_popup_keys(&self) -> bool {
        self.visible && !self.needs_activation() && !self.window_pinned && !self.dialog_open && !self.preview_locked
    }
    pub(super) fn should_watch_outside_click(&self) -> bool {
        self.visible && !self.window_pinned && !self.dialog_open && !self.long_page_open && !self.preview_locked
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct FocusEffects {
    pub set_activatable: Option<bool>, pub activate_popup: bool, pub restore_target_foreground: bool,
    pub popup_key_capture: bool, pub outside_click_watch: bool, pub reset_gpui_focus_to_root: bool,
    pub snapshot_external_target: bool,
}

#[derive(Debug, Clone)]
pub(super) struct PopupFocusMachine { mode: PopupFocusMode, epoch: u64 }

impl PopupFocusMachine {
    pub(super) fn new(start_visible: bool) -> Self {
        Self { mode: if start_visible { PopupFocusMode::NonActivating } else { PopupFocusMode::Hidden }, epoch: 1 }
    }
    #[cfg(test)] pub(super) fn mode(&self) -> PopupFocusMode { self.mode }
    pub(super) fn epoch(&self) -> u64 { self.epoch }
    pub(super) fn is_activated(&self) -> bool { self.mode == PopupFocusMode::TextInput }

    pub(super) fn reconcile(&mut self, snapshot: PopupFocusSnapshot) -> FocusEffects {
        let (prev, next) = (self.mode, snapshot.desired_mode());
        let (popup_key_capture, outside_click_watch) = (snapshot.should_capture_popup_keys(), snapshot.should_watch_outside_click());
        if prev == next {
            return FocusEffects {
                set_activatable: None, activate_popup: false, restore_target_foreground: false,
                popup_key_capture, outside_click_watch, reset_gpui_focus_to_root: false, snapshot_external_target: false,
            };
        }
        self.mode = next;
        self.epoch = self.epoch.wrapping_add(1);
        match (prev, next) {
            (PopupFocusMode::Hidden, PopupFocusMode::NonActivating) => FocusEffects {
                set_activatable: Some(false), activate_popup: false, restore_target_foreground: false,
                popup_key_capture, outside_click_watch, reset_gpui_focus_to_root: false, snapshot_external_target: false,
            },
            (PopupFocusMode::Hidden, PopupFocusMode::TextInput)
            | (PopupFocusMode::NonActivating, PopupFocusMode::TextInput) => FocusEffects {
                set_activatable: Some(true), activate_popup: true, restore_target_foreground: false,
                popup_key_capture: false, outside_click_watch, reset_gpui_focus_to_root: false, snapshot_external_target: true,
            },
            (PopupFocusMode::TextInput, PopupFocusMode::NonActivating) => FocusEffects {
                set_activatable: Some(false), activate_popup: false, restore_target_foreground: true,
                popup_key_capture, outside_click_watch, reset_gpui_focus_to_root: true, snapshot_external_target: false,
            },
            (PopupFocusMode::NonActivating, PopupFocusMode::Hidden) => FocusEffects {
                set_activatable: Some(false), activate_popup: false, restore_target_foreground: false,
                popup_key_capture: false, outside_click_watch: false, reset_gpui_focus_to_root: false, snapshot_external_target: false,
            },
            (PopupFocusMode::TextInput, PopupFocusMode::Hidden) => FocusEffects {
                set_activatable: Some(false), activate_popup: false, restore_target_foreground: true,
                popup_key_capture: false, outside_click_watch: false, reset_gpui_focus_to_root: true, snapshot_external_target: false,
            },
            _ => unreachable!(),
        }
    }

    pub(super) fn on_hide(&mut self, reason: HideReason) -> FocusEffects {
        let was_activated = self.mode == PopupFocusMode::TextInput;
        if self.mode != PopupFocusMode::Hidden { self.mode = PopupFocusMode::Hidden; self.epoch = self.epoch.wrapping_add(1); }
        FocusEffects {
            set_activatable: Some(false), activate_popup: false,
            restore_target_foreground: was_activated && reason == HideReason::ReturnToTarget,
            popup_key_capture: false, outside_click_watch: false, reset_gpui_focus_to_root: was_activated,
            snapshot_external_target: false,
        }
    }

    pub(super) fn should_dismiss_on_blur(&self, snapshot: PopupFocusSnapshot, blur_suppressed: bool) -> bool {
        self.mode == PopupFocusMode::TextInput && snapshot.visible && !snapshot.window_pinned
            && !snapshot.long_page_open && !snapshot.dialog_open && !snapshot.preview_locked && !blur_suppressed
    }
}

impl ClipboardPopup {
    pub(super) fn focus_snapshot(&self) -> PopupFocusSnapshot {
        PopupFocusSnapshot {
            visible: self.visible, window_pinned: self.window_pinned, dialog_open: self.dialog_open,
            preview_locked: self.preview_locked, long_page_open: self.long_page.is_some(),
            search_open: self.search_open, settings_open: self.settings_open, security_open: self.security_open,
            image_preview_open: self.preview_image.is_some(), accounts_tab: self.active_tab == ActiveTab::Accounts,
            accounts_needs_unlock: self.accounts.needs_unlock,
            accounts_text_page: matches!(self.accounts.page, AccountsPage::Edit { .. } | AccountsPage::PasteImport { .. }),
            custom_sep_open: self.selection_bar_visible() && self.merge_panel_open && self.merge_sep == MergeSeparator::Custom,
        }
    }

    pub(super) fn resolve_paste_target(&self) -> Option<WindowSnapshot> {
        if let Some(fg) = capture_foreground_window()
            && fg.pid != 0 && fg.pid != std::process::id() && Some(fg.hwnd_raw) != self.hwnd_raw
        {
            return Some(fg);
        }
        self.prev_window.clone().or_else(|| self.engine.last_external_target())
    }

    pub(super) fn reconcile_focus_mode(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let effects = self.focus.reconcile(self.focus_snapshot());
        set_popup_key_capture(effects.popup_key_capture);
        if let (Some(act), Some(hwnd)) = (effects.set_activatable, self.hwnd_raw) { set_popup_allow_activate_flag(hwnd, act); }
        if effects.snapshot_external_target
            && let Some(fg) = capture_foreground_window()
            && fg.pid != 0 && fg.pid != std::process::id() && Some(fg.hwnd_raw) != self.hwnd_raw
        {
            self.prev_window = Some(fg.clone());
            self.engine.set_last_external_target(Some(fg));
        }
        if effects.activate_popup || effects.restore_target_foreground {
            self.suppress_blur_until = Some(Instant::now() + Duration::from_millis(260));
        }
        if effects.set_activatable.is_none() && !effects.activate_popup
            && !effects.restore_target_foreground && !effects.reset_gpui_focus_to_root
        {
            return;
        }
        let (hwnd, epoch) = (self.hwnd_raw, self.focus.epoch());
        let target = effects.restore_target_foreground
            .then(|| self.prev_window.clone().or_else(|| self.engine.last_external_target())).flatten();
        cx.spawn_in(window, async move |this, cx| {
            let current = this.update_in(cx, |v, w, cx| {
                if v.focus.epoch() != epoch { return false; }
                if effects.reset_gpui_focus_to_root { w.focus(&v.focus_handle, cx); }
                true
            }).ok() == Some(true);
            if !current { return; }
            if let Some(hwnd) = hwnd {
                if let Some(act) = effects.set_activatable { let _ = set_popup_activatable(hwnd, act); }
                if effects.activate_popup {
                    let _ = activate_popup_hwnd(hwnd);
                    let _ = this.update_in(cx, |_, w, _| w.refresh());
                } else if effects.restore_target_foreground && let Some(win) = target {
                    let _ = restore_foreground_hwnd(win.hwnd_raw, win.pid, Some(hwnd));
                }
            }
        }).detach();
    }

    pub(super) fn prepare_window_for_paste(&mut self, target: Option<&WindowSnapshot>, window: &mut Window, cx: &mut Context<Self>) {
        if !self.window_pinned { self.hide_popup_with_reason(HideReason::ReturnToTarget, window, cx); }
        else {
            self.suppress_blur_until = Some(Instant::now() + Duration::from_millis(600));
            if self.focus.is_activated() && let (Some(hwnd), Some(win)) = (self.hwnd_raw, target) {
                let _ = restore_foreground_hwnd(win.hwnd_raw, win.pid, Some(hwnd));
            }
        }
    }

    pub(super) fn handle_window_activation_change(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.ctrl_tap_armed = false;
        if !window.is_window_active() {
            self.finish_window_drag(cx);
            self.end_sweep(cx);
            let snap = self.focus_snapshot();
            let suppressed = self.suppress_blur_until.is_some_and(|u| Instant::now() < u);
            if self.focus.should_dismiss_on_blur(snap, suppressed) {
                self.hide_popup_with_reason(HideReason::ExternalDismiss, window, cx);
            }
        }
    }

    pub(super) fn handle_popup_key_action(&mut self, action: PopupKeyAction, window: &mut Window, cx: &mut Context<Self>) {
        if !self.visible || self.focus.is_activated() || self.dialog_open || self.preview_locked { return; }
        let on_feed = !self.settings_open && !matches!(self.active_tab, ActiveTab::Accounts | ActiveTab::Snippets);
        match action {
            PopupKeyAction::SelectNext if !self.settings_open => self.select_next(&SelectNext, window, cx),
            PopupKeyAction::SelectPrev if !self.settings_open => self.select_prev(&SelectPrev, window, cx),
            PopupKeyAction::PasteSelected if !self.settings_open => self.paste_selected(&PasteSelected, window, cx),
            PopupKeyAction::PasteSelectedPlain if !self.settings_open => self.paste_selected_plain(&PasteSelectedPlain, window, cx),
            PopupKeyAction::DismissPopup => self.dismiss_popup(&DismissPopup, window, cx),
            PopupKeyAction::CtrlTap if self.sweep.is_none() && self.can_toggle_on_ctrl() => self.toggle_multi_select_mode(window, cx),
            PopupKeyAction::ToggleMultiSelect if !self.settings_open => self.toggle_multi_select_mode(window, cx),
            PopupKeyAction::ToggleSearch => self.toggle_search_bar(window, cx),
            PopupKeyAction::TogglePinSelected if !self.settings_open => self.toggle_pin_selected(&TogglePinSelected, window, cx),
            PopupKeyAction::CopySelectedOnly if !self.settings_open => self.copy_selected_only(&CopySelectedOnly, window, cx),
            PopupKeyAction::ToggleWindowPin => self.set_window_pinned(!self.window_pinned, cx),
            PopupKeyAction::SaveSelected => {
                if let Some(ref prev) = self.preview_image { self.save_images_as(vec![prev.item.id], cx); }
                else if self.multi_select && on_feed && self.selection_summary().supports_image_batch() { self.save_images_as(self.selected_order.clone(), cx); }
                else if on_feed && let Some(item) = self.items.get(self.selected_idx).cloned() && Self::is_previewable_image(&item) { self.save_images_as(vec![item.id], cx); }
            }
            PopupKeyAction::DeleteSelected if on_feed && self.preview_image.is_none() => self.delete_selected(&DeleteSelected, window, cx),
            PopupKeyAction::SpacePreview => {
                if self.preview_image.is_some() { self.close_image_preview(window, cx); }
                else if on_feed && let Some(item) = self.items.get(self.selected_idx).cloned() && Self::is_previewable_image(&item) { self.open_image_preview(item, window, cx); }
            }
            PopupKeyAction::QuickSlot(slot) if !self.settings_open && self.preview_image.is_none() && self.active_tab != ActiveTab::Accounts => self.trigger_quick_slot(slot, window, cx),
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn visible_default() -> PopupFocusSnapshot { PopupFocusSnapshot { visible: true, ..Default::default() } }

    #[test]
    fn opening_win_v_stays_strictly_non_activating_and_arms_hooks() {
        let mut sm = PopupFocusMachine::new(false);
        assert_eq!(sm.mode(), PopupFocusMode::Hidden);
        let eff = sm.reconcile(visible_default());
        assert_eq!(sm.mode(), PopupFocusMode::NonActivating);
        assert_eq!(eff.set_activatable, Some(false));
        assert!(!eff.activate_popup && !eff.restore_target_foreground && eff.popup_key_capture && eff.outside_click_watch);
    }

    #[test]
    fn entering_and_leaving_search_switches_ime_activation_and_restores_target() {
        let mut sm = PopupFocusMachine::new(false);
        sm.reconcile(visible_default());
        let enter = sm.reconcile(PopupFocusSnapshot { search_open: true, ..visible_default() });
        assert_eq!(sm.mode(), PopupFocusMode::TextInput);
        assert_eq!(enter.set_activatable, Some(true));
        assert!(enter.activate_popup && !enter.restore_target_foreground && !enter.popup_key_capture && enter.outside_click_watch && enter.snapshot_external_target);
        let leave = sm.reconcile(visible_default());
        assert_eq!(sm.mode(), PopupFocusMode::NonActivating);
        assert_eq!(leave.set_activatable, Some(false));
        assert!(!leave.activate_popup && leave.restore_target_foreground && leave.popup_key_capture && leave.outside_click_watch && leave.reset_gpui_focus_to_root);
    }

    #[test]
    fn accounts_edit_import_unlock_security_and_custom_sep_all_activate_on_demand() {
        let cases = [
            PopupFocusSnapshot { accounts_tab: true, accounts_needs_unlock: true, ..visible_default() },
            PopupFocusSnapshot { accounts_tab: true, accounts_text_page: true, ..visible_default() },
            PopupFocusSnapshot { settings_open: true, security_open: true, ..visible_default() },
            PopupFocusSnapshot { custom_sep_open: true, ..visible_default() },
        ];
        for snap in cases {
            let mut sm = PopupFocusMachine::new(false);
            sm.reconcile(visible_default());
            let eff = sm.reconcile(snap);
            assert_eq!(sm.mode(), PopupFocusMode::TextInput);
            assert!(eff.activate_popup && !eff.popup_key_capture);
        }
        let mut sm = PopupFocusMachine::new(false);
        sm.reconcile(visible_default());
        let eff = sm.reconcile(PopupFocusSnapshot { accounts_tab: true, ..visible_default() });
        assert_eq!(sm.mode(), PopupFocusMode::NonActivating);
        assert!(!eff.activate_popup && eff.popup_key_capture);
    }

    #[test]
    fn pinning_disarms_global_key_capture_and_outside_click_without_stealing_focus() {
        let mut sm = PopupFocusMachine::new(false);
        sm.reconcile(visible_default());
        let eff = sm.reconcile(PopupFocusSnapshot { window_pinned: true, ..visible_default() });
        assert_eq!(sm.mode(), PopupFocusMode::NonActivating);
        assert!(!eff.activate_popup && !eff.popup_key_capture && !eff.outside_click_watch);
    }

    #[test]
    fn hide_reason_controls_target_foreground_restoration() {
        let mut sm = PopupFocusMachine::new(false);
        sm.reconcile(visible_default());
        let h1 = sm.on_hide(HideReason::ReturnToTarget);
        assert_eq!(sm.mode(), PopupFocusMode::Hidden);
        assert!(!h1.restore_target_foreground && !h1.popup_key_capture && !h1.outside_click_watch);
        sm.reconcile(visible_default());
        sm.reconcile(PopupFocusSnapshot { search_open: true, ..visible_default() });
        let h2 = sm.on_hide(HideReason::ReturnToTarget);
        assert!(h2.restore_target_foreground && h2.set_activatable == Some(false));
        sm.reconcile(visible_default());
        sm.reconcile(PopupFocusSnapshot { search_open: true, ..visible_default() });
        let h3 = sm.on_hide(HideReason::ExternalDismiss);
        assert!(!h3.restore_target_foreground && h3.set_activatable == Some(false));
    }

    #[test]
    fn blur_never_dismisses_non_activating_or_preview_locked_popup() {
        let mut sm = PopupFocusMachine::new(false);
        let non_act = visible_default();
        sm.reconcile(non_act);
        assert!(!sm.should_dismiss_on_blur(non_act, false));
        let search = PopupFocusSnapshot { search_open: true, ..visible_default() };
        sm.reconcile(search);
        assert!(sm.should_dismiss_on_blur(search, false));
        assert!(!sm.should_dismiss_on_blur(search, true));
        assert!(!sm.should_dismiss_on_blur(PopupFocusSnapshot { window_pinned: true, ..search }, false));
        assert!(!sm.should_dismiss_on_blur(PopupFocusSnapshot { preview_locked: true, ..search }, false));
    }
}
