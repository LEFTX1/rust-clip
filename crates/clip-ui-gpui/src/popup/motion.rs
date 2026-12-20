use super::*;
use gpui::{ScrollDelta, ScrollEvent, ScrollSource};

// One time sample per frame keeps virtualized rows and the footer in sync, even
// when a row first scrolls into view halfway through a Ctrl transition.
#[derive(Default)]
pub(super) struct Fold {
    state: gpui::SpringState,
    updated: Option<Instant>,
}

impl Fold {
    fn step(&mut self, open: bool, now: Instant, config: SpringConfig, snap: bool) -> bool {
        let target = if open { 1. } else { 0. };
        if !snap && let Some(last) = self.updated {
            self.state = config.step(self.state, target, now.saturating_duration_since(last).as_secs_f32());
        }
        // Negative heights are clipped. Stop at the first zero crossing so the
        // invisible second half-wave does not delay restoring the native frame.
        if snap || (!open && self.state.position <= 0. && self.state.velocity <= 0.) || config.is_settled(self.state, target, 0.003) {
            self.state = gpui::SpringState { position: target, velocity: 0. };
            self.updated = None;
            return false;
        }
        self.updated = Some(now);
        true
    }

    pub(super) fn amount(&self) -> f32 { self.state.position.max(0.) }
    pub(super) fn mounted(&self) -> bool { self.updated.is_some() || self.state.position > 0. }
}

#[derive(Default)]
pub(super) struct Folds {
    pub selection: Fold,
    pub search: Fold,
    pub filter: Fold,
    pub merge: Fold,
    pub more: Fold,
    pub actions: HashMap<i64, Fold>,
}

impl ClipboardPopup {
    pub(super) fn advance_folds(&mut self, window: &Window, reduce: bool) {
        if !self.visible { self.folds = Folds::default(); return; }
        let now = Instant::now();
        let feed = !self.settings_open && self.preview_image.is_none()
            && !matches!(self.active_tab, ActiveTab::Accounts | ActiveTab::Snippets);
        let f = &mut self.folds;
        let mut moving = f.selection.step(self.multi_select, now, SpringConfig::new(420., 30., 1.), reduce || !feed);
        moving |= f.search.step(self.search_open && !self.settings_open, now, SpringConfig::new(400., 30., 1.), reduce);
        moving |= f.filter.step(self.filter_open, now, SpringConfig::new(420., 31., 1.), reduce);
        let drawer = SpringConfig::new(390., 31., 1.);
        let snap = reduce || !feed || !f.selection.mounted();
        moving |= f.merge.step(self.merge_panel_open, now, drawer, snap);
        moving |= f.more.step(self.batch_more, now, drawer, snap);
        if let Some(CardExpansion::Actions(id)) = self.expanded { f.actions.entry(id).or_default(); }
        f.actions.retain(|id, fold| {
            let open = self.expanded == Some(CardExpansion::Actions(*id));
            moving |= fold.step(open, now, SpringConfig::new(400., 31., 1.), reduce || !feed);
            fold.mounted()
        });
        if moving { window.request_animation_frame(); }
    }
}

#[derive(Default)]
pub(super) struct Wheel { remaining: f32, last: Option<Instant>, scheduled: bool }

impl Wheel {
    pub(super) fn stop(&mut self) { self.remaining = 0.; self.last = None; }
    fn push(&mut self, distance: f32, viewport: f32) {
        if self.remaining.signum() != distance.signum() { self.stop(); }
        let limit = viewport.max(120.);
        self.remaining = (self.remaining + distance).clamp(-limit, limit);
    }
    fn step(&mut self, now: Instant) -> f32 {
        let dt = self.last.replace(now).map_or(0.009, |t| (now - t).as_secs_f32().min(0.04));
        let before = self.remaining;
        self.remaining *= (-dt / 0.035).exp();
        if self.remaining.abs() < 0.5 { self.stop(); }
        before - self.remaining
    }
}

impl ClipboardPopup {
    pub(super) fn handle_feed_wheel(&mut self, event: &ScrollEvent, window: &mut Window, cx: &mut Context<Self>) {
        self.ctrl_tap_armed = false;
        let ScrollDelta::Lines(lines) = event.delta else { self.wheel.stop(); return; };
        if cx.reduce_motion() || event.source != ScrollSource::Pointer || lines.y == 0. || self.sweep.is_some() {
            self.wheel.stop();
            return;
        }
        cx.stop_propagation();
        self.wheel.push(-20. * lines.y, self.list_state.viewport_bounds().size.height.as_f32());
        if !self.wheel.scheduled { self.advance_wheel(window, cx); }
    }

    fn advance_wheel(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.wheel.scheduled = false;
        if !self.visible || self.settings_open || self.preview_image.is_some()
            || matches!(self.active_tab, ActiveTab::Accounts | ActiveTab::Snippets) || self.wheel.remaining == 0.
        {
            self.wheel.stop();
            return;
        }
        let delta = self.wheel.step(Instant::now());
        if delta > 0. && self.has_more && self.list_state.logical_scroll_top().item_ix + 32 >= self.items.len() {
            self.load_more(cx);
        }
        let offset = -self.list_state.scroll_px_offset_for_scrollbar().y.as_f32();
        let max = self.list_state.max_offset_for_scrollbar().y.as_f32().max(0.);
        let movement = (offset + delta).clamp(0., max) - offset;
        if movement == 0. && delta != 0. { self.wheel.stop(); return; }
        self.list_state.scroll_by(px(movement));
        cx.notify();
        if self.wheel.remaining != 0. {
            self.wheel.scheduled = true;
            cx.on_next_frame(window, Self::advance_wheel);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn fold_opens_overshoots_and_unmounts_at_different_refresh_rates() {
        for hz in [60, 90, 120, 144, 240] {
            let (mut f, start) = (Fold::default(), Instant::now());
            let config = SpringConfig::new(420., 30., 1.);
            for open in [true, false] {
                let t = start + Duration::from_secs(u64::from(!open));
                assert!(f.step(open, t, config, false));
                assert_eq!(f.amount(), if open { 0. } else { 1. });
                let mut peak = 0_f32;
                for i in 1..=hz {
                    f.step(open, t + Duration::from_secs_f32(i as f32 / hz as f32), config, false);
                    if i == 2 { assert!((0.01..0.99).contains(&f.amount())); }
                    peak = peak.max(f.amount());
                }
                assert!(!open || (1.01..1.06).contains(&peak));
                assert_eq!(f.mounted(), open);
                assert!(f.updated.is_none());
            }
        }
    }

    #[test]
    fn fold_reverses_continuously_and_reduced_motion_snaps() {
        let (mut f, start) = (Fold::default(), Instant::now());
        let config = SpringConfig::new(420., 30., 1.);
        f.step(true, start, config, false);
        let mid = start + Duration::from_millis(70);
        f.step(true, mid, config, false);
        let before = f.state;
        assert!(before.velocity > 0.);
        f.step(false, mid, config, false);
        assert!((f.amount() - before.position).abs() < 1e-6);
        assert!((f.state.velocity - before.velocity).abs() < 1e-5);
        assert!(!f.step(false, mid, config, true));
        assert!(!f.mounted());
        assert!(!f.step(true, mid, config, true));
        assert_eq!(f.amount(), 1.);
    }

    #[test]
    fn distance_and_duration_are_refresh_rate_independent() {
        for hz in [60, 90, 120, 144, 240] {
            let (mut w, start) = (Wheel::default(), Instant::now());
            w.push(60., 500.);
            let first = w.step(start);
            assert!(first > 0. && first < 30.);
            let total: f32 = first + (1..=hz / 4).map(|i| {
                let s = w.step(start + Duration::from_secs_f32(i as f32 / hz as f32));
                assert!(s >= 0.);
                s
            }).sum::<f32>();
            assert!((total - 60.).abs() < 0.001);
            assert_eq!(w.remaining, 0.);
        }
    }
    #[test]
    fn reversal_discards_momentum_and_bursts_are_bounded() {
        let mut w = Wheel::default();
        w.push(360., 400.); w.push(360., 400.);
        assert_eq!(w.remaining, 400.);
        w.push(-60., 400.);
        assert_eq!(w.remaining, -60.);
        assert!(w.step(Instant::now()) < 0.);
        w.stop();
        assert_eq!(w.remaining, 0.);
    }
}
