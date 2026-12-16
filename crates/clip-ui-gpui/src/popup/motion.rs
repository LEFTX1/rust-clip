use super::*;
use gpui::{ScrollDelta, ScrollEvent, ScrollSource};

#[derive(Default)]
pub(super) struct Wheel {
    remaining: f32,
    last: Option<Instant>,
    scheduled: bool,
}

impl Wheel {
    pub(super) fn stop(&mut self) {
        self.remaining = 0.;
        self.last = None;
    }

    fn push(&mut self, distance: f32, viewport: f32) {
        if self.remaining.signum() != distance.signum() {
            self.stop();
        }
        // Limit buffered motion during long bursts, especially on reversal.
        let limit = viewport.max(120.);
        self.remaining = (self.remaining + distance).clamp(-limit, limit);
    }

    fn step(&mut self, now: Instant) -> f32 {
        let dt = self
            .last
            .replace(now)
            .map_or(0.009, |t| (now - t).as_secs_f32().min(0.04));
        // Exponential damping has the same travel at 60, 120 and 144 Hz.
        let before = self.remaining;
        self.remaining *= (-dt / 0.035).exp();
        if self.remaining.abs() < 0.5 {
            self.stop();
        }
        before - self.remaining
    }
}

impl ClipboardPopup {
    pub(super) fn handle_feed_wheel(
        &mut self,
        event: &ScrollEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.ctrl_tap_armed = false;
        let ScrollDelta::Lines(lines) = event.delta else {
            self.wheel.stop();
            return;
        };
        if cx.reduce_motion()
            || event.source != ScrollSource::Pointer
            || lines.y == 0.
            || self.sweep.is_some()
        {
            self.wheel.stop();
            return;
        }
        // Match GPUI's default List line-height and Windows wheel settings.
        cx.stop_propagation();
        self.wheel.push(
            -20. * lines.y,
            self.list_state.viewport_bounds().size.height.as_f32(),
        );
        if !self.wheel.scheduled {
            self.advance_wheel(window, cx);
        }
    }

    fn advance_wheel(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.wheel.scheduled = false;
        if !self.visible
            || self.settings_open
            || self.preview_image.is_some()
            || matches!(self.active_tab, ActiveTab::Accounts | ActiveTab::Snippets)
            || self.wheel.remaining == 0.
        {
            self.wheel.stop();
            return;
        }
        let delta = self.wheel.step(Instant::now());
        let top = self.list_state.logical_scroll_top().item_ix;
        if delta > 0. && self.has_more && top + 32 >= self.items.len() {
            self.load_more(cx);
        }
        let offset = -self.list_state.scroll_px_offset_for_scrollbar().y.as_f32();
        let max = self
            .list_state
            .max_offset_for_scrollbar()
            .y
            .as_f32()
            .max(0.);
        let movement = (offset + delta).clamp(0., max) - offset;
        if movement == 0. && delta != 0. {
            self.wheel.stop();
            return;
        }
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
    fn distance_and_duration_are_refresh_rate_independent() {
        for hz in [60, 90, 120, 144, 240] {
            let mut w = Wheel::default();
            let start = Instant::now();
            w.push(60., 500.);
            let first = w.step(start);
            assert!(first > 0. && first < 30.);
            let mut total = first;
            for i in 1..=hz / 4 {
                let step = w.step(start + Duration::from_secs_f32(i as f32 / hz as f32));
                assert!(step >= 0.);
                total += step;
            }
            assert!((total - 60.).abs() < 0.001);
            assert_eq!(w.remaining, 0.);
        }
    }

    #[test]
    fn reversal_discards_momentum_and_bursts_are_bounded() {
        let mut w = Wheel::default();
        w.push(360., 400.);
        w.push(360., 400.);
        assert_eq!(w.remaining, 400.);
        w.push(-60., 400.);
        assert_eq!(w.remaining, -60.);
        assert!(w.step(Instant::now()) < 0.);
        w.stop();
        assert_eq!(w.remaining, 0.);
    }
}
