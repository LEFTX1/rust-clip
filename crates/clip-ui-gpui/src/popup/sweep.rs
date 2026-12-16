use super::*;
use clip_win32::dwm::{cursor_screen_pos, is_left_mouse_down};
use std::collections::HashSet;

const HOLD: Duration = Duration::from_millis(320);

pub(super) struct Sweep {
    anchor: usize,
    id: i64,
    original: Vec<i64>,
    start: Instant,
    last_tick: Instant,
    pointer: (i32, i32),
    offset: gpui::ListOffset,
    last: Option<usize>,
    moved: bool,
    _task: gpui::Task<()>,
}

// Rebuild from the press-time selection so reversing direction never drops
// unrelated selections. Add new IDs in traversal order, including skipped rows.
fn range_selection(original: &[i64], ids: impl Iterator<Item = i64>, erase: bool) -> Vec<i64> {
    if erase {
        let range: HashSet<_> = ids.collect();
        original
            .iter()
            .copied()
            .filter(|id| !range.contains(id))
            .collect()
    } else {
        let previous: HashSet<_> = original.iter().copied().collect();
        original
            .iter()
            .copied()
            .chain(ids.filter(|id| !previous.contains(id)))
            .collect()
    }
}

fn edge_step(y: f32, top: f32, bottom: f32) -> f32 {
    let band = ((bottom - top) * 0.2).clamp(1., 50.);
    let strength = |distance: f32| ((band - distance) / band).clamp(0., 1.).powi(2);
    19. * (strength(bottom - y) - strength(y - top))
}

impl ClipboardPopup {
    pub(super) fn arm_sweep(
        &mut self,
        ix: usize,
        id: i64,
        ev: &MouseDownEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if ev.modifiers != gpui::Modifiers::default()
            || !self.can_toggle_on_ctrl()
            || self.search_busy
            || self.window_drag.is_some()
            || self.saving_images
        {
            return;
        }
        let Some(pointer) = cursor_screen_pos() else {
            return;
        };
        let task = cx.spawn_in(window, async move |this, cx| {
            loop {
                cx.background_executor()
                    .timer(Duration::from_millis(16))
                    .await;
                let held = is_left_mouse_down();
                let keep = this.update_in(cx, |v, w, cx| {
                    if !held || !v.visible || !v.can_toggle_on_ctrl() || v.window_drag.is_some() {
                        v.end_sweep(cx);
                        return false;
                    }
                    v.sweep_tick(w, cx);
                    v.sweep.is_some()
                });
                if keep.ok() != Some(true) {
                    break;
                }
            }
        });
        self.sweep = Some(Sweep {
            anchor: ix,
            id,
            original: self.selected_order.clone(),
            start: Instant::now(),
            last_tick: Instant::now(),
            pointer,
            offset: self.list_state.logical_scroll_top(),
            last: None,
            moved: false,
            _task: task,
        });
    }

    pub(super) fn end_sweep(&mut self, cx: &mut Context<Self>) {
        if let Some(sweep) = self.sweep.take()
            && sweep.last.is_some()
        {
            self.save_selection(cx);
            if self.selected_order.is_empty() {
                self.merge_panel_open = false;
                self.merge_preview_cache = None;
            } else if self.merge_panel_open {
                self.refresh_merge_preview(cx);
            }
            cx.notify();
        }
    }

    pub(super) fn sweep_tick(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(s) = self.sweep.as_mut() else { return };
        if self.items.get(s.anchor).map(|item| item.id) != Some(s.id) || self.search_busy {
            self.end_sweep(cx);
            return;
        }
        let (Some(pointer), Some(rect)) = (
            cursor_screen_pos(),
            self.hwnd_raw.and_then(query_hwnd_screen_rect),
        ) else {
            return;
        };
        // Mouse-up can also call this between ticks. Integrate elapsed time
        // instead of adding another whole step; cap jumps after a pause.
        let now = Instant::now();
        let dt = now.duration_since(s.last_tick).as_secs_f32().min(0.04);
        s.last_tick = now;
        let scale = window.scale_factor();
        let scroll = self.list_state.logical_scroll_top();
        let scrolled =
            scroll.item_ix != s.offset.item_ix || scroll.offset_in_item != s.offset.offset_in_item;
        let distance = (pointer.0 - s.pointer.0)
            .abs()
            .max((pointer.1 - s.pointer.1).abs()) as f32
            / scale;
        s.moved |= distance >= 6. || scrolled;
        if s.last.is_none()
            && s.start.elapsed() < HOLD
            && !(self.multi_select && s.moved)
            && !scrolled
        {
            return;
        }
        let anchor = s.anchor;
        if !self.multi_select {
            // The window can move upwards on expansion. Keep the start item
            // anchored until the user deliberately moves or scrolls.
            s.moved = false;
            s.pointer = pointer;
            s.offset = scroll;
            self.enter_multi_select(None, cx);
        }
        let Some(s) = self.sweep.as_ref() else { return };
        let vp = self.list_state.viewport_bounds();
        let top = vp.top().as_f32();
        let bottom = vp.bottom().as_f32();
        if bottom <= top + 1. {
            return;
        }
        let y = (pointer.1 - rect.top) as f32 / scale;
        let x = (pointer.0 - rect.left) as f32 / scale;
        let track = s.moved && x >= vp.left().as_f32() - 25. && x <= vp.right().as_f32() + 25.;
        let mut target = s.last.unwrap_or(anchor);
        let mut step = 0.;
        if track {
            let clamped = px(y.clamp(top, bottom - 1.));
            for ix in scroll.item_ix..self.items.len() {
                let Some(b) = self.list_state.bounds_for_item(ix) else {
                    break;
                };
                if b.top() >= vp.bottom() {
                    break;
                }
                target = ix;
                if clamped < b.bottom() {
                    break;
                }
            }
            step = edge_step(y, top, bottom) * (dt / 0.016);
        }
        if s.last != Some(target) {
            let range = (anchor.min(target)..=anchor.max(target)).map(|i| self.items[i].id);
            let erase = s.original.contains(&s.id);
            self.selected_order = if target < anchor {
                range_selection(&s.original, range.rev(), erase)
            } else {
                range_selection(&s.original, range, erase)
            };
            self.swept = true;
            self.batch_delete_deadline = None;
            self.last_multi_anchor = Some(self.items[target].id);
            self.sweep.as_mut().unwrap().last = Some(target);
            cx.notify();
        }
        if step.abs() > 0.1 {
            let offset = -self.list_state.scroll_px_offset_for_scrollbar().y.as_f32();
            let max = self
                .list_state
                .max_offset_for_scrollbar()
                .y
                .as_f32()
                .max(0.);
            let delta = (offset + step).clamp(0., max) - offset;
            if delta.abs() > 0.1 {
                self.list_state.scroll_by(px(delta));
                cx.notify();
            }
            if self.has_more && step > 0. && target + 16 >= self.items.len() {
                self.load_more(cx);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn range_keeps_original_order_and_supports_reversal() {
        let previous = [9, 3, 1];
        assert_eq!(
            range_selection(&previous, 2..=6, false),
            [9, 3, 1, 2, 4, 5, 6]
        );
        assert_eq!(
            range_selection(&previous, (2..=6).rev(), false),
            [9, 3, 1, 6, 5, 4, 2]
        );
        assert_eq!(range_selection(&previous, 2..=3, false), [9, 3, 1, 2]);
        assert_eq!(range_selection(&previous, 1..=3, true), [9]);
        assert_eq!(range_selection(&previous, 1..=2, true), [9, 3]);
    }
    #[test]
    fn edge_speed_has_a_dead_zone_and_a_limit() {
        assert_eq!(edge_step(300., 96., 900.), 0.);
        assert!(edge_step(97., 96., 900.) < edge_step(115., 96., 900.));
        assert_eq!(edge_step(1000., 96., 900.), 19.);
        assert_eq!(edge_step(0., 96., 900.), -19.);
    }
}
