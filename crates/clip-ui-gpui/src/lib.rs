//! Official GPUI 0.3.0 GPU-accelerated transient popup UI for RustClip.
pub mod assets;
pub mod popup;
pub mod search_input;
pub mod theme;

use clip_core::{CoreEngine, LiveSystemServices};
use clip_win32::tray::SystemTray;
use gpui::{
    App, Bounds, WindowBackgroundAppearance, WindowBounds, WindowKind, WindowOptions, prelude::*,
    px, size,
};
use gpui_platform::application;
use popup::{ClipboardPopup, normal_size};
use std::sync::Arc;

/// Launch the resident GPUI D3D11 event loop and open the warm transient popup window.
pub fn run_gpui_app(
    engine: Arc<CoreEngine>,
    services: Option<Arc<LiveSystemServices>>,
    tray: Option<Arc<SystemTray>>,
    start_visible: bool,
) {
    application().with_assets(assets::RustClipAssets).run(move |cx: &mut App| {
        ClipboardPopup::register_keybindings(cx);
        clip_win32::caret::warm_uia_worker();
        let (mut w, mut h) = normal_size(engine.config().popup_size);
        if let Some(d) = cx.primary_display() {
            let work = d.visible_bounds().size;
            w = w.min((work.width.as_f32() - 20.).max(100.));
            h = h.min((work.height.as_f32() - 20.).max(100.));
        }
        let opts = WindowOptions {
            window_bounds: Some(WindowBounds::Windowed(Bounds::centered(None, size(px(w), px(h)), cx))),
            titlebar: None,
            window_background: WindowBackgroundAppearance::Blurred,
            focus: false, // Never steal foreground activation on popup creation.
            // Win+V intentionally leaves the paste target active. The default
            // inactive-window cap would throttle normal popup interactions to 30 Hz.
            inactive_frame_interval: None,
            show: start_visible,
            kind: WindowKind::PopUp,
            is_movable: true,
            is_resizable: false,
            ..Default::default()
        };
        let (e, s, t) = (Arc::clone(&engine), services.clone(), tray.clone());
        cx.open_window(opts, move |window, cx| {
            cx.new(|cx| ClipboardPopup::new(e, s, t, start_visible, window, cx))
        }).detach_and_log_err(cx);
    });
}
