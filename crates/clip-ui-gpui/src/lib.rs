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
    application()
        .with_assets(assets::RustClipAssets)
        .run(move |cx: &mut App| {
            ClipboardPopup::register_keybindings(cx);
            clip_win32::caret::warm_uia_worker();

            let (mut width, mut height) = normal_size(engine.config().popup_size);
            if let Some(display) = cx.primary_display() {
                let work = display.visible_bounds().size;
                width = width.min((work.width.as_f32() - 20.).max(100.));
                height = height.min((work.height.as_f32() - 20.).max(100.));
            }
            let bounds = Bounds::centered(
                None,
                size(px(width), px(height)),
                cx,
            );
            let options = WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(bounds)),
                titlebar: None,
                window_background: WindowBackgroundAppearance::Blurred,
                // Never steal foreground activation or cancel target caret on popup creation.
                focus: false,
                show: start_visible,
                kind: WindowKind::PopUp,
                is_movable: true,
                is_resizable: false,
                ..Default::default()
            };

            let engine_c = Arc::clone(&engine);
            let services_c = services.clone();
            let tray_c = tray.clone();

            cx.open_window(options, move |window, cx| {
                cx.new(|cx| {
                    ClipboardPopup::new(engine_c, services_c, tray_c, start_visible, window, cx)
                })
            })
            .detach_and_log_err(cx);
        });
}
