//! Launch an isolated GPUI preview window backed by a dedicated demo data directory.
//!
//! Usage:
//!   cargo run -p clip-core --example seed_demo -- ./demo-data
//!   cargo run -p clip-ui-gpui --example sample_window -- ./demo-data

fn main() {
    let demo_dir = std::env::args()
        .nth(1)
        .expect("usage: sample_window <demo_data_dir>");
    let engine = clip_core::CoreEngine::open(demo_dir).expect("failed to open demo engine");
    clip_ui_gpui::run_gpui_app(engine, None, None, true);
}
