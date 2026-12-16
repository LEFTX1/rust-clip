//! Low-level Windows Win32 & WinRT integration for RustClip.

pub mod caret;
pub mod clipboard;
pub mod crypto;
pub mod dialog;
pub mod dib;
pub mod dwm;
pub mod file_drag;
pub mod error;
pub mod hotkey;
pub mod paste;
pub mod policy;
pub mod process;
pub mod tray;
pub mod types;

pub use error::{Result, Win32Error};
pub use types::*;

pub mod longshot;
