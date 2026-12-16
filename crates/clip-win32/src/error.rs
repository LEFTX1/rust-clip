use thiserror::Error;

#[derive(Debug, Error)]
pub enum Win32Error {
    #[error("Windows API error in {context}: {source}")]
    Api {
        context: &'static str,
        #[source]
        source: windows::core::Error,
    },

    #[error("Clipboard open failed after {attempts} attempts")]
    ClipboardBusy { attempts: u32 },

    #[error("Clipboard data exceeds configured size limit ({actual} > {limit} bytes)")]
    FormatTooLarge { actual: usize, limit: usize },

    #[error("Image decode/encode error: {0}")]
    Image(String),

    #[error("Hook installation failed: {0}")]
    HookFailed(String),

    #[error("DPAPI error: {0}")]
    Dpapi(String),

    #[error("Invalid handle or argument: {0}")]
    InvalidArg(String),
}

pub type Result<T> = std::result::Result<T, Win32Error>;

impl Win32Error {
    pub(crate) fn api(context: &'static str, source: windows::core::Error) -> Self {
        Self::Api { context, source }
    }
}
