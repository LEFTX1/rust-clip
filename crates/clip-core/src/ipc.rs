use serde::{Deserialize, Serialize};
use std::io::{Error, ErrorKind, Result};
use tokio::io::{AsyncBufReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::windows::named_pipe::{ClientOptions, ServerOptions};

pub const CONTROL_PIPE_NAME: &str = r"\\.\pipe\RustClip.Control.v1";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum IpcCommand {
    Ping, ShowPopup, HidePopup, TogglePopup, PasteStackPop, Status, Quit,
    AutoLoginStatus,
    StartCodexSwitch {
        #[serde(default)]
        account: Option<String>,
        #[serde(default)]
        browser_mode: Option<String>,
        #[serde(default)]
        auto_submit: Option<bool>,
        #[serde(default)]
        window_corner: Option<String>,
    },
    CancelCodexSwitch,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpcResponse {
    pub ok: bool,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<serde_json::Value>,
}

impl IpcResponse {
    pub fn ok(message: impl Into<String>) -> Self {
        Self { ok: true, message: message.into(), data: None }
    }
    pub fn err(message: impl Into<String>) -> Self {
        Self { ok: false, message: message.into(), data: None }
    }
}

async fn write_json_line<W: AsyncWrite + Unpin, T: Serialize>(w: &mut W, val: &T) -> Result<()> {
    let mut line = serde_json::to_string(val).map_err(|e| Error::new(ErrorKind::InvalidInput, e))?;
    line.push('\n');
    w.write_all(line.as_bytes()).await?;
    w.flush().await
}

/// Try sending a single JSON-line control command to an already-running `rust-clip` instance.
pub async fn send_ipc_command(pipe_name: &str, cmd: &IpcCommand) -> Result<IpcResponse> {
    let mut client = ClientOptions::new().open(pipe_name)?;
    write_json_line(&mut client, cmd).await?;
    let mut resp_line = String::new();
    BufReader::new(client).read_line(&mut resp_line).await?;
    serde_json::from_str(&resp_line).map_err(|e| Error::new(ErrorKind::InvalidData, e))
}

/// Synchronous wrapper for CLI / single-instance startup handoff.
pub fn try_send_command_sync(cmd: &IpcCommand) -> Option<IpcResponse> {
    try_send_command_sync_to(CONTROL_PIPE_NAME, cmd)
}

fn try_send_command_sync_to(pipe_name: &str, cmd: &IpcCommand) -> Option<IpcResponse> {
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().ok()?;
    rt.block_on(async {
        tokio::time::timeout(
            std::time::Duration::from_millis(400),
            send_ipc_command(pipe_name, cmd),
        )
        .await
        .ok()?
        .ok()
    })
}

/// Run the local Named Pipe control server, delegating each command to `handler`.
pub async fn run_ipc_server<F>(pipe_name: String, handler: F)
where
    F: Fn(IpcCommand) -> IpcResponse + Send + Sync + 'static,
{
    let handler = std::sync::Arc::new(handler);
    let mut first = true;
    loop {
        let mut opts = ServerOptions::new();
        if std::mem::take(&mut first) { opts.first_pipe_instance(true); }
        let server = match opts.create(&pipe_name) {
            Ok(s) => s,
            Err(e) => {
                tracing::warn!(error = %e, pipe = %pipe_name, "failed to create named pipe server");
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                continue;
            }
        };
        if let Err(e) = server.connect().await {
            tracing::debug!(error = %e, "named pipe accept error");
            continue;
        }
        let h = handler.clone();
        tokio::spawn(async move {
            let mut reader = BufReader::new(server);
            let mut line = String::new();
            if reader.read_line(&mut line).await.is_ok() && !line.trim().is_empty() {
                let resp = serde_json::from_str::<IpcCommand>(line.trim())
                    .map(&*h)
                    .unwrap_or_else(|e| IpcResponse::err(format!("invalid command: {e}")));
                let _ = write_json_line(&mut reader.into_inner(), &resp).await;
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn try_send_command_sync_enters_tokio_reactor_without_panicking() {
        let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_nanos();
        let missing_pipe = format!(r"\\.\pipe\RustClip.NonExistent.{}.{nanos}", std::process::id());
        assert!(try_send_command_sync_to(&missing_pipe, &IpcCommand::Ping).is_none());
    }
}
