use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::windows::named_pipe::{ClientOptions, ServerOptions};

pub const CONTROL_PIPE_NAME: &str = r"\\.\pipe\RustClip.Control.v1";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum IpcCommand {
    Ping,
    ShowPopup,
    HidePopup,
    TogglePopup,
    PasteStackPop,
    Status,
    Quit,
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
        Self {
            ok: true,
            message: message.into(),
            data: None,
        }
    }

    pub fn err(message: impl Into<String>) -> Self {
        Self {
            ok: false,
            message: message.into(),
            data: None,
        }
    }
}

/// Try sending a single JSON-line control command to an already-running `rust-clip` instance.
pub async fn send_ipc_command(pipe_name: &str, cmd: &IpcCommand) -> std::io::Result<IpcResponse> {
    let mut client = ClientOptions::new().open(pipe_name)?;
    let mut line = serde_json::to_string(cmd)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
    line.push('\n');
    client.write_all(line.as_bytes()).await?;
    client.flush().await?;

    let mut reader = BufReader::new(client);
    let mut resp_line = String::new();
    reader.read_line(&mut resp_line).await?;
    serde_json::from_str(&resp_line)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
}

/// Synchronous wrapper for CLI / single-instance startup handoff.
pub fn try_send_command_sync(cmd: &IpcCommand) -> Option<IpcResponse> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .ok()?;
    rt.block_on(async {
        tokio::time::timeout(
            std::time::Duration::from_millis(400),
            send_ipc_command(CONTROL_PIPE_NAME, cmd),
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
        let server = {
            let mut opts = ServerOptions::new();
            if first {
                opts.first_pipe_instance(true);
                first = false;
            }
            match opts.create(&pipe_name) {
                Ok(s) => s,
                Err(e) => {
                    tracing::warn!(error = %e, pipe = %pipe_name, "failed to create named pipe server");
                    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                    continue;
                }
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
                let resp = match serde_json::from_str::<IpcCommand>(line.trim()) {
                    Ok(cmd) => h(cmd),
                    Err(e) => IpcResponse::err(format!("invalid command: {e}")),
                };
                if let Ok(mut out) = serde_json::to_string(&resp) {
                    out.push('\n');
                    let mut stream = reader.into_inner();
                    let _ = stream.write_all(out.as_bytes()).await;
                    let _ = stream.flush().await;
                }
            }
        });
    }
}
