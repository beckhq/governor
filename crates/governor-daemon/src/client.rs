use crate::DaemonError;
use governor_core::{RpcRequest, RpcResponse};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;

/// Newline-delimited JSON RPC client over a local Unix domain socket.
#[derive(Debug, Clone)]
pub struct DaemonClient {
    socket_path: PathBuf,
}

impl DaemonClient {
    pub fn new(socket_path: impl Into<PathBuf>) -> Self {
        Self {
            socket_path: socket_path.into(),
        }
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Sends a single request and returns the single response.
    pub async fn request(&self, req: &RpcRequest) -> Result<RpcResponse, DaemonError> {
        let mut stream = UnixStream::connect(&self.socket_path)
            .await
            .map_err(|e| DaemonError::NotRunning(self.socket_path.clone(), e.to_string()))?;

        let mut payload = serde_json::to_string(req)?;
        payload.push('\n');
        stream.write_all(payload.as_bytes()).await?;
        stream.flush().await?;

        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        let n = reader.read_line(&mut line).await?;
        if n == 0 {
            return Err(DaemonError::Protocol(
                "daemon closed connection before replying".to_string(),
            ));
        }
        let resp: RpcResponse = serde_json::from_str(line.trim())?;
        Ok(resp)
    }

    /// Sends an `Acquire` request with `wait: true`, invoking `on_queued` if the daemon streams
    /// an intermediate `Queued` status before returning the final `Granted` or `Error` response.
    pub async fn acquire_streaming<F>(
        &self,
        req: &RpcRequest,
        mut on_queued: F,
    ) -> Result<RpcResponse, DaemonError>
    where
        F: FnMut(usize),
    {
        let mut stream = UnixStream::connect(&self.socket_path)
            .await
            .map_err(|e| DaemonError::NotRunning(self.socket_path.clone(), e.to_string()))?;

        let mut payload = serde_json::to_string(req)?;
        payload.push('\n');
        stream.write_all(payload.as_bytes()).await?;
        stream.flush().await?;

        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        loop {
            line.clear();
            let n = reader.read_line(&mut line).await?;
            if n == 0 {
                return Err(DaemonError::Protocol(
                    "daemon closed connection while waiting for lease".to_string(),
                ));
            }
            let resp: RpcResponse = serde_json::from_str(line.trim())?;
            match resp {
                RpcResponse::Queued { position, .. } => {
                    on_queued(position);
                }
                terminal => return Ok(terminal),
            }
        }
    }

    /// Pings the daemon to check liveness.
    pub async fn ping(&self) -> Result<RpcResponse, DaemonError> {
        self.request(&RpcRequest::Ping).await
    }
}

/// Ensures a local Governor daemon is listening on `socket_path`, lazily spawning one
/// in the background via `governor daemon start --foreground` when not yet running.
pub async fn ensure_daemon_running(
    socket_path: &Path,
    config_path: Option<&Path>,
) -> Result<DaemonClient, DaemonError> {
    let client = DaemonClient::new(socket_path);
    if matches!(client.ping().await, Ok(RpcResponse::Pong { .. })) {
        return Ok(client);
    }

    spawn_detached_daemon(socket_path, config_path)?;

    let deadline = Instant::now() + Duration::from_secs(5);
    let mut backoff_ms = 20u64;
    while Instant::now() < deadline {
        if matches!(client.ping().await, Ok(RpcResponse::Pong { .. })) {
            return Ok(client);
        }
        tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
        backoff_ms = (backoff_ms + 20).min(100);
    }

    Err(DaemonError::StartupTimeout(socket_path.to_path_buf()))
}

/// Spawns the current `governor` binary as a detached background daemon process.
pub fn spawn_detached_daemon(
    socket_path: &Path,
    config_path: Option<&Path>,
) -> Result<u32, DaemonError> {
    let exe = std::env::current_exe()
        .map_err(|e| DaemonError::Protocol(format!("cannot locate governor executable: {e}")))?;

    let mut cmd = std::process::Command::new(exe);
    cmd.arg("--socket").arg(socket_path);
    if let Some(cfg) = config_path {
        cmd.arg("--config").arg(cfg);
    }
    cmd.args(["daemon", "start", "--foreground"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        // SAFETY: `setsid` is async-signal-safe and detaches the background daemon from
        // the caller's controlling terminal/process group.
        unsafe {
            cmd.pre_exec(|| {
                if libc::setsid() == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
    }

    let child = cmd
        .spawn()
        .map_err(|e| DaemonError::Protocol(format!("failed to spawn daemon: {e}")))?;
    Ok(child.id())
}
