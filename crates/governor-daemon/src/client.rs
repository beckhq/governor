use crate::DaemonError;
use governor_core::{RpcRequest, RpcResponse};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;

/// Default bounded RPC deadline for ordinary non-hook requests.
pub const DEFAULT_RPC_TIMEOUT: Duration = Duration::from_secs(30);
/// Extended RPC deadline for requests that may invoke a bounded shell hook (`Release`, `ClearDirty`, `Acquire`).
pub const HOOK_RPC_TIMEOUT: Duration = Duration::from_secs(300);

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

    /// Sends a single request with a bounded deadline appropriate to the RPC kind.
    pub async fn request(&self, req: &RpcRequest) -> Result<RpcResponse, DaemonError> {
        let timeout = match req {
            RpcRequest::Release { .. }
            | RpcRequest::ClearDirty { .. }
            | RpcRequest::Acquire { .. }
            | RpcRequest::CancelLease { .. } => HOOK_RPC_TIMEOUT,
            _ => DEFAULT_RPC_TIMEOUT,
        };
        self.request_with_timeout(req, timeout).await
    }

    /// Sends a single request with an explicit timeout so an unresponsive daemon never hangs callers.
    pub async fn request_with_timeout(
        &self,
        req: &RpcRequest,
        timeout: Duration,
    ) -> Result<RpcResponse, DaemonError> {
        tokio::time::timeout(timeout, self.request_inner(req))
            .await
            .map_err(|_| {
                DaemonError::Timeout(format!(
                    "daemon RPC timed out after {}s on `{}`",
                    timeout.as_secs(),
                    self.socket_path.display()
                ))
            })?
    }

    async fn request_inner(&self, req: &RpcRequest) -> Result<RpcResponse, DaemonError> {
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
    ///
    /// Bounds connect, write, initial acknowledgment, and (when `wait_timeout_secs` is set)
    /// total client-side wait time so an unresponsive daemon can never hang callers indefinitely.
    pub async fn acquire_streaming<F>(
        &self,
        req: &RpcRequest,
        mut on_queued: F,
    ) -> Result<RpcResponse, DaemonError>
    where
        F: FnMut(usize),
    {
        let wait_timeout_secs = match req {
            RpcRequest::Acquire {
                wait_timeout_secs, ..
            } => *wait_timeout_secs,
            _ => None,
        };
        let queue_deadline = wait_timeout_secs.map(|secs| {
            // Allow small grace for the daemon to deliver its own `wait_timeout` response first.
            tokio::time::Instant::now()
                + Duration::from_secs(secs).saturating_add(Duration::from_secs(2))
        });

        let mut stream =
            tokio::time::timeout(DEFAULT_RPC_TIMEOUT, UnixStream::connect(&self.socket_path))
                .await
                .map_err(|_| {
                    DaemonError::Timeout(format!(
                        "timed out connecting to `{}`",
                        self.socket_path.display()
                    ))
                })?
                .map_err(|e| DaemonError::NotRunning(self.socket_path.clone(), e.to_string()))?;

        let mut payload = serde_json::to_string(req)?;
        payload.push('\n');
        tokio::time::timeout(DEFAULT_RPC_TIMEOUT, async {
            stream.write_all(payload.as_bytes()).await?;
            stream.flush().await
        })
        .await
        .map_err(|_| {
            DaemonError::Timeout(format!(
                "timed out writing acquire request to `{}`",
                self.socket_path.display()
            ))
        })??;

        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        let mut saw_queued = false;
        loop {
            line.clear();
            let read_res = if !saw_queued {
                // Initial response (either immediate Grant/Error/Busy or Queued ack) is always bounded.
                let init_deadline = tokio::time::Instant::now() + HOOK_RPC_TIMEOUT;
                let effective_deadline = match queue_deadline {
                    Some(qd) => qd.min(init_deadline),
                    None => init_deadline,
                };
                tokio::time::timeout_at(effective_deadline, reader.read_line(&mut line))
                    .await
                    .map_err(|_| {
                        DaemonError::Timeout(format!(
                            "timed out waiting for initial acquire response from `{}`",
                            self.socket_path.display()
                        ))
                    })?
            } else if let Some(deadline) = queue_deadline {
                tokio::time::timeout_at(deadline, reader.read_line(&mut line))
                    .await
                    .map_err(|_| {
                        DaemonError::Timeout(format!(
                            "client wait deadline exceeded while queued on `{}`",
                            self.socket_path.display()
                        ))
                    })?
            } else {
                reader.read_line(&mut line).await
            };

            let n = read_res?;
            if n == 0 {
                return Err(DaemonError::Protocol(
                    "daemon closed connection while waiting for lease".to_string(),
                ));
            }
            let resp: RpcResponse = serde_json::from_str(line.trim())?;
            match resp {
                RpcResponse::Queued { position, .. } => {
                    saw_queued = true;
                    on_queued(position);
                }
                terminal => return Ok(terminal),
            }
        }
    }

    /// Pings the daemon with a tight 3-second liveness deadline.
    pub async fn ping(&self) -> Result<RpcResponse, DaemonError> {
        self.request_with_timeout(&RpcRequest::Ping, Duration::from_secs(3))
            .await
    }
}

/// Ensures a local Governor daemon is listening on `socket_path`, lazily spawning one
/// in the background via `governor daemon start --foreground` with the exact resolved `state_dir`.
pub async fn ensure_daemon_running(
    socket_path: &Path,
    state_dir: Option<&Path>,
    config_path: Option<&Path>,
) -> Result<DaemonClient, DaemonError> {
    let client = DaemonClient::new(socket_path);
    if matches!(client.ping().await, Ok(RpcResponse::Pong { .. })) {
        return Ok(client);
    }

    spawn_detached_daemon(socket_path, state_dir, config_path)?;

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

/// Spawns the current `governor` binary as a detached background daemon process,
/// passing the resolved `state_dir` explicitly so foreground and detached modes never diverge.
pub fn spawn_detached_daemon(
    socket_path: &Path,
    state_dir: Option<&Path>,
    config_path: Option<&Path>,
) -> Result<u32, DaemonError> {
    let exe = std::env::current_exe()
        .map_err(|e| DaemonError::Protocol(format!("cannot locate governor executable: {e}")))?;

    let mut cmd = std::process::Command::new(exe);
    cmd.arg("--socket").arg(socket_path);
    if let Some(dir) = state_dir {
        cmd.arg("--state-dir").arg(dir);
    }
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
