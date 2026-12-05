use crate::DaemonError;
use futures_util::StreamExt;
use governor_core::{RpcRequest, RpcResponse, SecretString};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;

/// Default bounded RPC deadline for ordinary non-hook requests.
pub const DEFAULT_RPC_TIMEOUT: Duration = Duration::from_secs(30);
/// Extended RPC deadline for requests that may invoke a bounded shell hook (`Release`, `ClearDirty`, `Acquire`).
pub const HOOK_RPC_TIMEOUT: Duration = Duration::from_secs(300);

#[derive(Debug, Clone)]
enum Transport {
    Uds(PathBuf),
    Http {
        base_url: String,
        token: Option<SecretString>,
        client: reqwest::Client,
    },
}

/// Unified RPC client supporting local Unix domain sockets and remote HTTP/HTTPS hubs (with SSE waits).
#[derive(Debug, Clone)]
pub struct DaemonClient {
    transport: Transport,
}

impl DaemonClient {
    /// Creates a local Unix domain socket client.
    pub fn new(socket_path: impl Into<PathBuf>) -> Self {
        Self {
            transport: Transport::Uds(socket_path.into()),
        }
    }

    /// Creates a remote HTTP/HTTPS client with an optional bearer token.
    pub fn new_http(
        base_url: impl Into<String>,
        token: Option<SecretString>,
    ) -> Result<Self, DaemonError> {
        let trimmed = base_url.into().trim().trim_end_matches('/').to_string();
        if !trimmed.starts_with("http://") && !trimmed.starts_with("https://") {
            return Err(DaemonError::Config(format!(
                "invalid governor URL `{trimmed}` (expected http:// or https://)"
            )));
        }
        let client = reqwest::Client::builder()
            .build()
            .map_err(|e| DaemonError::Protocol(format!("failed to build HTTP client: {e}")))?;
        Ok(Self {
            transport: Transport::Http {
                base_url: trimmed,
                token,
                client,
            },
        })
    }

    pub fn is_remote(&self) -> bool {
        matches!(self.transport, Transport::Http { .. })
    }

    pub fn socket_path(&self) -> Option<&Path> {
        match &self.transport {
            Transport::Uds(p) => Some(p.as_path()),
            Transport::Http { .. } => None,
        }
    }

    pub fn endpoint_label(&self) -> String {
        match &self.transport {
            Transport::Uds(p) => p.display().to_string(),
            Transport::Http { base_url, .. } => base_url.clone(),
        }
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
        let label = self.endpoint_label();
        tokio::time::timeout(timeout, self.request_inner(req))
            .await
            .map_err(|_| {
                DaemonError::Timeout(format!(
                    "daemon RPC timed out after {}s on `{label}`",
                    timeout.as_secs(),
                ))
            })?
    }

    async fn request_inner(&self, req: &RpcRequest) -> Result<RpcResponse, DaemonError> {
        match &self.transport {
            Transport::Uds(socket_path) => {
                let mut stream = UnixStream::connect(socket_path)
                    .await
                    .map_err(|e| DaemonError::NotRunning(socket_path.clone(), e.to_string()))?;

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
            Transport::Http {
                base_url,
                token,
                client,
            } => {
                let url = format!("{base_url}/v1/rpc");
                let mut builder = client.post(&url).json(req);
                if let Some(tok) = token {
                    builder = builder.bearer_auth(tok.expose());
                }
                let resp = builder.send().await.map_err(|e| {
                    DaemonError::Protocol(format!("HTTP request to `{url}` failed: {e}"))
                })?;
                let status = resp.status();
                let body = resp.text().await.map_err(|e| {
                    DaemonError::Protocol(format!("failed reading HTTP response body: {e}"))
                })?;

                if let Ok(parsed) = serde_json::from_str::<RpcResponse>(&body) {
                    return Ok(parsed);
                }
                if !status.is_success() {
                    return Err(DaemonError::Protocol(format!(
                        "HTTP {status} from `{url}`: {}",
                        body.trim()
                    )));
                }
                let parsed: RpcResponse = serde_json::from_str(&body)?;
                Ok(parsed)
            }
        }
    }

    /// Sends an `Acquire` request with `wait: true`, invoking `on_queued` if the daemon streams
    /// an intermediate `Queued` status before returning the final `Granted`, `Busy`, or `Error` response.
    ///
    /// Works identically over UDS newline-delimited JSON and HTTP SSE (`/v1/acquire/stream`).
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

        match &self.transport {
            Transport::Uds(socket_path) => {
                let mut stream =
                    tokio::time::timeout(DEFAULT_RPC_TIMEOUT, UnixStream::connect(socket_path))
                        .await
                        .map_err(|_| {
                            DaemonError::Timeout(format!(
                                "timed out connecting to `{}`",
                                socket_path.display()
                            ))
                        })?
                        .map_err(|e| DaemonError::NotRunning(socket_path.clone(), e.to_string()))?;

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
                        socket_path.display()
                    ))
                })??;

                let mut reader = BufReader::new(stream);
                let mut line = String::new();
                let mut saw_queued = false;
                loop {
                    line.clear();
                    let read_res = if !saw_queued {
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
                                    socket_path.display()
                                ))
                            })?
                    } else if let Some(deadline) = queue_deadline {
                        tokio::time::timeout_at(deadline, reader.read_line(&mut line))
                            .await
                            .map_err(|_| {
                                DaemonError::Timeout(format!(
                                    "client wait deadline exceeded while queued on `{}`",
                                    socket_path.display()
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
            Transport::Http {
                base_url,
                token,
                client,
            } => {
                let url = format!("{base_url}/v1/acquire/stream");
                let mut builder = client
                    .post(&url)
                    .header("accept", "text/event-stream")
                    .json(req);
                if let Some(tok) = token {
                    builder = builder.bearer_auth(tok.expose());
                }

                let init_deadline = tokio::time::Instant::now() + HOOK_RPC_TIMEOUT;
                let connect_deadline = match queue_deadline {
                    Some(qd) => qd.min(init_deadline),
                    None => init_deadline,
                };
                let resp = tokio::time::timeout_at(connect_deadline, builder.send())
                    .await
                    .map_err(|_| {
                        DaemonError::Timeout(format!(
                            "timed out connecting to SSE acquire stream `{url}`"
                        ))
                    })?
                    .map_err(|e| {
                        DaemonError::Protocol(format!("HTTP stream request to `{url}` failed: {e}"))
                    })?;

                let status = resp.status();
                if !status.is_success() {
                    let body = resp.text().await.unwrap_or_default();
                    if let Ok(parsed) = serde_json::from_str::<RpcResponse>(&body) {
                        return Ok(parsed);
                    }
                    return Err(DaemonError::Protocol(format!(
                        "HTTP {status} from `{url}`: {}",
                        body.trim()
                    )));
                }

                let mut stream = resp.bytes_stream();
                let mut buf = String::new();
                let mut saw_queued = false;

                loop {
                    let next_chunk = if !saw_queued {
                        let effective = match queue_deadline {
                            Some(qd) => qd.min(init_deadline),
                            None => init_deadline,
                        };
                        tokio::time::timeout_at(effective, stream.next())
                            .await
                            .map_err(|_| {
                                DaemonError::Timeout(format!(
                                    "timed out waiting for initial SSE event from `{url}`"
                                ))
                            })?
                    } else if let Some(deadline) = queue_deadline {
                        tokio::time::timeout_at(deadline, stream.next())
                            .await
                            .map_err(|_| {
                                DaemonError::Timeout(format!(
                                    "client wait deadline exceeded on SSE stream `{url}`"
                                ))
                            })?
                    } else {
                        stream.next().await
                    };

                    let Some(chunk_res) = next_chunk else {
                        return Err(DaemonError::Protocol(
                            "SSE acquire stream closed before terminal event".to_string(),
                        ));
                    };
                    let chunk = chunk_res.map_err(|e| {
                        DaemonError::Protocol(format!("SSE stream read error: {e}"))
                    })?;
                    buf.push_str(&String::from_utf8_lossy(&chunk));

                    while let Some((event_block, rest)) = split_sse_event(&buf) {
                        let block_owned = event_block.to_string();
                        buf = rest.to_string();

                        if let Some(data_payload) = parse_sse_data(&block_owned) {
                            let parsed: RpcResponse = serde_json::from_str(&data_payload)?;
                            match parsed {
                                RpcResponse::Queued { position, .. } => {
                                    saw_queued = true;
                                    on_queued(position);
                                }
                                terminal => return Ok(terminal),
                            }
                        }
                    }
                }
            }
        }
    }

    /// Pings the daemon with a tight 3-second liveness deadline.
    pub async fn ping(&self) -> Result<RpcResponse, DaemonError> {
        self.request_with_timeout(&RpcRequest::Ping, Duration::from_secs(3))
            .await
    }
}

fn split_sse_event(buf: &str) -> Option<(&str, &str)> {
    if let Some(idx) = buf.find("\n\n") {
        return Some((&buf[..idx], &buf[idx + 2..]));
    }
    if let Some(idx) = buf.find("\r\n\r\n") {
        return Some((&buf[..idx], &buf[idx + 4..]));
    }
    None
}

fn parse_sse_data(block: &str) -> Option<String> {
    let mut data_lines = Vec::new();
    for line in block.lines() {
        let trimmed = line.trim_end_matches('\r');
        if trimmed.is_empty() || trimmed.starts_with(':') {
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("data:") {
            data_lines.push(rest.trim_start().to_string());
        }
    }
    if data_lines.is_empty() {
        None
    } else {
        Some(data_lines.join("\n"))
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
