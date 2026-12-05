use governor_core::{FenceToken, LeaseMode, RpcRequest, RpcResponse, parse_duration_secs};
use governor_daemon::DaemonClient;
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::process::ExitCode;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt, BufReader};

const PROTOCOL_VERSION: &str = "2024-11-05";

#[derive(Debug, Deserialize)]
struct JsonRpcRequest {
    #[allow(dead_code)]
    jsonrpc: Option<String>,
    #[serde(default)]
    id: Option<Value>,
    method: String,
    #[serde(default)]
    params: Value,
}

/// Runs the pure-Rust MCP stdio server reading JSON-RPC 2.0 frames from stdin and writing
/// strictly JSON-RPC 2.0 frames to stdout (diagnostics go to stderr only).
pub async fn run_mcp_stdio(client: DaemonClient) -> ExitCode {
    let stdin = BufReader::new(tokio::io::stdin());
    let stdout = tokio::io::stdout();
    match serve_mcp_io(client, stdin, stdout).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("governor mcp: {err}");
            ExitCode::from(1)
        }
    }
}

/// Generic async I/O MCP loop (testable offline via `tokio::io::duplex`).
pub async fn serve_mcp_io<R, W>(
    client: DaemonClient,
    mut reader: R,
    mut writer: W,
) -> Result<(), std::io::Error>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut line = String::new();
    loop {
        line.clear();
        let n = reader.read_line(&mut line).await?;
        if n == 0 {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let req: JsonRpcRequest = match serde_json::from_str(trimmed) {
            Ok(r) => r,
            Err(err) => {
                let err_resp = json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": {
                        "code": -32700,
                        "message": format!("parse error: {err}")
                    }
                });
                write_json_line(&mut writer, &err_resp).await?;
                continue;
            }
        };

        // JSON-RPC notifications have no `id` and MUST NOT receive a response.
        if req.id.is_none() || req.method.starts_with("notifications/") {
            continue;
        }
        let id = req.id.unwrap_or(Value::Null);

        let response = match req.method.as_str() {
            "initialize" => {
                let requested_version = req
                    .params
                    .get("protocolVersion")
                    .and_then(Value::as_str)
                    .unwrap_or(PROTOCOL_VERSION);
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "protocolVersion": requested_version,
                        "capabilities": {
                            "tools": {}
                        },
                        "serverInfo": {
                            "name": "governor",
                            "version": env!("CARGO_PKG_VERSION")
                        }
                    }
                })
            }
            "ping" => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {}
            }),
            "tools/list" => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "tools": tool_definitions()
                }
            }),
            "tools/call" => {
                let name = req.params.get("name").and_then(Value::as_str).unwrap_or("");
                let args = req
                    .params
                    .get("arguments")
                    .cloned()
                    .unwrap_or_else(|| json!({}));
                match dispatch_tool(&client, name, &args).await {
                    Ok((resp, is_error)) => {
                        let text =
                            serde_json::to_string_pretty(&resp).unwrap_or_else(|_| "{}".into());
                        json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "content": [{ "type": "text", "text": text }],
                                "isError": is_error
                            }
                        })
                    }
                    Err((code, message)) => json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": {
                            "code": code,
                            "message": message
                        }
                    }),
                }
            }
            other => json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": {
                    "code": -32601,
                    "message": format!("method not found: {other}")
                }
            }),
        };

        write_json_line(&mut writer, &response).await?;
    }
    Ok(())
}

async fn write_json_line<W: AsyncWrite + Unpin>(
    writer: &mut W,
    value: &Value,
) -> Result<(), std::io::Error> {
    let mut out = serde_json::to_string(value)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    out.push('\n');
    writer.write_all(out.as_bytes()).await?;
    writer.flush().await
}

fn req_str<'a>(args: &'a Value, key: &str) -> Result<&'a str, (i32, String)> {
    args.get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| (-32602, format!("missing required string parameter `{key}`")))
}

fn opt_str(args: &Value, key: &str) -> Option<String> {
    args.get(key).and_then(Value::as_str).map(str::to_string)
}

fn opt_mode(args: &Value) -> Result<LeaseMode, (i32, String)> {
    match args.get("mode").and_then(Value::as_str) {
        None | Some("exclusive") => Ok(LeaseMode::Exclusive),
        Some("shared") => Ok(LeaseMode::Shared),
        Some(other) => Err((
            -32602,
            format!("invalid `mode` `{other}` (expected `exclusive` or `shared`)"),
        )),
    }
}

fn opt_duration_secs(args: &Value, key: &str) -> Result<Option<u64>, (i32, String)> {
    let Some(val) = args.get(key) else {
        return Ok(None);
    };
    if val.is_null() {
        return Ok(None);
    }
    if let Some(n) = val.as_u64() {
        return Ok(Some(n));
    }
    if let Some(s) = val.as_str() {
        return parse_duration_secs(s)
            .map(Some)
            .map_err(|e| (-32602, format!("invalid `{key}`: {e}")));
    }
    Err((
        -32602,
        format!("parameter `{key}` must be a duration string (e.g. `10m`) or integer seconds"),
    ))
}

fn opt_meta(args: &Value) -> Result<BTreeMap<String, String>, (i32, String)> {
    let Some(val) = args.get("meta") else {
        return Ok(BTreeMap::new());
    };
    if val.is_null() {
        return Ok(BTreeMap::new());
    }
    let Some(obj) = val.as_object() else {
        return Err((-32602, "parameter `meta` must be a JSON object".to_string()));
    };
    let mut out = BTreeMap::new();
    for (k, v) in obj {
        let s = match v {
            Value::String(s) => s.clone(),
            other => other.to_string(),
        };
        out.insert(k.clone(), s);
    }
    Ok(out)
}

async fn dispatch_tool(
    client: &DaemonClient,
    name: &str,
    args: &Value,
) -> Result<(RpcResponse, bool), (i32, String)> {
    let (resp_res, stream_acquire) = match name {
        "governor_acquire" => {
            let resource = req_str(args, "resource")?.to_string();
            let owner = req_str(args, "owner")?.to_string();
            let mode = opt_mode(args)?;
            let ttl_secs = opt_duration_secs(args, "ttl")?;
            let wait_timeout_secs = opt_duration_secs(args, "wait_timeout")?;
            let priority = args.get("priority").and_then(Value::as_i64).unwrap_or(0) as i32;
            let max_shared_readers = args.get("max").and_then(Value::as_u64).map(|v| v as usize);
            let no_wait = args
                .get("no_wait")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let command = opt_str(args, "command");
            let meta = opt_meta(args)?;
            let req = RpcRequest::Acquire {
                resource,
                owner,
                mode,
                priority,
                ttl_secs,
                max_shared_readers,
                command,
                invocation_id: None,
                try_only: no_wait,
                meta,
                wait: !no_wait,
                wait_timeout_secs,
            };
            (req, !no_wait)
        }
        "governor_enqueue" => {
            let resource = req_str(args, "resource")?.to_string();
            let owner = req_str(args, "owner")?.to_string();
            let mode = opt_mode(args)?;
            let ttl_secs = opt_duration_secs(args, "ttl")?;
            let priority = args.get("priority").and_then(Value::as_i64).unwrap_or(0) as i32;
            let max_shared_readers = args.get("max").and_then(Value::as_u64).map(|v| v as usize);
            let command = opt_str(args, "command");
            let meta = opt_meta(args)?;
            (
                RpcRequest::Acquire {
                    resource,
                    owner,
                    mode,
                    priority,
                    ttl_secs,
                    max_shared_readers,
                    command,
                    invocation_id: None,
                    try_only: false,
                    meta,
                    wait: false,
                    wait_timeout_secs: None,
                },
                false,
            )
        }
        "governor_renew" => {
            let resource = req_str(args, "resource")?.to_string();
            let lease_id = req_str(args, "lease_id")?.to_string();
            let ttl_secs = opt_duration_secs(args, "ttl")?;
            (
                RpcRequest::Renew {
                    resource,
                    lease_id,
                    ttl_secs,
                },
                false,
            )
        }
        "governor_release" => {
            let resource = req_str(args, "resource")?.to_string();
            let lease_id = req_str(args, "lease_id")?.to_string();
            (RpcRequest::Release { resource, lease_id }, false)
        }
        "governor_verify" => {
            let resource = req_str(args, "resource")?.to_string();
            let fence = args
                .get("fence")
                .and_then(Value::as_u64)
                .ok_or_else(|| (-32602, "missing required integer parameter `fence`".into()))?;
            (
                RpcRequest::Verify {
                    resource,
                    fence: FenceToken(fence),
                },
                false,
            )
        }
        "governor_status" => {
            let resource = opt_str(args, "resource");
            (RpcRequest::Status { resource }, false)
        }
        "governor_queue_ls" => {
            let resource = req_str(args, "resource")?.to_string();
            (RpcRequest::QueueLs { resource }, false)
        }
        "governor_queue_bump" => {
            let resource = req_str(args, "resource")?.to_string();
            let owner = req_str(args, "owner")?.to_string();
            (RpcRequest::QueueBump { resource, owner }, false)
        }
        "governor_queue_reorder" => {
            let resource = req_str(args, "resource")?.to_string();
            let order = args
                .get("order")
                .and_then(Value::as_array)
                .ok_or_else(|| {
                    (
                        -32602,
                        "missing required array parameter `order` (list of owner strings)".into(),
                    )
                })?
                .iter()
                .map(|v| {
                    v.as_str()
                        .map(str::to_string)
                        .ok_or_else(|| (-32602, "`order` entries must be strings".to_string()))
                })
                .collect::<Result<Vec<_>, _>>()?;
            (RpcRequest::QueueReorder { resource, order }, false)
        }
        "governor_queue_cancel" => {
            let resource = req_str(args, "resource")?.to_string();
            let owner = req_str(args, "owner")?.to_string();
            (RpcRequest::QueueCancel { resource, owner }, false)
        }
        "governor_cancel" => {
            let resource = req_str(args, "resource")?.to_string();
            let lease_id = opt_str(args, "lease_id");
            let owner = opt_str(args, "owner");
            if lease_id.is_none() && owner.is_none() {
                return Err((
                    -32602,
                    "governor_cancel requires `lease_id` and/or `owner`".to_string(),
                ));
            }
            let reason = opt_str(args, "reason");
            (
                RpcRequest::CancelLease {
                    resource,
                    lease_id,
                    owner,
                    reason,
                },
                false,
            )
        }
        "governor_clear_dirty" => {
            let resource = req_str(args, "resource")?.to_string();
            (RpcRequest::ClearDirty { resource }, false)
        }
        "governor_next" => {
            let name = req_str(args, "resource")?.to_string();
            let count = args.get("count").and_then(Value::as_u64).unwrap_or(1);
            (RpcRequest::NextCounter { name, count }, false)
        }
        "governor_audit" => {
            let resource = opt_str(args, "resource");
            let limit = args.get("limit").and_then(Value::as_u64).unwrap_or(50) as usize;
            (RpcRequest::Audit { resource, limit }, false)
        }
        unknown => {
            return Err((-32602, format!("unknown tool `{unknown}`")));
        }
    };

    let outcome = if stream_acquire {
        client.acquire_streaming(&resp_res, |_| {}).await
    } else {
        client.request(&resp_res).await
    };

    match outcome {
        Ok(resp) => {
            let is_error = matches!(
                resp,
                RpcResponse::Error { .. } | RpcResponse::Verified { valid: false, .. }
            );
            Ok((resp, is_error))
        }
        Err(err) => Ok((
            RpcResponse::Error {
                code: "daemon_error".to_string(),
                message: err.to_string(),
            },
            true,
        )),
    }
}

fn tool_definitions() -> Value {
    json!([
        {
            "name": "governor_acquire",
            "description": "Acquire a lease on a resource or named resource pool (blocks until granted unless no_wait is true).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "resource": { "type": "string", "description": "Resource or pool name" },
                    "owner": { "type": "string", "description": "Logical owner/lane identifier" },
                    "mode": { "type": "string", "enum": ["exclusive", "shared"], "default": "exclusive" },
                    "ttl": { "type": "string", "description": "Lease TTL (e.g. '15m', '600')" },
                    "priority": { "type": "integer", "default": 0 },
                    "max": { "type": "integer", "description": "Optional shared reader cap" },
                    "no_wait": { "type": "boolean", "default": false },
                    "wait_timeout": { "type": "string", "description": "Max wait duration (e.g. '60s')" },
                    "command": { "type": "string", "description": "Optional non-sensitive label" },
                    "meta": { "type": "object", "additionalProperties": { "type": "string" } }
                },
                "required": ["resource", "owner"]
            }
        },
        {
            "name": "governor_enqueue",
            "description": "Join a resource or pool queue asynchronously without blocking.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "resource": { "type": "string" },
                    "owner": { "type": "string" },
                    "mode": { "type": "string", "enum": ["exclusive", "shared"], "default": "exclusive" },
                    "ttl": { "type": "string" },
                    "priority": { "type": "integer", "default": 0 },
                    "max": { "type": "integer" },
                    "command": { "type": "string" },
                    "meta": { "type": "object", "additionalProperties": { "type": "string" } }
                },
                "required": ["resource", "owner"]
            }
        },
        {
            "name": "governor_renew",
            "description": "Renew an active lease's TTL.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "resource": { "type": "string" },
                    "lease_id": { "type": "string" },
                    "ttl": { "type": "string" }
                },
                "required": ["resource", "lease_id"]
            }
        },
        {
            "name": "governor_release",
            "description": "Release an active lease (runs configured postcondition hook first).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "resource": { "type": "string" },
                    "lease_id": { "type": "string" }
                },
                "required": ["resource", "lease_id"]
            }
        },
        {
            "name": "governor_verify",
            "description": "Verify whether a monotonic fencing token is currently active on a resource.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "resource": { "type": "string" },
                    "fence": { "type": "integer", "minimum": 1 }
                },
                "required": ["resource", "fence"]
            }
        },
        {
            "name": "governor_status",
            "description": "Inspect active leases, pools, dirty/reaping states, fence counters, and queues.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "resource": { "type": "string", "description": "Optional resource or pool filter" }
                }
            }
        },
        {
            "name": "governor_queue_ls",
            "description": "List queued waiters for a resource or pool.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "resource": { "type": "string" }
                },
                "required": ["resource"]
            }
        },
        {
            "name": "governor_queue_bump",
            "description": "Bump a queued waiter to the front of a resource or pool queue (operator).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "resource": { "type": "string" },
                    "owner": { "type": "string" }
                },
                "required": ["resource", "owner"]
            }
        },
        {
            "name": "governor_queue_reorder",
            "description": "Reorder queued waiters on a resource or pool (operator).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "resource": { "type": "string" },
                    "order": { "type": "array", "items": { "type": "string" } }
                },
                "required": ["resource", "order"]
            }
        },
        {
            "name": "governor_queue_cancel",
            "description": "Remove a queued waiter from a resource or pool queue (operator).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "resource": { "type": "string" },
                    "owner": { "type": "string" }
                },
                "required": ["resource", "owner"]
            }
        },
        {
            "name": "governor_cancel",
            "description": "Cancel an active lease (strict PGID-only reaping) or queued waiter.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "resource": { "type": "string" },
                    "lease_id": { "type": "string" },
                    "owner": { "type": "string" },
                    "reason": { "type": "string" }
                },
                "required": ["resource"]
            }
        },
        {
            "name": "governor_clear_dirty",
            "description": "Clear a dirty quarantine on a resource after remediation (operator).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "resource": { "type": "string" }
                },
                "required": ["resource"]
            }
        },
        {
            "name": "governor_next",
            "description": "Allocate strictly monotonic counter IDs (atomically persisted).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "resource": { "type": "string", "description": "Counter namespace name" },
                    "count": { "type": "integer", "minimum": 1, "default": 1 }
                },
                "required": ["resource"]
            }
        },
        {
            "name": "governor_audit",
            "description": "Inspect recent append-only audit events.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "resource": { "type": "string" },
                    "limit": { "type": "integer", "default": 50 }
                }
            }
        }
    ])
}

#[cfg(test)]
mod tests {
    use super::*;
    use governor_core::GovernorConfig;
    use governor_daemon::{DaemonServer, resolve_runtime_paths};

    #[tokio::test]
    async fn mcp_stdio_duplex_roundtrip_initialize_list_and_call_tools() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("state").join("mcp.sock");
        let paths = resolve_runtime_paths(Some(&sock), &GovernorConfig::default());
        let daemon = DaemonServer::start_background(GovernorConfig::default(), paths.clone())
            .await
            .unwrap();
        let client = DaemonClient::new(&paths.socket_path);

        let (mut client_w, server_r) = tokio::io::duplex(8192);
        let (server_w, client_r) = tokio::io::duplex(8192);

        let server_task = tokio::spawn(async move {
            serve_mcp_io(client, BufReader::new(server_r), server_w)
                .await
                .unwrap();
        });

        let mut reader = BufReader::new(client_r);

        async fn rpc(
            w: &mut tokio::io::DuplexStream,
            r: &mut BufReader<tokio::io::DuplexStream>,
            msg: Value,
        ) -> Value {
            let mut s = serde_json::to_string(&msg).unwrap();
            s.push('\n');
            w.write_all(s.as_bytes()).await.unwrap();
            w.flush().await.unwrap();
            let mut line = String::new();
            r.read_line(&mut line).await.unwrap();
            serde_json::from_str(line.trim()).unwrap()
        }

        // 1. initialize
        let init = rpc(
            &mut client_w,
            &mut reader,
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": { "protocolVersion": "2024-11-05" }
            }),
        )
        .await;
        assert_eq!(init["result"]["serverInfo"]["name"], "governor");

        // 2. notifications/initialized produces NO response (verify next request matches id=2).
        client_w
            .write_all(b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n")
            .await
            .unwrap();
        client_w.flush().await.unwrap();

        // 3. tools/list returns all 14 tools.
        let list = rpc(
            &mut client_w,
            &mut reader,
            json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" }),
        )
        .await;
        assert_eq!(list["id"], 2);
        let tools = list["result"]["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 14);

        // 4. governor_acquire -> governor_verify -> governor_next -> governor_release -> governor_status
        let acq = rpc(
            &mut client_w,
            &mut reader,
            json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "governor_acquire",
                    "arguments": {
                        "resource": "mcp-db",
                        "owner": "lane:mcp",
                        "ttl": "5m",
                        "no_wait": true
                    }
                }
            }),
        )
        .await;
        assert_eq!(acq["result"]["isError"], false);
        let acq_body: Value =
            serde_json::from_str(acq["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        let lease_id = acq_body["lease"]["lease_id"].as_str().unwrap().to_string();
        let fence = acq_body["lease"]["fence"].as_u64().unwrap();
        assert_eq!(fence, 1);

        let ver = rpc(
            &mut client_w,
            &mut reader,
            json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "governor_verify",
                    "arguments": { "resource": "mcp-db", "fence": 1 }
                }
            }),
        )
        .await;
        assert_eq!(ver["result"]["isError"], false);

        let next = rpc(
            &mut client_w,
            &mut reader,
            json!({
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {
                    "name": "governor_next",
                    "arguments": { "resource": "ports", "count": 2 }
                }
            }),
        )
        .await;
        assert_eq!(next["result"]["isError"], false);
        let next_body: Value =
            serde_json::from_str(next["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(next_body["start"], 1);
        assert_eq!(next_body["end"], 2);

        let rel = rpc(
            &mut client_w,
            &mut reader,
            json!({
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": {
                    "name": "governor_release",
                    "arguments": { "resource": "mcp-db", "lease_id": lease_id }
                }
            }),
        )
        .await;
        assert_eq!(rel["result"]["isError"], false);

        drop(client_w);
        server_task.await.unwrap();
        daemon.shutdown().await.unwrap();
    }
}
