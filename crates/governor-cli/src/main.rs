mod bench;
mod mcp;
mod run;
mod skill;

use chrono::Utc;
use clap::{Parser, Subcommand, ValueEnum};
use governor_core::{
    AuditEvent, FenceToken, LeaseMode, PoolSnapshot, ResourceSnapshot, RpcRequest, RpcResponse,
    SecretString, format_duration_compact, parse_duration_secs,
};
use governor_daemon::{
    DaemonClient, DaemonServer, RuntimePaths, ensure_daemon_running, generate_token, load_config,
    load_token_from_file, resolve_runtime_paths_with_state_dir,
};
use skill::SkillTarget;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant};

#[derive(Debug, Parser)]
#[command(
    name = "governor",
    version,
    about = "Shared-resource lease arbitrator, RW-lock queue, and fencing daemon for multi-agent swarms"
)]
struct Cli {
    /// Emit machine-readable JSON output.
    #[arg(long, global = true)]
    json: bool,

    /// Path to optional governor.toml configuration file.
    #[arg(long, global = true, env = "GOVERNOR_CONFIG")]
    config: Option<PathBuf>,

    /// Path to the local daemon Unix domain socket.
    #[arg(long, global = true, env = "GOVERNOR_SOCKET")]
    socket: Option<PathBuf>,

    /// Explicit state directory override for engine state and audit logs.
    #[arg(long, global = true, env = "GOVERNOR_STATE_DIR")]
    state_dir: Option<PathBuf>,

    /// Remote Governor HTTP/HTTPS hub URL (disables local daemon auto-start).
    #[arg(long, global = true, env = "GOVERNOR_URL")]
    url: Option<String>,

    /// Bearer token for remote HTTP/HTTPS hub (prefer --token-file to keep secrets out of `ps`).
    #[arg(long, global = true, env = "GOVERNOR_TOKEN")]
    token: Option<String>,

    /// File containing bearer token for remote HTTP/HTTPS hub.
    #[arg(long, global = true, env = "GOVERNOR_TOKEN_FILE")]
    token_file: Option<PathBuf>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ModeArg {
    Shared,
    Exclusive,
}

impl From<ModeArg> for LeaseMode {
    fn from(value: ModeArg) -> Self {
        match value {
            ModeArg::Shared => LeaseMode::Shared,
            ModeArg::Exclusive => LeaseMode::Exclusive,
        }
    }
}

fn parse_duration_arg(raw: &str) -> Result<u64, String> {
    parse_duration_secs(raw).map_err(|e| e.to_string())
}

fn parse_nonzero_duration_arg(raw: &str) -> Result<u64, String> {
    let secs = parse_duration_secs(raw).map_err(|e| e.to_string())?;
    if secs == 0 {
        return Err("duration must be greater than 0s".to_string());
    }
    Ok(secs)
}

fn parse_meta_kv(raw: &str) -> Result<(String, String), String> {
    let Some((k, v)) = raw.split_once('=') else {
        return Err(format!("invalid --meta `{raw}`: expected KEY=VALUE"));
    };
    if k.trim().is_empty() {
        return Err(format!("invalid --meta `{raw}`: key cannot be empty"));
    }
    Ok((k.trim().to_string(), v.to_string()))
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Zero-config Tier 1 wrapper: acquire, heartbeat, export GOVERNOR_FENCE, reap PGID, release.
    Run {
        #[arg(short, long, alias = "pool")]
        resource: String,
        #[arg(long, value_enum, default_value_t = ModeArg::Exclusive)]
        mode: ModeArg,
        /// Zero-config counting semaphore cap for shared pools (e.g. --mode shared --max 2).
        #[arg(long)]
        max: Option<usize>,
        #[arg(long)]
        owner: Option<String>,
        /// Lease TTL (e.g. 10m, 90s, 600). Defaults to resource/daemon config.
        #[arg(long, alias = "ttl-secs", value_parser = parse_duration_arg)]
        ttl: Option<u64>,
        #[arg(long, default_value_t = 0)]
        priority: i32,
        /// Fail immediately (exit 75) without queueing if the resource is busy.
        #[arg(long)]
        no_wait: bool,
        /// Maximum time to wait in the queue before timing out (e.g. 60s, 5m).
        #[arg(long, value_parser = parse_duration_arg)]
        wait_timeout: Option<u64>,
        /// Hard monotonic wall-clock ceiling on child command runtime (e.g. 30s, 15m, 1h), independent of lease TTL heartbeats.
        #[arg(long, value_parser = parse_nonzero_duration_arg)]
        max_runtime: Option<u64>,
        /// Optional non-secret display label for `governor ls` (defaults to executable name only).
        #[arg(long)]
        label: Option<String>,
        /// Optional KEY=VALUE metadata exported to hooks as GOVERNOR_META_<KEY>.
        #[arg(long = "meta", value_parser = parse_meta_kv)]
        meta: Vec<(String, String)>,
        #[arg(last = true, required = true)]
        cmd: Vec<String>,
    },
    /// Acquire a named-lane lease (blocks until granted unless --no-wait is set).
    Acquire {
        #[arg(short, long, alias = "pool")]
        resource: String,
        #[arg(long)]
        owner: String,
        #[arg(long, value_enum, default_value_t = ModeArg::Exclusive)]
        mode: ModeArg,
        #[arg(long)]
        max: Option<usize>,
        #[arg(long, alias = "ttl-secs", value_parser = parse_duration_arg)]
        ttl: Option<u64>,
        #[arg(long, default_value_t = 0)]
        priority: i32,
        /// Fail immediately (exit 75) without queueing if the resource is busy.
        #[arg(long)]
        no_wait: bool,
        #[arg(long, value_parser = parse_duration_arg)]
        wait_timeout: Option<u64>,
        #[arg(long)]
        command: Option<String>,
        #[arg(long = "meta", value_parser = parse_meta_kv)]
        meta: Vec<(String, String)>,
    },
    /// Join a resource queue asynchronously without blocking the caller.
    Enqueue {
        #[arg(short, long, alias = "pool")]
        resource: String,
        #[arg(long)]
        owner: String,
        #[arg(long, value_enum, default_value_t = ModeArg::Exclusive)]
        mode: ModeArg,
        #[arg(long)]
        max: Option<usize>,
        #[arg(long, alias = "ttl-secs", value_parser = parse_duration_arg)]
        ttl: Option<u64>,
        #[arg(long, default_value_t = 0)]
        priority: i32,
        #[arg(long = "async")]
        r#async: bool,
        #[arg(long)]
        command: Option<String>,
        #[arg(long = "meta", value_parser = parse_meta_kv)]
        meta: Vec<(String, String)>,
    },
    /// Renew an active lease TTL.
    Renew {
        #[arg(short, long)]
        resource: String,
        #[arg(long)]
        lease: String,
        #[arg(long, alias = "ttl-secs", value_parser = parse_duration_arg)]
        ttl: Option<u64>,
    },
    /// Release an active lease (running configured postcondition hooks first).
    Release {
        #[arg(short, long)]
        resource: String,
        #[arg(long)]
        lease: String,
    },
    /// Cancel an active lease (strict PGID-only kill + release) or queued waiter.
    Cancel {
        #[arg(short, long)]
        resource: String,
        #[arg(long)]
        lease: Option<String>,
        #[arg(long)]
        owner: Option<String>,
        #[arg(long)]
        reason: Option<String>,
    },
    /// Verify a fencing token is currently active on a resource (exit 0 = valid, 1 = fenced).
    Verify {
        #[arg(short, long)]
        resource: String,
        #[arg(long)]
        fence: u64,
    },
    /// Inspect active leases, fencing counters, commands, and waiter queues.
    #[command(visible_alias = "ls")]
    Status {
        #[arg(short, long, alias = "pool")]
        resource: Option<String>,
    },
    /// Coordinator queue management (list, bump, reorder, cancel).
    Queue {
        #[command(subcommand)]
        action: QueueCommand,
    },
    /// Clear a dirty resource quarantine after manual remediation.
    ClearDirty {
        #[arg(short, long)]
        resource: String,
    },
    /// Allocate strictly monotonic counter IDs (atomically persisted).
    Next {
        #[arg(short, long)]
        resource: String,
        #[arg(long, default_value_t = 1)]
        count: u64,
        /// Optional zero-pad width for plain-text output (e.g. --width 4 -> 0001).
        #[arg(long)]
        width: Option<usize>,
    },
    /// Inspect append-only JSONL audit history.
    Audit {
        #[arg(short, long)]
        resource: Option<String>,
        #[arg(long, default_value_t = 50)]
        limit: usize,
    },
    /// Manage bearer tokens for remote HTTP/HTTPS access.
    Token {
        #[command(subcommand)]
        action: TokenCommand,
    },
    /// Manage the local Governor daemon.
    Daemon {
        #[command(subcommand)]
        action: DaemonCommand,
    },
    /// Run a thin stdio JSON-RPC 2.0 MCP server delegating to the local or remote Governor daemon.
    Mcp,
    /// Print (or open) the embedded Obsidian Studio web console URL.
    Ui {
        /// Open the console URL in the default browser.
        #[arg(long)]
        open: bool,
    },
    /// Run the built-in multi-worker shared-resource contention benchmark.
    Bench {
        #[arg(long, default_value_t = 6)]
        workers: usize,
        #[arg(long, default_value_t = 12)]
        iterations: usize,
        #[arg(long, default_value_t = 15)]
        work_ms: u64,
        #[arg(long, default_value_t = 2)]
        shared_max: usize,
    },
    /// Print or install the bundled end-user agent skill (`skills/governor/SKILL.md`).
    Skill {
        #[command(subcommand)]
        action: SkillCommand,
    },
}

#[derive(Debug, Subcommand)]
enum QueueCommand {
    Ls {
        #[arg(short, long, alias = "pool")]
        resource: String,
    },
    Bump {
        #[arg(short, long, alias = "pool")]
        resource: String,
        #[arg(long)]
        owner: String,
    },
    Reorder {
        #[arg(short, long, alias = "pool")]
        resource: String,
        #[arg(long, value_delimiter = ',')]
        order: Vec<String>,
    },
    Cancel {
        #[arg(short, long, alias = "pool")]
        resource: String,
        #[arg(long)]
        owner: String,
    },
}

#[derive(Debug, Subcommand)]
enum TokenCommand {
    /// Generate a cryptographically random bearer token (`gov_<base64url>`).
    Generate,
}

#[derive(Debug, Subcommand)]
enum DaemonCommand {
    Start {
        /// Run the daemon in the foreground instead of detaching.
        #[arg(long)]
        foreground: bool,
    },
    Stop,
    Status,
    /// Live-reload governor.toml policies, pools, hooks, and auth tokens without dropping active leases.
    Reload,
}

#[derive(Debug, Subcommand)]
enum SkillCommand {
    /// Print the bundled SKILL.md to stdout.
    Print,
    /// Install the bundled SKILL.md for local coding agents.
    Install {
        #[arg(long, value_enum, default_value_t = SkillTarget::All)]
        target: SkillTarget,
        /// Optional custom destination root directory.
        #[arg(long)]
        dir: Option<PathBuf>,
    },
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();

    match &cli.command {
        Command::Skill {
            action: SkillCommand::Print,
        } => return skill::print_skill(cli.json),
        Command::Skill {
            action: SkillCommand::Install { target, dir },
        } => return skill::install_skill(*target, dir.as_deref(), cli.json),
        Command::Token {
            action: TokenCommand::Generate,
        } => match generate_token() {
            Ok(tok) => {
                if cli.json {
                    println!("{}", serde_json::json!({ "token": tok.expose() }));
                } else {
                    println!("{}", tok.expose());
                }
                return ExitCode::SUCCESS;
            }
            Err(err) => {
                print_error(cli.json, "token_generate_failed", &err.to_string());
                return ExitCode::from(1);
            }
        },
        Command::Bench {
            workers,
            iterations,
            work_ms,
            shared_max,
        } => return bench::run_bench(*workers, *iterations, *work_ms, *shared_max, cli.json).await,
        _ => {}
    }

    let remote_url = cli.url.clone();
    let remote_token = cli.token.clone();
    let remote_token_file = cli.token_file.clone();

    let (config, loaded_config_path) = match load_config(cli.config.as_deref()) {
        Ok(pair) => pair,
        Err(err) => {
            print_error(cli.json, "config_error", &err.to_string());
            return ExitCode::from(1);
        }
    };
    let paths = resolve_runtime_paths_with_state_dir(
        cli.socket.as_deref(),
        cli.state_dir.as_deref(),
        &config,
    );

    match cli.command {
        Command::Daemon { action } => match action {
            DaemonCommand::Start { foreground } => {
                if remote_url.is_some() {
                    print_error(
                        cli.json,
                        "invalid_arguments",
                        "cannot run `daemon start` with --url / GOVERNOR_URL set",
                    );
                    return ExitCode::from(2);
                }
                if foreground {
                    match DaemonServer::bind_with_config_path(config, loaded_config_path, paths)
                        .await
                    {
                        Ok(server) => {
                            if let Err(err) = server.run_with_signals().await {
                                print_error(cli.json, "daemon_error", &err.to_string());
                                return ExitCode::from(1);
                            }
                            ExitCode::SUCCESS
                        }
                        Err(err) => {
                            print_error(cli.json, "daemon_start_failed", &err.to_string());
                            ExitCode::from(1)
                        }
                    }
                } else {
                    match ensure_daemon_running(
                        &paths.socket_path,
                        Some(&paths.state_dir),
                        loaded_config_path.as_deref(),
                    )
                    .await
                    {
                        Ok(client) => match client.ping().await {
                            Ok(resp) => print_response(cli.json, resp),
                            Err(err) => {
                                print_error(cli.json, "daemon_error", &err.to_string());
                                ExitCode::from(1)
                            }
                        },
                        Err(err) => {
                            print_error(cli.json, "daemon_start_failed", &err.to_string());
                            ExitCode::from(1)
                        }
                    }
                }
            }
            DaemonCommand::Stop => {
                let client = match build_client(
                    remote_url.as_deref(),
                    remote_token.as_deref(),
                    remote_token_file.as_deref(),
                    &paths,
                    loaded_config_path.as_deref(),
                    false,
                )
                .await
                {
                    Ok(c) => c,
                    Err(err) => {
                        print_error(cli.json, "client_error", &err);
                        return ExitCode::from(1);
                    }
                };
                match client.request(&RpcRequest::Shutdown).await {
                    Ok(RpcResponse::ShuttingDown) => {
                        let deadline = Instant::now() + Duration::from_secs(3);
                        while Instant::now() < deadline && client.ping().await.is_ok() {
                            tokio::time::sleep(Duration::from_millis(25)).await;
                        }
                        print_response(cli.json, RpcResponse::ShuttingDown)
                    }
                    Ok(other) => print_response(cli.json, other),
                    Err(err) => {
                        print_error(cli.json, "daemon_not_running", &err.to_string());
                        ExitCode::from(1)
                    }
                }
            }
            DaemonCommand::Status => {
                let client = match build_client(
                    remote_url.as_deref(),
                    remote_token.as_deref(),
                    remote_token_file.as_deref(),
                    &paths,
                    loaded_config_path.as_deref(),
                    false,
                )
                .await
                {
                    Ok(c) => c,
                    Err(err) => {
                        print_error(cli.json, "client_error", &err);
                        return ExitCode::from(1);
                    }
                };
                match client.ping().await {
                    Ok(resp) => print_response(cli.json, resp),
                    Err(_) => {
                        if cli.json {
                            println!(
                                "{}",
                                serde_json::json!({
                                    "running": false,
                                    "endpoint": client.endpoint_label(),
                                    "socket": paths.socket_path.display().to_string(),
                                    "state_dir": paths.state_dir.display().to_string(),
                                })
                            );
                        } else {
                            println!("daemon: stopped (endpoint: {})", client.endpoint_label());
                        }
                        ExitCode::from(1)
                    }
                }
            }
            DaemonCommand::Reload => {
                let client = match build_client(
                    remote_url.as_deref(),
                    remote_token.as_deref(),
                    remote_token_file.as_deref(),
                    &paths,
                    loaded_config_path.as_deref(),
                    false,
                )
                .await
                {
                    Ok(c) => c,
                    Err(err) => {
                        print_error(cli.json, "client_error", &err);
                        return ExitCode::from(1);
                    }
                };
                send_and_print(&client, &RpcRequest::ReloadConfig, cli.json).await
            }
        },
        Command::Run {
            resource,
            mode,
            max,
            owner,
            ttl,
            priority,
            no_wait,
            wait_timeout,
            max_runtime,
            label,
            meta,
            cmd,
        } => {
            let client = match build_client(
                remote_url.as_deref(),
                remote_token.as_deref(),
                remote_token_file.as_deref(),
                &paths,
                loaded_config_path.as_deref(),
                true,
            )
            .await
            {
                Ok(c) => c,
                Err(err) => {
                    print_error(cli.json, "daemon_start_failed", &err);
                    return ExitCode::from(1);
                }
            };
            let owner = owner.unwrap_or_else(|| {
                format!(
                    "run:{}:{}",
                    std::process::id(),
                    Utc::now().timestamp_millis()
                )
            });
            run::execute_run(
                &client,
                &config,
                run::RunOptions {
                    resource,
                    mode: mode.into(),
                    max_shared_readers: max,
                    owner,
                    ttl_secs: ttl,
                    priority,
                    no_wait,
                    wait_timeout_secs: wait_timeout,
                    max_runtime_secs: max_runtime,
                    label,
                    meta: meta.into_iter().collect::<BTreeMap<_, _>>(),
                    cmd,
                    json: cli.json,
                },
            )
            .await
        }
        Command::Acquire {
            resource,
            owner,
            mode,
            max,
            ttl,
            priority,
            no_wait,
            wait_timeout,
            command,
            meta,
        } => {
            let client = match build_client(
                remote_url.as_deref(),
                remote_token.as_deref(),
                remote_token_file.as_deref(),
                &paths,
                loaded_config_path.as_deref(),
                true,
            )
            .await
            {
                Ok(c) => c,
                Err(err) => {
                    print_error(cli.json, "daemon_start_failed", &err);
                    return ExitCode::from(1);
                }
            };
            let req = RpcRequest::Acquire {
                resource: resource.clone(),
                owner,
                mode: mode.into(),
                priority,
                ttl_secs: ttl,
                max_shared_readers: max,
                command,
                invocation_id: None,
                try_only: no_wait,
                meta: meta.into_iter().collect(),
                wait: !no_wait,
                wait_timeout_secs: wait_timeout,
            };
            let resp = if no_wait {
                client.request(&req).await
            } else {
                let quiet_json = cli.json;
                client
                    .acquire_streaming(&req, move |pos| {
                        if !quiet_json {
                            eprintln!(
                                "governor: queued for `{resource}` (position {pos}), waiting..."
                            );
                        }
                    })
                    .await
            };
            match resp {
                Ok(r) => print_response(cli.json, r),
                Err(err) => {
                    print_error(cli.json, "daemon_error", &err.to_string());
                    ExitCode::from(1)
                }
            }
        }
        Command::Enqueue {
            resource,
            owner,
            mode,
            max,
            ttl,
            priority,
            r#async: _,
            command,
            meta,
        } => {
            let client = match build_client(
                remote_url.as_deref(),
                remote_token.as_deref(),
                remote_token_file.as_deref(),
                &paths,
                loaded_config_path.as_deref(),
                true,
            )
            .await
            {
                Ok(c) => c,
                Err(err) => {
                    print_error(cli.json, "daemon_start_failed", &err);
                    return ExitCode::from(1);
                }
            };
            let req = RpcRequest::Acquire {
                resource,
                owner,
                mode: mode.into(),
                priority,
                ttl_secs: ttl,
                max_shared_readers: max,
                command,
                invocation_id: None,
                try_only: false,
                meta: meta.into_iter().collect(),
                wait: false,
                wait_timeout_secs: None,
            };
            send_and_print(&client, &req, cli.json).await
        }
        Command::Renew {
            resource,
            lease,
            ttl,
        } => {
            let client = match build_client(
                remote_url.as_deref(),
                remote_token.as_deref(),
                remote_token_file.as_deref(),
                &paths,
                loaded_config_path.as_deref(),
                false,
            )
            .await
            {
                Ok(c) => c,
                Err(err) => {
                    print_error(cli.json, "client_error", &err);
                    return ExitCode::from(1);
                }
            };
            send_and_print(
                &client,
                &RpcRequest::Renew {
                    resource,
                    lease_id: lease,
                    ttl_secs: ttl,
                },
                cli.json,
            )
            .await
        }
        Command::Release { resource, lease } => {
            let client = match build_client(
                remote_url.as_deref(),
                remote_token.as_deref(),
                remote_token_file.as_deref(),
                &paths,
                loaded_config_path.as_deref(),
                false,
            )
            .await
            {
                Ok(c) => c,
                Err(err) => {
                    print_error(cli.json, "client_error", &err);
                    return ExitCode::from(1);
                }
            };
            send_and_print(
                &client,
                &RpcRequest::Release {
                    resource,
                    lease_id: lease,
                },
                cli.json,
            )
            .await
        }
        Command::Cancel {
            resource,
            lease,
            owner,
            reason,
        } => {
            if lease.is_none() && owner.is_none() {
                print_error(
                    cli.json,
                    "invalid_arguments",
                    "cancel requires --lease <ID> and/or --owner <OWNER>",
                );
                return ExitCode::from(2);
            }
            let client = match build_client(
                remote_url.as_deref(),
                remote_token.as_deref(),
                remote_token_file.as_deref(),
                &paths,
                loaded_config_path.as_deref(),
                false,
            )
            .await
            {
                Ok(c) => c,
                Err(err) => {
                    print_error(cli.json, "client_error", &err);
                    return ExitCode::from(1);
                }
            };
            send_and_print(
                &client,
                &RpcRequest::CancelLease {
                    resource,
                    lease_id: lease,
                    owner,
                    reason,
                },
                cli.json,
            )
            .await
        }
        Command::Verify { resource, fence } => {
            let client = match build_client(
                remote_url.as_deref(),
                remote_token.as_deref(),
                remote_token_file.as_deref(),
                &paths,
                loaded_config_path.as_deref(),
                false,
            )
            .await
            {
                Ok(c) => c,
                Err(err) => {
                    print_error(cli.json, "verify_failed", &err);
                    return ExitCode::from(1);
                }
            };
            match client
                .request(&RpcRequest::Verify {
                    resource,
                    fence: FenceToken(fence),
                })
                .await
            {
                Ok(RpcResponse::Verified {
                    resource,
                    fence,
                    valid,
                }) => {
                    if cli.json {
                        println!(
                            "{}",
                            serde_json::json!({
                                "resource": resource,
                                "fence": fence,
                                "valid": valid,
                            })
                        );
                    } else if valid {
                        println!("valid: `{resource}` fence {fence} is active");
                    } else {
                        eprintln!("fenced: `{resource}` fence {fence} is not active");
                    }
                    if valid {
                        ExitCode::SUCCESS
                    } else {
                        ExitCode::from(1)
                    }
                }
                Ok(other) => print_response(cli.json, other),
                Err(err) => {
                    print_error(cli.json, "verify_failed", &err.to_string());
                    ExitCode::from(1)
                }
            }
        }
        Command::Status { resource } => {
            let client = match build_client(
                remote_url.as_deref(),
                remote_token.as_deref(),
                remote_token_file.as_deref(),
                &paths,
                loaded_config_path.as_deref(),
                true,
            )
            .await
            {
                Ok(c) => c,
                Err(err) => {
                    print_error(cli.json, "daemon_start_failed", &err);
                    return ExitCode::from(1);
                }
            };
            send_and_print(&client, &RpcRequest::Status { resource }, cli.json).await
        }
        Command::Queue { action } => {
            let client = match build_client(
                remote_url.as_deref(),
                remote_token.as_deref(),
                remote_token_file.as_deref(),
                &paths,
                loaded_config_path.as_deref(),
                true,
            )
            .await
            {
                Ok(c) => c,
                Err(err) => {
                    print_error(cli.json, "daemon_start_failed", &err);
                    return ExitCode::from(1);
                }
            };
            let req = match action {
                QueueCommand::Ls { resource } => RpcRequest::QueueLs { resource },
                QueueCommand::Bump { resource, owner } => RpcRequest::QueueBump { resource, owner },
                QueueCommand::Reorder { resource, order } => {
                    RpcRequest::QueueReorder { resource, order }
                }
                QueueCommand::Cancel { resource, owner } => {
                    RpcRequest::QueueCancel { resource, owner }
                }
            };
            send_and_print(&client, &req, cli.json).await
        }
        Command::ClearDirty { resource } => {
            let client = match build_client(
                remote_url.as_deref(),
                remote_token.as_deref(),
                remote_token_file.as_deref(),
                &paths,
                loaded_config_path.as_deref(),
                false,
            )
            .await
            {
                Ok(c) => c,
                Err(err) => {
                    print_error(cli.json, "client_error", &err);
                    return ExitCode::from(1);
                }
            };
            send_and_print(&client, &RpcRequest::ClearDirty { resource }, cli.json).await
        }
        Command::Next {
            resource,
            count,
            width,
        } => {
            let client = match build_client(
                remote_url.as_deref(),
                remote_token.as_deref(),
                remote_token_file.as_deref(),
                &paths,
                loaded_config_path.as_deref(),
                true,
            )
            .await
            {
                Ok(c) => c,
                Err(err) => {
                    print_error(cli.json, "daemon_start_failed", &err);
                    return ExitCode::from(1);
                }
            };
            match client
                .request(&RpcRequest::NextCounter {
                    name: resource,
                    count,
                })
                .await
            {
                Ok(RpcResponse::CounterAllocated {
                    name,
                    start,
                    end,
                    count,
                }) => {
                    if cli.json {
                        print_response(
                            true,
                            RpcResponse::CounterAllocated {
                                name,
                                start,
                                end,
                                count,
                            },
                        )
                    } else {
                        let w = width.unwrap_or(0);
                        for v in start..=end {
                            if w > 0 {
                                println!("{v:0>w$}");
                            } else {
                                println!("{v}");
                            }
                        }
                        ExitCode::SUCCESS
                    }
                }
                Ok(other) => print_response(cli.json, other),
                Err(err) => {
                    print_error(cli.json, "daemon_error", &err.to_string());
                    ExitCode::from(1)
                }
            }
        }
        Command::Audit { resource, limit } => {
            let client = match build_client(
                remote_url.as_deref(),
                remote_token.as_deref(),
                remote_token_file.as_deref(),
                &paths,
                loaded_config_path.as_deref(),
                true,
            )
            .await
            {
                Ok(c) => c,
                Err(err) => {
                    print_error(cli.json, "daemon_start_failed", &err);
                    return ExitCode::from(1);
                }
            };
            send_and_print(&client, &RpcRequest::Audit { resource, limit }, cli.json).await
        }
        Command::Mcp => {
            let client = match build_client(
                remote_url.as_deref(),
                remote_token.as_deref(),
                remote_token_file.as_deref(),
                &paths,
                loaded_config_path.as_deref(),
                true,
            )
            .await
            {
                Ok(c) => c,
                Err(err) => {
                    eprintln!("governor mcp: failed to connect to daemon: {err}");
                    return ExitCode::from(1);
                }
            };
            mcp::run_mcp_stdio(client).await
        }
        Command::Ui { open } => {
            let resolved_url = if let Some(url) = remote_url.as_deref() {
                Some(url.trim_end_matches('/').to_string())
            } else {
                let client = DaemonClient::new(&paths.socket_path);
                match client.ping().await {
                    Ok(RpcResponse::Pong {
                        http_listen: Some(listen),
                        ..
                    }) => Some(format_console_url(
                        &listen,
                        config.daemon.http.tls_cert.is_some(),
                    )),
                    _ => config.daemon.http.listen.as_deref().map(|listen| {
                        format_console_url(listen, config.daemon.http.tls_cert.is_some())
                    }),
                }
            };

            let Some(url) = resolved_url else {
                print_error(
                    cli.json,
                    "http_disabled",
                    "HTTP console is not enabled; set `[daemon.http] listen = \"127.0.0.1:7420\"` in governor.toml or pass --url",
                );
                return ExitCode::from(1);
            };

            if open {
                open_in_browser(&url);
            }

            if cli.json {
                println!("{}", serde_json::json!({ "url": url, "opened": open }));
            } else {
                println!("{url}");
            }
            ExitCode::SUCCESS
        }
        Command::Skill { .. } | Command::Bench { .. } | Command::Token { .. } => {
            unreachable!("handled above")
        }
    }
}

fn format_console_url(listen: &str, tls: bool) -> String {
    if listen.starts_with("http://") || listen.starts_with("https://") {
        listen.trim_end_matches('/').to_string()
    } else {
        let scheme = if tls { "https" } else { "http" };
        format!("{scheme}://{listen}")
    }
}

fn open_in_browser(url: &str) {
    #[cfg(target_os = "macos")]
    {
        let _ = std::process::Command::new("open").arg(url).spawn();
    }
    #[cfg(target_os = "linux")]
    {
        let _ = std::process::Command::new("xdg-open").arg(url).spawn();
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = url;
    }
}

/// Resolves a unified UDS or HTTP/HTTPS `DaemonClient`.
/// Never lazy-auto-starts a local daemon when `remote_url` (`--url` / `GOVERNOR_URL`) is set.
async fn build_client(
    remote_url: Option<&str>,
    token_inline: Option<&str>,
    token_file: Option<&Path>,
    paths: &RuntimePaths,
    config_path: Option<&Path>,
    auto_start_local: bool,
) -> Result<DaemonClient, String> {
    if let Some(url) = remote_url {
        let token = if let Some(path) = token_file {
            Some(load_token_from_file(path).map_err(|e| e.to_string())?)
        } else {
            token_inline
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| SecretString::new(s.to_string()))
        };
        return DaemonClient::new_http(url, token).map_err(|e| e.to_string());
    }
    if auto_start_local {
        ensure_daemon_running(&paths.socket_path, Some(&paths.state_dir), config_path)
            .await
            .map_err(|e| e.to_string())
    } else {
        Ok(DaemonClient::new(&paths.socket_path))
    }
}

async fn send_and_print(client: &DaemonClient, req: &RpcRequest, json: bool) -> ExitCode {
    match client.request(req).await {
        Ok(resp) => print_response(json, resp),
        Err(err) => {
            print_error(json, "daemon_error", &err.to_string());
            ExitCode::from(1)
        }
    }
}

fn print_error(json: bool, code: &str, message: &str) {
    if json {
        eprintln!(
            "{}",
            serde_json::json!({
                "type": "error",
                "code": code,
                "message": message,
            })
        );
    } else {
        eprintln!("governor: {message}");
    }
}

fn print_response(json: bool, resp: RpcResponse) -> ExitCode {
    let is_error = matches!(resp, RpcResponse::Error { .. });
    let is_busy = matches!(resp, RpcResponse::Busy { .. });
    if json {
        let out = serde_json::to_string_pretty(&resp).expect("rpc response serializes");
        if is_error {
            eprintln!("{out}");
            return ExitCode::from(1);
        }
        if is_busy {
            eprintln!("{out}");
            return ExitCode::from(75);
        }
        println!("{out}");
        return ExitCode::SUCCESS;
    }

    match resp {
        RpcResponse::Pong {
            pid,
            version,
            socket,
            state_dir,
            uptime_secs,
            http_listen,
        } => {
            println!("daemon: running (pid {pid}, v{version}, uptime {uptime_secs}s)");
            println!("socket: {socket}");
            println!("state:  {state_dir}");
            if let Some(listen) = http_listen {
                println!("http:   {listen}");
            }
        }
        RpcResponse::ShuttingDown => {
            println!("daemon: stopped");
        }
        RpcResponse::ConfigReloaded {
            config_path,
            resources_count,
            pools_count,
            warnings,
        } => {
            println!(
                "reloaded config{} (resources={resources_count}, pools={pools_count})",
                config_path
                    .as_deref()
                    .map(|p| format!(" `{p}`"))
                    .unwrap_or_default()
            );
            for w in warnings {
                eprintln!("governor: warning: {w}");
            }
        }
        RpcResponse::CounterAllocated {
            name,
            start,
            end,
            count,
        } => {
            println!("allocated `{name}` start={start} end={end} count={count}");
        }
        RpcResponse::Granted { lease } => {
            let pool_str = lease
                .pool
                .as_deref()
                .map(|p| format!(" pool={p}"))
                .unwrap_or_default();
            println!(
                "granted `{}`{pool_str} lease={} owner={} mode={} fence={} expires={}",
                lease.resource,
                lease.lease_id,
                lease.owner,
                lease.mode,
                lease.fence,
                lease.expires_at.to_rfc3339()
            );
        }
        RpcResponse::Queued { position, waiter } => {
            println!(
                "queued `{}` owner={} mode={} position={position}",
                waiter.resource, waiter.owner, waiter.mode
            );
        }
        RpcResponse::Busy {
            resource,
            queue_len,
        } => {
            eprintln!("busy `{resource}` (queue_len={queue_len})");
            return ExitCode::from(75);
        }
        RpcResponse::Renewed { lease } => {
            println!(
                "renewed `{}` lease={} fence={} expires={}",
                lease.resource,
                lease.lease_id,
                lease.fence,
                lease.expires_at.to_rfc3339()
            );
        }
        RpcResponse::Released {
            resource,
            lease_id,
            promoted_count,
        } => {
            println!("released `{resource}` lease={lease_id} promoted={promoted_count}");
        }
        RpcResponse::Cancelled {
            resource,
            owner,
            lease_id,
            reaped_pgids,
        } => {
            println!(
                "cancelled `{resource}` owner={} lease={} reaped_pgids={reaped_pgids:?}",
                owner.as_deref().unwrap_or("-"),
                lease_id.as_deref().unwrap_or("-")
            );
        }
        RpcResponse::PgidAttached {
            resource,
            lease_id,
            pgid,
        } => {
            println!("attached pgid={pgid} to `{resource}` lease={lease_id}");
        }
        RpcResponse::Verified {
            resource,
            fence,
            valid,
        } => {
            println!("verify `{resource}` fence={fence} valid={valid}");
            if !valid {
                return ExitCode::from(1);
            }
        }
        RpcResponse::Status { resources, pools } => {
            print_status_table(&resources, &pools);
        }
        RpcResponse::Queue { resource, waiters } => {
            if waiters.is_empty() {
                println!("queue `{resource}`: empty");
            } else {
                println!(
                    "{:<4} {:<24} {:<10} {:<8} {:<10} COMMAND",
                    "POS", "OWNER", "MODE", "PRIO", "WAIT"
                );
                let now = Utc::now();
                for (idx, w) in waiters.iter().enumerate() {
                    let wait = format_duration_compact((now - w.enqueued_at).num_seconds());
                    println!(
                        "{:<4} {:<24} {:<10} {:<8} {:<10} {}",
                        idx,
                        w.owner,
                        w.mode,
                        w.priority,
                        wait,
                        w.command.as_deref().unwrap_or("-")
                    );
                }
            }
        }
        RpcResponse::Ok { message } => {
            println!("{message}");
        }
        RpcResponse::DirtyCleared {
            resource,
            promoted_count,
        } => {
            println!("cleared dirty state on `{resource}` (promoted={promoted_count})");
        }
        RpcResponse::Audit { events } => {
            print_audit_table(&events);
        }
        RpcResponse::Error { message, .. } => {
            eprintln!("governor: {message}");
            return ExitCode::from(1);
        }
    }

    ExitCode::SUCCESS
}

fn print_status_table(resources: &[ResourceSnapshot], pools: &[PoolSnapshot]) {
    if resources.is_empty() && pools.is_empty() {
        println!("no active or known resources");
        return;
    }

    if !pools.is_empty() {
        println!("{:<18} {:<20} {:<10} MEMBERS", "POOL", "STRATEGY", "QUEUED");
        for p in pools {
            println!(
                "{:<18} {:<20} {:<10} {}",
                p.pool,
                p.strategy,
                p.queue.len(),
                p.members.join(", ")
            );
            if !p.queue.is_empty() {
                let owners: Vec<String> = p
                    .queue
                    .iter()
                    .enumerate()
                    .map(|(i, w)| format!("{i}:{}({})", w.owner, w.mode))
                    .collect();
                println!("  pool queue [{}]: {}", p.pool, owners.join(", "));
            }
        }
        if !resources.is_empty() {
            println!();
        }
    }

    if resources.is_empty() {
        return;
    }

    let now = Utc::now();
    println!(
        "{:<18} {:<14} {:<22} {:<10} {:<8} {:<8} {:<7} COMMAND",
        "RESOURCE", "STATUS", "OWNER", "MODE", "AGE", "TTL", "FENCE"
    );
    for snap in resources {
        if snap.active_leases.is_empty() {
            let note = snap
                .dirty_reason
                .as_deref()
                .map(|r| format!("dirty: {r}"))
                .unwrap_or_else(|| {
                    if snap.queue.is_empty() {
                        "-".to_string()
                    } else {
                        format!("queued: {}", snap.queue.len())
                    }
                });
            println!(
                "{:<18} {:<14} {:<22} {:<10} {:<8} {:<8} {:<7} {}",
                snap.resource, snap.status, "-", "-", "-", "-", snap.last_fence, note
            );
        } else {
            for lease in &snap.active_leases {
                let age = format_duration_compact((now - lease.granted_at).num_seconds());
                let ttl_left = format_duration_compact((lease.expires_at - now).num_seconds());
                let cmd = lease.command.as_deref().unwrap_or("-");
                println!(
                    "{:<18} {:<14} {:<22} {:<10} {:<8} {:<8} {:<7} {}",
                    snap.resource,
                    snap.status,
                    lease.owner,
                    lease.mode,
                    age,
                    ttl_left,
                    lease.fence,
                    cmd
                );
            }
        }
        if !snap.queue.is_empty() {
            let owners: Vec<String> = snap
                .queue
                .iter()
                .enumerate()
                .map(|(i, w)| format!("{i}:{}({})", w.owner, w.mode))
                .collect();
            println!("  queue [{}]: {}", snap.resource, owners.join(", "));
        }
    }
}

fn print_audit_table(events: &[AuditEvent]) {
    if events.is_empty() {
        println!("no audit events");
        return;
    }
    println!(
        "{:<24} {:<16} {:<18} {:<20} {:<7} DETAIL",
        "TIMESTAMP", "RESOURCE", "EVENT", "OWNER", "FENCE"
    );
    for ev in events {
        let kind = serde_json::to_value(&ev.kind)
            .ok()
            .and_then(|v| v.as_str().map(String::from))
            .unwrap_or_else(|| format!("{:?}", ev.kind));
        let fence = ev
            .fence
            .map(|f| f.to_string())
            .unwrap_or_else(|| "-".to_string());
        println!(
            "{:<24} {:<16} {:<18} {:<20} {:<7} {}",
            ev.timestamp.format("%Y-%m-%dT%H:%M:%SZ"),
            ev.resource,
            kind,
            ev.owner.as_deref().unwrap_or("-"),
            fence,
            ev.detail.as_deref().unwrap_or("-")
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_tier1_run_command_with_max_and_ttl() {
        let cli = Cli::try_parse_from([
            "governor", "run", "-r", "local-pg", "--mode", "shared", "--max", "2", "--ttl", "15m",
            "--label", "db-tests", "--meta", "pr=991", "--", "cargo", "test",
        ])
        .unwrap();

        match cli.command {
            Command::Run {
                resource,
                mode,
                max,
                ttl,
                label,
                meta,
                cmd,
                ..
            } => {
                assert_eq!(resource, "local-pg");
                assert_eq!(LeaseMode::from(mode), LeaseMode::Shared);
                assert_eq!(max, Some(2));
                assert_eq!(ttl, Some(900));
                assert_eq!(label.as_deref(), Some("db-tests"));
                assert_eq!(meta, vec![("pr".to_string(), "991".to_string())]);
                assert_eq!(cmd, vec!["cargo", "test"]);
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn parses_tier2_enqueue_verify_cancel_ls_and_reorder() {
        let cli = Cli::try_parse_from([
            "governor",
            "--json",
            "enqueue",
            "-r",
            "build-tree",
            "--owner",
            "lane:pr-42",
            "--ttl",
            "20m",
            "--async",
        ])
        .unwrap();
        assert!(cli.json);
        assert!(matches!(
            cli.command,
            Command::Enqueue {
                r#async: true,
                ttl: Some(1200),
                ..
            }
        ));

        let verify =
            Cli::try_parse_from(["governor", "verify", "-r", "build-tree", "--fence", "7"])
                .unwrap();
        assert!(matches!(verify.command, Command::Verify { fence: 7, .. }));

        let ls = Cli::try_parse_from(["governor", "ls"]).unwrap();
        assert!(matches!(ls.command, Command::Status { resource: None }));

        let cancel = Cli::try_parse_from([
            "governor",
            "cancel",
            "-r",
            "build-tree",
            "--owner",
            "lane:pr-42",
        ])
        .unwrap();
        assert!(matches!(cancel.command, Command::Cancel { .. }));

        let reorder = Cli::try_parse_from([
            "governor",
            "queue",
            "reorder",
            "-r",
            "build-tree",
            "--order",
            "lane-a,lane-b,lane-c",
        ])
        .unwrap();
        match reorder.command {
            Command::Queue {
                action: QueueCommand::Reorder { order, .. },
            } => assert_eq!(order, vec!["lane-a", "lane-b", "lane-c"]),
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn bundled_skill_contains_frontmatter() {
        assert!(skill::BUNDLED_SKILL.starts_with("---\nname: governor\n"));
    }

    #[test]
    fn parses_v02_commands_pools_next_token_reload_mcp_ui_and_remote_flags() {
        let next = Cli::try_parse_from([
            "governor", "next", "-r", "ports", "--count", "3", "--width", "4",
        ])
        .unwrap();
        assert!(matches!(
            next.command,
            Command::Next {
                count: 3,
                width: Some(4),
                ..
            }
        ));

        let reload = Cli::try_parse_from([
            "governor",
            "--url",
            "http://127.0.0.1:7420",
            "--token-file",
            "/tmp/op.tok",
            "daemon",
            "reload",
        ])
        .unwrap();
        assert_eq!(reload.url.as_deref(), Some("http://127.0.0.1:7420"));
        assert!(matches!(
            reload.command,
            Command::Daemon {
                action: DaemonCommand::Reload
            }
        ));

        let tok = Cli::try_parse_from(["governor", "token", "generate"]).unwrap();
        assert!(matches!(
            tok.command,
            Command::Token {
                action: TokenCommand::Generate
            }
        ));

        let mcp = Cli::try_parse_from(["governor", "mcp"]).unwrap();
        assert!(matches!(mcp.command, Command::Mcp));

        let ui = Cli::try_parse_from(["governor", "ui"]).unwrap();
        assert!(matches!(ui.command, Command::Ui { open: false }));

        let pool_acq = Cli::try_parse_from([
            "governor", "acquire", "--pool", "ios-sims", "--owner", "lane:1",
        ])
        .unwrap();
        assert!(matches!(pool_acq.command, Command::Acquire { .. }));

        let run_max = Cli::try_parse_from([
            "governor",
            "run",
            "-r",
            "build-box",
            "--max-runtime",
            "15m",
            "--",
            "true",
        ])
        .unwrap();
        assert!(matches!(
            run_max.command,
            Command::Run {
                max_runtime: Some(900),
                ..
            }
        ));

        let run_zero = Cli::try_parse_from([
            "governor",
            "run",
            "-r",
            "build-box",
            "--max-runtime",
            "0s",
            "--",
            "true",
        ]);
        assert!(run_zero.is_err(), "--max-runtime 0s must be rejected");
    }
}
