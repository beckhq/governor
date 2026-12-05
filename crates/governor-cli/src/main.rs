use clap::{Parser, Subcommand, ValueEnum};
use governor_core::LeaseMode;
use std::process::ExitCode;

const BUNDLED_SKILL: &str = include_str!("../../../skills/governor/SKILL.md");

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
    config: Option<String>,

    /// Path to the local daemon Unix domain socket.
    #[arg(long, global = true, env = "GOVERNOR_SOCKET")]
    socket: Option<String>,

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

#[derive(Debug, Subcommand)]
enum Command {
    /// Zero-config Tier 1 wrapper: acquire, heartbeat, export GOVERNOR_FENCE, reap PGID, release.
    Run {
        #[arg(short, long)]
        resource: String,
        #[arg(long, value_enum, default_value_t = ModeArg::Exclusive)]
        mode: ModeArg,
        #[arg(long)]
        owner: Option<String>,
        #[arg(long, default_value_t = 600)]
        ttl_secs: u64,
        #[arg(long, default_value_t = 0)]
        priority: i32,
        #[arg(last = true, required = true)]
        cmd: Vec<String>,
    },
    /// Acquire a named-lane lease (blocks until granted unless --no-wait is set).
    Acquire {
        #[arg(short, long)]
        resource: String,
        #[arg(long)]
        owner: String,
        #[arg(long, value_enum, default_value_t = ModeArg::Exclusive)]
        mode: ModeArg,
        #[arg(long, default_value_t = 600)]
        ttl_secs: u64,
        #[arg(long, default_value_t = 0)]
        priority: i32,
        #[arg(long)]
        no_wait: bool,
    },
    /// Join a resource queue asynchronously without blocking the caller.
    Enqueue {
        #[arg(short, long)]
        resource: String,
        #[arg(long)]
        owner: String,
        #[arg(long, value_enum, default_value_t = ModeArg::Exclusive)]
        mode: ModeArg,
        #[arg(long, default_value_t = 600)]
        ttl_secs: u64,
        #[arg(long, default_value_t = 0)]
        priority: i32,
        #[arg(long = "async")]
        r#async: bool,
    },
    /// Renew an active lease TTL.
    Renew {
        #[arg(short, long)]
        resource: String,
        #[arg(long)]
        lease: String,
        #[arg(long, default_value_t = 600)]
        ttl_secs: u64,
    },
    /// Release an active lease (running configured postcondition hooks first).
    Release {
        #[arg(short, long)]
        resource: String,
        #[arg(long)]
        lease: String,
    },
    /// Verify a fencing token is currently active on a resource (exit 0 = valid, 1 = fenced).
    Verify {
        #[arg(short, long)]
        resource: String,
        #[arg(long)]
        fence: u64,
    },
    /// Inspect active leases, fencing counters, and waiter queues.
    Status {
        #[arg(short, long)]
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
    /// Inspect append-only JSONL audit history.
    Audit {
        #[arg(short, long)]
        resource: Option<String>,
        #[arg(long, default_value_t = 50)]
        limit: usize,
    },
    /// Manage the local Governor daemon.
    Daemon {
        #[command(subcommand)]
        action: DaemonCommand,
    },
    /// Run the built-in multi-worker shared-resource contention benchmark.
    Bench {
        #[arg(long, default_value_t = 6)]
        workers: usize,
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
        #[arg(short, long)]
        resource: String,
    },
    Bump {
        #[arg(short, long)]
        resource: String,
        #[arg(long)]
        owner: String,
    },
    Reorder {
        #[arg(short, long)]
        resource: String,
        #[arg(long, value_delimiter = ',')]
        order: Vec<String>,
    },
    Cancel {
        #[arg(short, long)]
        resource: String,
        #[arg(long)]
        owner: String,
    },
}

#[derive(Debug, Subcommand)]
enum DaemonCommand {
    Start,
    Stop,
    Status,
}

#[derive(Debug, Subcommand)]
enum SkillCommand {
    /// Print the bundled SKILL.md to stdout.
    Print,
}

fn main() -> ExitCode {
    let cli = Cli::parse();

    match cli.command {
        Command::Skill {
            action: SkillCommand::Print,
        } => {
            if cli.json {
                let payload = serde_json::json!({
                    "name": "governor",
                    "content": BUNDLED_SKILL,
                });
                println!("{payload}");
            } else {
                print!("{BUNDLED_SKILL}");
            }
            ExitCode::SUCCESS
        }
        other => {
            let cmd_name = format!("{other:?}");
            if cli.json {
                let payload = serde_json::json!({
                    "status": "unimplemented",
                    "message": "Daemon IPC runtime is scheduled for Phase 1 implementation.",
                    "command": cmd_name,
                });
                eprintln!("{payload}");
            } else {
                eprintln!(
                    "governor: daemon IPC runtime is scheduled for Phase 1 implementation ({cmd_name})"
                );
            }
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_tier1_run_command() {
        let cli = Cli::try_parse_from([
            "governor", "run", "-r", "local-pg", "--mode", "shared", "--", "cargo", "test",
        ])
        .unwrap();

        match cli.command {
            Command::Run {
                resource,
                mode,
                cmd,
                ..
            } => {
                assert_eq!(resource, "local-pg");
                assert_eq!(LeaseMode::from(mode), LeaseMode::Shared);
                assert_eq!(cmd, vec!["cargo", "test"]);
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn parses_tier2_enqueue_and_verify_and_reorder() {
        let cli = Cli::try_parse_from([
            "governor",
            "--json",
            "enqueue",
            "-r",
            "build-tree",
            "--owner",
            "lane:pr-42",
            "--async",
        ])
        .unwrap();
        assert!(cli.json);
        assert!(matches!(
            cli.command,
            Command::Enqueue { r#async: true, .. }
        ));

        let verify =
            Cli::try_parse_from(["governor", "verify", "-r", "build-tree", "--fence", "7"])
                .unwrap();
        assert!(matches!(verify.command, Command::Verify { fence: 7, .. }));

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
        assert!(BUNDLED_SKILL.starts_with("---\nname: governor\n"));
    }
}
