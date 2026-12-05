# AGENTS.md — Governor Engineering Rules

`governor` is a single-binary Rust shared-resource lease arbitrator, RW-lock queue, and fencing daemon for multi-agent swarms, licensed under the MIT license.

## Non-Negotiable Rules

1. **Git Identity & Clean OSS History**
   - Commit strictly as the repository owner's configured git author.
   - **Never** add `Co-Authored-By`, `Generated-by`, or any AI attribution trailer to commit messages, PR descriptions, comments, or docs.
   - **Never** commit personal machine hostnames, local user home paths, Tailscale tailnet domains, personal email addresses, secrets, tokens, or internal planning/scratch notes.
   - Keep `main` always green (all formatting, lint, and test gates must pass before merging or pushing).

2. **Quality & Verification Gates**
   - Build & test: `cargo fmt --all -- --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace`
   - Default test suite must run completely offline with deterministic injected clocks and fixtures (no flaky sleeps, no live network calls).
   - Gate any privileged, OS-process-reaping, or destructive integration tests behind an explicit opt-in environment variable (`GOVERNOR_INTEGRATION_TESTS=1`).

3. **Security, Filesystem & Safety Hygiene**
   - Wrap all credentials, tokens, and keys in `governor_core::SecretString` so they never appear in logs, `Debug`/`Display`, errors, or JSON output.
   - Write private state files and sockets atomically (`write` -> `fsync` -> `rename`) with mode `0600` inside `0700` directories.
   - Use constant-time comparison (`subtle::ConstantTimeEq`) for auth tokens/keys.
   - **Domain-agnostic core:** Never hardcode repository-specific, build-system-specific, or agent-harness-specific logic inside Governor. All domain checks belong in user-configured shell hooks (`precondition`, `postcondition`, `on_grant`, `on_expire`).
   - **Strict PID/PGID-only reaping:** Reap only recorded child PIDs/PGIDs (`SIGTERM` -> grace -> `SIGKILL`). Never pattern-match process names (`pkill`) and never mutate build directories directly.
   - **Monotonic fencing tokens:** Persist fence counters atomically before acknowledging grants so daemon restarts never regress or duplicate a fence token.

4. **Architecture Boundaries**
   - `crates/governor-core`: Pure domain types, config schema, `Clock` trait, `SecretString`, and audit/protocol types. No socket servers, subprocess execution, or storage I/O.
   - `crates/governor-engine`: Pure deterministic RW-lock queue, TTL lease, fencing, and dirty-state machine using injected `Clock`. Zero filesystem, network, or OS process I/O.
   - `crates/governor-daemon`: Unix domain socket IPC server/client, atomic `0600`/`0700` state persistence, append-only JSONL audit log, PGID process-group reaper, and bounded shell hook runner.
   - `crates/governor-cli`: Single `governor` binary (`run`, `acquire`, `enqueue`, `renew`, `release`, `verify`, `status`, `queue`, `clear-dirty`, `audit`, `daemon`, `bench`, `skill`) with `--json` output.
   - `skills/governor/SKILL.md`: End-user agent skill kept in sync with CLI commands and flags.
