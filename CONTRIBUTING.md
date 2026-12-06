# Contributing to Governor

Thank you for your interest in contributing to `governor` — a single-binary Rust shared-resource lease arbitrator, RW-lock queue, and fencing daemon for multi-agent swarms.

## Prerequisites

- **Rust (stable, Edition 2024):** Install via [rustup](https://rustup.rs/) with `rustfmt` and `clippy` components.
- **Node.js (optional):** Used to syntax-check the embedded zero-CDN web console (`node --check web/dist/app.js`).

## Workspace Architecture & Boundaries

Keep crate boundaries strict when making changes:

- **`crates/governor-core`:** Pure domain types, `governor.toml` config schema & validation, `Clock` trait (`SystemClock`, `FakeClock`), `SecretString`, duration parser, and RPC/audit protocol types. No socket servers, subprocess execution, or storage I/O.
- **`crates/governor-engine`:** Pure deterministic RW-lock queue, named resource pools, TTL leases, monotonic fencing & counters, stall tracking, and dirty-state machine driven by an injected `Clock`. Zero filesystem, network, or OS process I/O.
- **`crates/governor-daemon`:** Unix domain socket IPC server/client, optional HTTP/HTTPS (`axum` + `rustls`) & SSE server/client, atomic `0600`/`0700` state persistence, append-only JSONL audit log, host-aware PGID process-group reaper, bounded shell hook runner, and embedded web console assets.
- **`crates/governor-cli`:** Single `governor` binary (`run`, `acquire`, `enqueue`, `renew`, `release`, `cancel`, `verify`, `status`/`ls`, `queue`, `clear-dirty`, `next`, `audit`, `daemon`, `token`, `mcp`, `ui`, `bench`, `skill`) with `--json` output.
- **`skills/governor/SKILL.md`:** End-user agent skill kept in sync with CLI commands and flags.
- **`web/dist/`:** Self-contained, zero-CDN embedded web console assets compiled into the binary via `rust-embed`.

## Verification Gates

Every pull request must pass all formatting, lint, test, and asset checks before merging:

```bash
# Format check
cargo fmt --all -- --check

# Clippy lint (warnings denied)
cargo clippy --workspace --all-targets -- -D warnings

# Offline deterministic unit + E2E test suite
cargo test --workspace

# Embedded web console JS syntax check (when Node.js is installed)
node --check web/dist/app.js
```

### Opt-In OS Process-Reaping Tests

Tests that spawn and signal real POSIX process groups are gated behind `#[ignore]` and `GOVERNOR_INTEGRATION_TESTS=1` so the default test suite remains fast and deterministic:

```bash
GOVERNOR_INTEGRATION_TESTS=1 cargo test --workspace -- --ignored
```

## Engineering & Safety Invariants

1. **Domain-agnostic core:** Never hardcode repository-specific, build-system-specific, or agent-harness-specific logic into Governor. Domain checks belong in user-configured shell hooks (`precondition`, `postcondition`, `on_grant`, `on_expire`, `on_dirty`, `on_postcondition_fail`, `stall_check`, `on_stall`).
2. **Deterministic offline tests:** Use injected `FakeClock` instances and temporary directories in tests. Avoid wall-clock `sleep` dependencies and live network calls.
3. **Strict PGID-only reaping:** Reap only recorded child PGIDs (`SIGTERM` -> grace -> `SIGKILL`) with boot-time and live leader start-time verification. Never pattern-match process names (`pkill`).
4. **Monotonic fencing & counters:** Persist state atomically (`write` -> `fsync` -> `rename`, mode `0600` in `0700` directories) before acknowledging grants or counter allocations, with full rollback if persistence fails.
5. **Secret hygiene:** Wrap credentials and tokens in `governor_core::SecretString`, compare tokens in constant time (`subtle::ConstantTimeEq`), and never echo raw secret values in logs, `Debug`/`Display`, JSON responses, or TOML parse errors.
6. **Clean repository hygiene:** Never commit personal hostnames, local user home paths, private network domains, secrets, or scratch notes.

## Commit Style

Use [Conventional Commits](https://www.conventionalcommits.org/) with concise, imperative subjects:

- `feat(cli): add --max-runtime monotonic ceiling to governor run`
- `fix(daemon): preserve pool metadata through remote PGID quarantine`
- `docs: update hook environment variable reference`
- `test(engine): cover overlapping pool writer fairness`

## Pull Requests

1. Fork or branch from `main` with a focused scope.
2. Add targeted offline tests covering new behavior or bug fixes.
3. Update `README.md`, `ARCHITECTURE.md`, and `skills/governor/SKILL.md` whenever CLI flags, config schema, or behavior change.
4. Confirm all verification gates pass cleanly before opening a PR.
