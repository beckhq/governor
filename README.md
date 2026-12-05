# Governor

**Single-binary Rust shared-resource lease arbitrator, RW-lock queue, and fencing daemon for multi-agent swarms.**

Git worktrees isolate source files, but parallel coding agents still collide on everything worktrees cannot clone: giant native build checkouts (Chromium, AOSP, Unreal, Xcode), shared local databases (Postgres, SQLite integration fixtures), GUI/unlocked-console test runners, iOS/Android simulators, GPU slots, CPU-heavy test pools, and release mutexes.

Governor replaces ad-hoc `flock` wrappers and expensive coordinator-LLM "traffic cop" ping-pong with deterministic **named-lane TTL leases**, **shared/exclusive RW locks**, **zero-config `--max N` counting semaphores**, **strictly monotonic fencing tokens**, **pluggable shell hooks**, and **strict PGID-only process reaping**.

> **Status:** `v0.1.1` hardened local daemon (Unix domain socket IPC, `flock` single-daemon state lock, atomic `0600`/`0700` state + JSONL audit store, boot/start-time verified PGID-only reaper with durable reap barrier, bounded shell hook runner, CLI + built-in `governor bench`). See [`ARCHITECTURE.md`](./ARCHITECTURE.md) for crate boundaries and safety invariants.

---

## Two Adoption Tiers

### Tier 1 — Zero-Config Swim (`governor run`)
Works with **no config file**. If the local daemon is not running, the CLI transparently auto-starts it over `~/.local/state/governor/governor.sock`:

```bash
# Serialize exclusive access to a shared test database or native build checkout
governor run -r local-pg -- cargo test --test integration

# Zero-config counting semaphore: cap concurrent CPU/test storms on one host
governor run -r cpu-heavy --mode shared --max 2 -- pnpm test:db

# Allow concurrent read-only checks while blocking exclusive writers
governor run -r build-checkout --mode shared -- ./scripts/typecheck.sh

# Fail fast or bound wait time in the queue
governor run -r build-checkout --wait-timeout 60s -- make check
```

`governor run` automatically heartbeats/renews the lease across long runs (and fails closed by stopping the child PGID if the lease is lost or expires), exports `GOVERNOR_RESOURCE`, `GOVERNOR_LEASE_ID`, `GOVERNOR_FENCE`, `GOVERNOR_OWNER`, and `GOVERNOR_MODE` into the child environment, isolates the child in its own POSIX process group (`setpgid`), registers the PGID (with boot/start-time identity) with the daemon, reaps only that PGID on timeout/signal/cancellation, and runs any configured `postcondition` hook before releasing cleanly. Only the executable basename is recorded in daemon state by default (pass `--label <name>` to attach a custom non-sensitive label), and `--no-wait` returns exit code `75` immediately without enqueueing when the resource is busy.

### Tier 2 — Power Dive (Multi-Turn Async Agent Leases)
Built for multi-turn agent lanes whose work spans multiple LLM turns, shell calls, and background jobs:

```bash
# Join the queue asynchronously (returns immediately with queue position or active lease)
governor enqueue -r build-checkout --owner lane:pr-412 --mode exclusive --ttl 15m --async --json

# Or block until granted (with optional hook metadata exported as GOVERNOR_META_*)
governor acquire -r build-checkout --owner lane:pr-412 --mode exclusive --ttl 15m --meta pr=412 --json

# Renew a lease across turns
governor renew -r build-checkout --lease "$LEASE_ID" --ttl 15m --json

# Guard build/test scripts against lapsed or stale holders (exit 0 = valid, exit 1 = fenced)
governor verify -r build-checkout --fence "$GOVERNOR_FENCE"

# Release cleanly (runs configured postcondition hook before handing off to next waiter)
governor release -r build-checkout --lease "$LEASE_ID" --json

# Cancel an active lease (strict PGID-only reaping + release) or queued waiter
governor cancel -r build-checkout --owner lane:pr-412 --reason "superseded" --json

# Coordinator priority controls & inspection
governor ls
governor status --json
governor queue ls -r build-checkout --json
governor queue bump -r build-checkout --owner lane:hotfix-99
governor queue reorder -r build-checkout --order lane:pr-410,lane:pr-412,lane:pr-415
governor queue cancel -r build-checkout --owner lane:pr-415
governor clear-dirty -r build-checkout
governor audit -r build-checkout --limit 50 --json
governor daemon status --json
```

---

## Core Design Principles

- **100% domain-agnostic:** Governor knows nothing about Chromium, Postgres, Xcode, Playwright, or your agent harness. Pre-grant checks, clean-tree postconditions, and push wakeups are user-configured shell hooks (`precondition`, `postcondition`, `on_grant`, `on_expire`).
- **Named-lane TTL leases:** Leases belong to logical owners (`--owner`), never fragile single-PID locks that break across multi-turn agent sessions.
- **RW locks with writer-starvation prevention:** Multiple `shared` readers run concurrently (optionally bounded by `--max N` or `max_shared_readers`); once an `exclusive` waiter is queued, subsequent `shared` arrivals queue behind it.
- **Monotonic fencing tokens:** Every grant increments a durable `u64` counter persisted atomically before acknowledgment, so build/test wrappers can reject timed-out holders with `governor verify --fence N`.
- **Fail-closed postconditions & expiry quarantine:** Failed `postcondition` hooks — or expired/cancelled `exclusive` leases on resources with `postcondition` / `quarantine_on_expire = true` — quarantine the resource as `Dirty` until remediated (`governor clear-dirty`).
- **Strict PGID-only reaping:** Cleanup signals only tracked child PIDs/PGIDs (`SIGTERM` -> grace -> `SIGKILL`). Governor never runs name-based `pkill` and never mutates build directories directly.
- **Append-only JSONL audit log:** Every queue, grant, renew, verify, expiry, reap, cancel, and release transition is logged for postmortems and throughput benchmarks.

---

## Optional Configuration (`governor.toml`)

Discovery order: `--config` / `GOVERNOR_CONFIG` -> `./governor.toml` -> `~/.config/governor/governor.toml` -> zero-config defaults.

```toml
[daemon]
socket = "~/.local/state/governor/governor.sock"
state_dir = "~/.local/state/governor"
sweep_interval_ms = 500
default_ttl = "10m"
max_ttl = "60m"
reap_grace = "10s"

[resources.build-checkout]
description = "Shared native build checkout"
default_ttl = "20m"
max_ttl = "45m"
max_shared_readers = 8
reap_grace = "15s"
hook_timeout = "120s"
# quarantine_on_expire defaults to true whenever a postcondition hook is configured

[resources.build-checkout.hooks]
precondition = "./scripts/check-clean.sh"
postcondition = "./scripts/restore-main.sh"
on_grant = "./scripts/notify-lane.sh"
on_expire = "./scripts/on-expire.sh"
```

---

## Built-In Local Contention Benchmark

Reproduce the multi-worker contention benchmark on any machine:

```bash
governor bench --workers 6
governor bench --workers 6 --json
```

`governor bench` runs `N` parallel workers contending on a shared multi-file transactional fixture + CPU workload without Governor vs. with Governor (through the real UDS daemon and `verify --fence` gate), plus a `--mode shared --max 2` bounded-pool check, reporting lost updates, torn reads/corruptions, collision rate, wall time, and peak RSS.

---

## Bundled Agent Skill

Governor ships an end-user agent skill at [`skills/governor/SKILL.md`](./skills/governor/SKILL.md):

```bash
governor skill print
governor skill install
```

---

## Development

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# Optional OS process-group reaping integration test
GOVERNOR_INTEGRATION_TESTS=1 cargo test --workspace -- --ignored
```

---

## License

MIT — see [`LICENSE`](./LICENSE).
