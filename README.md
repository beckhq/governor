# Governor

**Single-binary Rust shared-resource lease arbitrator, RW-lock queue, and fencing daemon for multi-agent swarms.**

Git worktrees isolate source files, but parallel coding agents still collide on everything worktrees cannot clone: giant native build checkouts (Chromium, AOSP, Unreal, Xcode), shared local databases (Postgres, SQLite integration fixtures), GUI/unlocked-console test runners, iOS/Android simulators, GPU slots, and release mutexes.

Governor replaces ad-hoc `flock` wrappers and expensive coordinator-LLM "traffic cop" ping-pong with deterministic **named-lane TTL leases**, **shared/exclusive RW locks**, **strictly monotonic fencing tokens**, **pluggable shell hooks**, and **strict PGID-only process reaping**.

> **Status:** Early `v0.1.0-dev` workspace scaffold. See [`ARCHITECTURE.md`](./ARCHITECTURE.md) for the crate boundaries and safety invariants.

---

## Two Adoption Tiers

### Tier 1 — Zero-Config Swim (`governor run`)
Works with **no config file**. Acquire a resource, heartbeat automatically across long runs, export fencing env vars, track the child's process group, and release cleanly on exit:

```bash
# Serialize exclusive access to a shared test database or native build checkout
governor run -r local-pg -- cargo test --test integration

# Allow concurrent read-only checks while blocking exclusive writers
governor run -r build-checkout --mode shared -- ./scripts/typecheck.sh
```

`governor run` exports `GOVERNOR_RESOURCE`, `GOVERNOR_LEASE_ID`, `GOVERNOR_FENCE`, `GOVERNOR_OWNER`, and `GOVERNOR_MODE` to the child process and isolates it in its own POSIX process group (`setpgid`) for safe PGID-only reaping on timeout or disconnect.

### Tier 2 — Power Dive (Multi-Turn Async Agent Leases)
Built for multi-turn agent lanes whose work spans multiple LLM turns, shell calls, and background jobs:

```bash
# Join the queue asynchronously (returns immediately with queue position or active lease)
governor enqueue -r build-checkout --owner lane:pr-412 --mode exclusive --ttl 15m --async --json

# Renew a lease across turns
governor renew -r build-checkout --lease "$LEASE_ID" --ttl 15m --json

# Guard build/test scripts against lapsed or stale holders (exits non-zero if fenced)
governor verify -r build-checkout --fence "$GOVERNOR_FENCE"

# Release cleanly (runs configured postcondition hook before handing off to next waiter)
governor release -r build-checkout --lease "$LEASE_ID" --json

# Coordinator priority controls (policy stays with you; mechanics stay with Governor)
governor queue bump -r build-checkout --owner lane:hotfix-99
governor queue reorder -r build-checkout --order lane:pr-410,lane:pr-412,lane:pr-415
governor status --json
```

---

## Core Design Principles

- **100% domain-agnostic:** Governor knows nothing about Chromium, Postgres, Xcode, Playwright, or your agent harness. Pre-grant checks, clean-tree postconditions, and push wakeups are user-configured shell hooks (`precondition`, `postcondition`, `on_grant`, `on_expire`).
- **Named-lane TTL leases:** Leases belong to logical owners (`--owner`), never fragile single-PID locks that break across multi-turn agent sessions.
- **RW locks with writer-starvation prevention:** Multiple `shared` readers run concurrently; once an `exclusive` waiter is queued, subsequent `shared` arrivals queue behind it.
- **Monotonic fencing tokens:** Every grant increments a durable `u64` counter persisted atomically before acknowledgment, so build/test wrappers can reject timed-out holders with `governor verify --fence N`.
- **Strict PGID-only reaping:** Cleanup signals only tracked child PIDs/PGIDs (`SIGTERM` -> grace -> `SIGKILL`). Governor never runs name-based `pkill` and never mutates build directories directly.
- **Append-only JSONL audit log:** Every queue, grant, renew, verify, expiry, reap, and release transition is logged for postmortems and throughput benchmarks.

---

## Optional Configuration (`governor.toml`)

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

[resources.build-checkout.hooks]
precondition = "./scripts/check-clean.sh"
postcondition = "./scripts/restore-main.sh"
on_grant = "./scripts/notify-lane.sh"
on_expire = "./scripts/on-expire.sh"
```

---

## Bundled Agent Skill

Governor ships an end-user agent skill at [`skills/governor/SKILL.md`](./skills/governor/SKILL.md) (printable via `governor skill print`) so coding agents can safely acquire, renew, verify, and release shared resources without colliding.

---

## Development

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

---

## License

MIT — see [`LICENSE`](./LICENSE).
