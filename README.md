# Governor

**Single-binary Rust shared-resource lease arbitrator, RW-lock queue, and fencing daemon for multi-agent swarms.**

Git worktrees isolate source files, but parallel coding agents still collide on everything worktrees cannot clone: giant native build checkouts (Chromium, AOSP, Unreal, Xcode), shared local databases (Postgres, SQLite integration fixtures), GUI/unlocked-console test runners, iOS/Android simulators, GPU slots, CPU-heavy test pools, and release mutexes.

Governor replaces ad-hoc `flock` wrappers and expensive coordinator-LLM "traffic cop" ping-pong with deterministic **named-lane TTL leases**, **named resource pools with per-member metadata**, **shared/exclusive RW locks**, **zero-config `--max N` counting semaphores**, **strictly monotonic fencing tokens & counters**, **watchdog & lifecycle shell hooks**, **live config reload**, **optional HTTP/HTTPS + SSE multi-host hub with role-scoped bearer auth**, **thin stdio MCP server**, **embedded zero-CDN Obsidian Studio web console**, and **strict PGID-only process reaping**.

> **Status:** `v0.2.0` — local UDS + optional HTTP/HTTPS multi-host hub, named resource pools (`[pools.*]`), live reload (`daemon reload` / `SIGHUP`), watchdog hooks (`on_dirty`, `on_postcondition_fail`, `stall_check`, `on_stall`), monotonic counters (`governor next`), role-scoped bearer auth (`read`/`worker`/`operator`), `governor mcp` (`stdio`), and embedded web console (`governor ui`). See [`ARCHITECTURE.md`](./ARCHITECTURE.md) for crate boundaries and safety invariants.

---

## Two Adoption Tiers

### Tier 1 — Zero-Config Swim (`governor run`)
Works with **no config file**. If the local daemon is not running, the CLI transparently auto-starts it over `~/.local/state/governor/governor.sock` (auto-start is never triggered when `--url` / `GOVERNOR_URL` is set):

```bash
# Serialize exclusive access to a shared test database or native build checkout
governor run -r local-pg -- cargo test --test integration

# Acquire any healthy member from a named resource pool (exports GOVERNOR_POOL + GOVERNOR_RESOURCE_META_*)
governor run -r ios-sims -- ./scripts/run-ui-tests.sh

# Zero-config counting semaphore: cap concurrent CPU/test storms on one host
governor run -r cpu-heavy --mode shared --max 2 -- pnpm test:db

# Allow concurrent read-only checks while blocking exclusive writers
governor run -r build-checkout --mode shared -- ./scripts/typecheck.sh

# Fail fast, bound queue wait time, or enforce a hard child wall-clock ceiling (exit 124)
governor run -r build-checkout --wait-timeout 60s --max-runtime 15m -- make check
```

`governor run` automatically heartbeats/renews the lease across long runs (and fails closed by stopping the child PGID if the lease is lost or expires), supports an optional `--max-runtime <dur>` monotonic wall-clock ceiling independent of lease TTL heartbeats (reaping the child PGID, cancelling the lease, and exiting `124` on timeout), exports `GOVERNOR_RESOURCE`, `GOVERNOR_LEASE_ID`, `GOVERNOR_FENCE`, `GOVERNOR_OWNER`, `GOVERNOR_MODE`, plus `GOVERNOR_POOL` and `GOVERNOR_RESOURCE_META_<KEY>` (for pool/resource member metadata) into the child environment, isolates the child in its own POSIX process group (`setpgid`), registers the PGID (with boot/start-time and `host_id` identity) with the daemon, reaps only that PGID on timeout/signal/cancellation, and runs any configured `postcondition` hook before releasing cleanly. Only the executable basename is recorded in daemon state by default (pass `--label <name>` to attach a custom non-sensitive label), and `--no-wait` returns exit code `75` immediately without enqueueing when the resource is busy.

### Tier 2 — Power Dive (Multi-Turn Async Agent Leases, Pools & Counters)
Built for multi-turn agent lanes whose work spans multiple LLM turns, shell calls, and background jobs:

```bash
# Join a resource or pool queue asynchronously (returns immediately with queue position or active lease)
governor enqueue -r build-checkout --owner lane:pr-412 --mode exclusive --ttl 15m --async --json

# Or block until granted (works seamlessly with named pools via -r/--pool and optional --meta KEY=VALUE)
governor acquire -r ios-sims --owner lane:pr-412 --mode exclusive --ttl 15m --meta pr=412 --json

# Renew a lease across turns (resets idle stall clock)
governor renew -r sim-1 --lease "$LEASE_ID" --ttl 15m --json

# Guard build/test scripts against lapsed or stale holders (exit 0 = valid, exit 1 = fenced)
governor verify -r sim-1 --fence "$GOVERNOR_FENCE"

# Release cleanly (runs configured postcondition hook before handing off to next waiter)
governor release -r sim-1 --lease "$LEASE_ID" --json

# Cancel an active lease (strict PGID-only reaping + release) or queued waiter
governor cancel -r ios-sims --owner lane:pr-412 --reason "superseded" --json

# Allocate strictly monotonic persisted counter IDs (ports, schema numbers, build IDs)
governor next -r test-port --count 2 --width 4

# Coordinator priority controls, live reload & inspection
governor ls
governor status --json
governor queue ls -r ios-sims --json
governor queue bump -r ios-sims --owner lane:hotfix-99
governor queue reorder -r ios-sims --order lane:pr-410,lane:pr-412,lane:pr-415
governor queue cancel -r ios-sims --owner lane:pr-415
governor clear-dirty -r sim-1
governor audit -r sim-1 --limit 50 --json
governor daemon status --json
governor daemon reload
```

---

## Multi-Host HTTP/HTTPS Hub, MCP & Web Console

### Remote Multi-Host Access (`--url` / `GOVERNOR_URL`)
Enable `[daemon.http]` and `[[auth.tokens]]` on a central hub daemon to arbitrate resources across multiple machines over HTTP or HTTPS (loopback behind a reverse proxy or native TLS with `tls_cert` + `tls_key`):

```bash
# Generate a CSPRNG bearer token (`gov_<base64url>`)
governor token generate > ~/.config/governor/worker.token
chmod 600 ~/.config/governor/worker.token

# Run commands against a remote hub (prefer --token-file so secrets stay out of `ps`)
export GOVERNOR_URL="https://hub.example.internal:7420"
export GOVERNOR_TOKEN_FILE="$HOME/.config/governor/worker.token"
governor run -r gpu-pool -- ./scripts/train.sh
```

- **Hard security guard:** Binding any non-loopback address refuses to start unless at least one `[[auth.tokens]]` entry is configured (and live reload refuses to strip all tokens while bound non-loopback).
- **Role scoping (`read`, `worker`, `operator`):** `read` allows inspection (`status`, `queue ls`, `audit`, `verify`, `ping`); `worker` adds `acquire`, `enqueue`, `renew`, `release`, `attach-pgid`, `next`, and own-lease cancellation; `operator` adds `clear-dirty`, queue `bump`/`reorder`/`cancel`, cross-owner `cancel`, `daemon reload`, and `daemon stop`.
- **Cross-host PGID safety:** `AttachPgid` tags each host's `host_id`; the hub never calls `killpg` on a remote host's PGID, while remote `governor run` processes reap their own local child PGID immediately on heartbeat/lease loss.

### Thin `governor mcp` (`stdio` JSON-RPC 2.0)
Expose Governor directly to MCP-capable coding agents over `stdio` (delegating to either local UDS or remote `GOVERNOR_URL`):

```bash
governor mcp
```

Provides 14 tools: `governor_acquire`, `governor_enqueue`, `governor_renew`, `governor_release`, `governor_verify`, `governor_status`, `governor_queue_ls`, `governor_queue_bump`, `governor_queue_reorder`, `governor_queue_cancel`, `governor_cancel`, `governor_clear_dirty`, `governor_next`, and `governor_audit`.

### Embedded Obsidian Studio Web Console (`governor ui`)
When `[daemon.http]` is enabled, Governor serves a zero-CDN, single-binary embedded web console at `/` with strict `Content-Security-Policy: default-src 'self'`, live pools & member slot cards, ticking TTL bars, waiter queues, live SSE audit stream (`/v1/events`), and an Operator Unlock modal (session-only token storage):

```bash
governor ui        # Print console URL
governor ui --open # Open in default browser
```

---

## Optional Configuration (`governor.toml`)

Discovery order: `--config` / `GOVERNOR_CONFIG` -> `./governor.toml` -> `~/.config/governor/governor.toml` -> zero-config defaults. Reload live with `governor daemon reload` or `SIGHUP`.

```toml
[daemon]
socket = "~/.local/state/governor/governor.sock"
state_dir = "~/.local/state/governor"
sweep_interval_ms = 500
default_ttl = "10m"
max_ttl = "60m"
reap_grace = "10s"
idle_warn_after = "15m"
# require_operator_for_admin = false

[daemon.http]
listen = "127.0.0.1:7420"
# tls_cert = "/path/to/cert.pem"
# tls_key  = "/path/to/key.pem"

[daemon.hooks]
on_dirty = "./scripts/alert-dirty.sh"
on_stall = "./scripts/alert-stall.sh"

[[auth.tokens]]
id = "ci-worker"
role = "worker"
token_file = "~/.config/governor/worker.token"

[[auth.tokens]]
id = "ops-admin"
role = "operator"
token_env = "GOVERNOR_OPERATOR_TOKEN"

[resources.sim-1]
description = "Simulator slot 1"
meta = { udid = "SIM-UDID-1", model = "iPhone-16" }

[resources.sim-2]
description = "Simulator slot 2"
meta = { udid = "SIM-UDID-2", model = "iPhone-16" }

[pools.ios-sims]
description = "iOS Simulator pool"
members = ["sim-1", "sim-2"]
strategy = "round_robin" # order | least_recently_used | round_robin
default_ttl = "20m"
max_ttl = "45m"

[pools.ios-sims.hooks]
precondition = "./scripts/check-sim.sh"
postcondition = "./scripts/reset-sim.sh"
on_postcondition_fail = "./scripts/page-oncall.sh"
stall_check = "./scripts/check-progress.sh"
```

---

## Built-In Local Contention Benchmark

Reproduce the multi-worker contention benchmark on any machine:

```bash
governor bench --workers 6
governor bench --workers 6 --json
```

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

# Optional OS process-group reaping integration tests
GOVERNOR_INTEGRATION_TESTS=1 cargo test --workspace -- --ignored
```

---

## License

MIT — see [`LICENSE`](./LICENSE).
