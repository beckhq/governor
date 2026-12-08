# Governor

**Single-binary Rust shared-resource lease arbitrator, RW-lock queue, fencing daemon, and PGID reaper for parallel AI coding agents.**

[![CI](https://github.com/beckhq/governor/actions/workflows/ci.yml/badge.svg)](https://github.com/beckhq/governor/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/beckhq/governor?color=4ea878)](https://github.com/beckhq/governor/releases/latest)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](./LICENSE)
[![Rust](https://img.shields.io/badge/rust-single%20binary-4ea878.svg)](./ARCHITECTURE.md)
[![Console: Zero-CDN](https://img.shields.io/badge/console-embedded%20zero--CDN-4ea878.svg)](#tier-3--multi-host-hub-mcp--embedded-console)
[![MCP: 14 Tools](https://img.shields.io/badge/MCP-14%20tools-16281f.svg)](#thin-governor-mcp-stdio-json-rpc-20)

> **The mechanical lease & fencing control plane for parallel AI coding agents.**
>
> Built at [BeckHQ](https://github.com/beckhq) for engineers running 3–10+ parallel coding agents (`Claude Code`, `Codex`, `Antigravity`, `T3 Code`, `Cursor`) against resources git worktrees cannot isolate: 200 GB native build checkouts (Chromium, AOSP, Unreal, Xcode), shared local Postgres/Docker test fixtures, unlocked GUI displays and iOS/Android simulators, GPU slots, and CPU-saturated test machines.

```bash
# macOS & Linux (Homebrew — auto-updates via `brew upgrade`)
brew install beckhq/tap/governor

# Linux native packages (auto-detects pacman / apt / dnf — auto-updates with OS)
curl -fsSL https://pkg.becklabs.dev/setup-repo.sh | sudo sh -s -- governor

# Or zero-sudo standalone binary (Linux static musl / macOS, installs to ~/.local/bin)
curl -fsSL https://pkg.becklabs.dev/governor/install.sh | sh

# Or build from source (Rust 1.85+ / edition 2024)
cargo install --git https://github.com/beckhq/governor governor-cli
```

```bash
# Option 1: Hand setup to your coding agent
governor skill install

# Option 2: Zero-config exclusive lock, bounded CPU semaphore, or 4-second contention benchmark
governor run -r local-pg -- cargo test --test integration
governor run -r cpu-heavy --mode shared --max 2 --max-runtime 15m -- pnpm test:db
governor bench --workers 6
```

**Why "Governor"?** In 1788, James Watt's centrifugal flyball governor regulated steam engine speed mechanically through continuous physical feedback — no human operator standing by the throttle. Governor brings the same deterministic discipline to multi-agent swarms: mechanical queueing, fencing, and process reaping happen in 12 milliseconds inside a local Rust daemon, freeing your coordinator LLM for engineering judgment.

---

## Live Console & Embedded UI

Every `governor` binary ships with a self-hosted, zero-CDN **Obsidian Studio** web console embedded directly in Rust (`rust-embed`, self-hosted SIL OFL fonts, live Watt flyball animation, zero external network calls):

<img alt="Governor Obsidian Studio Console — Pools, Member Slots, Dirty Quarantine, Waiter Queues, and Live SSE Audit Stream (anonymized demo instance)" src="./docs/assets/console-hero.png" width="100%" />

*Embedded web console rendered with anonymized demo data: animated Watt flyball mark (`THROTTLING · 62°`), live pool slots (`build-checkouts` with an automated `DIRTY` postcondition quarantine), concurrent shared readers (`local-pg`), prioritized Waiter Queues, and real-time SSE Audit Stream.*

---

## Why Worktrees Alone Aren't Enough (and Why LLMs Make Terrible Lock Managers)

Git worktrees isolate source files, so the first 2–3 parallel agents feel effortless. The moment you scale further, agents slam into **non-cloneable shared bottlenecks** — and teams inevitably fall back to one of two broken patterns:

### 1. Why LLMs Are Terrible, Expensive Lock Managers

Before building Governor, we measured a real **38.5-hour** production multi-agent native browser swarm (`498` frontier-model coordinator turns, `27.2` turns/hr during bursts, plus a 36-day archive of `7,796` runs) where the coordinator LLM arbitrated shared build checkouts and queues by hand:

- **94% of coordinator turns hijacked by traffic-copping:** In an active 95-minute burst, **33 of 35 sampled turns (94%)** touched slot or queue coordination instead of engineering review or architecture.
- **~3 frontier turns & `30s–180s+` of dead air on *every* handoff:** Every release required a three-hop prose dance — exiting worker writes clean-tree attestation → coordinator wakes up (`16.2s` mean turn), edits a hand-maintained markdown ledger, and dispatches a wake message → next worker wakes and acknowledges.
- **Single-point-of-failure freezes:** In the archive audit, a single wedged background wait inside the coordinator thread **froze all mechanical slot handoffs for 8 hours straight**, stranding finished builds behind an unresponsive LLM.
- **Context-window rot & token burn:** Ephemeral queue chatter ("slot released", "who's next?", "can I sneak a read-only lint in?") fills the coordinator's context window, triggers premature compactions, and burns frontier tokens on work a `13 MB` Rust binary executes in `11.8 ms` for `$0`.
- **Prose is advisory, not enforcement:** Even with strict prompting, an unguarded background test bypassed the advisory lock and blocked another lane's build for **7 minutes** until manually killed — and when a worker session died mid-turn, a legacy lock showed `FREE` on a half-restored tree with 47 unbuilt steps.

### 2. Why `flock` & PID Files Also Break on Multi-Turn Agents

- **Single-PID locks die across turns:** Multi-turn agents span multiple LLM turns, shell invocations, and background test jobs; tying a lock to one shell PID guarantees stale steals or premature releases.
- **No RW separation:** Read-only checks (`typecheck`, `lint`, `-fsyntax-only`) either block needlessly behind writers or sneak in unguarded.
- **No monotonic fencing tokens:** Without a durable `u64` fence verified before mutating (`governor verify --fence N`), a timed-out holder can wake up and clobber the next lane's build or database.
- **No fail-closed `postcondition` quarantine:** If an exclusive holder dies or fails cleanup, a naive lock hands a broken tree or dirty DB straight to the next waiter.
- **Risky `pkill -f` cleanup:** Pattern-matching process names kills innocent sibling agents, while failing to reap leaves orphaned dev servers and MCP processes running for days.

### 3. Governor's Boundary: Mechanical Arbitration vs. LLM Judgment

- **Governor owns the mechanics** (100% domain-agnostic — zero hardcoded git, Chromium, Postgres, or harness logic): FIFO/priority RW queues, named resource pools, named-lane TTL leases, strictly monotonic `u64` fencing tokens, pluggable shell hooks (`precondition`, `postcondition`, `on_grant`, `on_expire`, `on_dirty`, `stall_check`, `on_stall`), `--max-runtime` hard ceilings, and OS-verified PGID-only process reaping.
- **Your coordinator LLM keeps only judgment calls:** priority preemption (`queue bump` / `queue reorder`), merge-conflict triage, and build budgets.

---

## Measured Real-World Proof & 4-Second Local Benchmark

### Live Production Swarm (45.5 Hours Continuous Multi-Agent Operation)

Measured across 4 shared non-cloneable resources (2 native C++/Chromium build checkouts, 1 unlocked macOS GUI display for focus tests, and 1 remote build host) compared directly against the 38.5-hour pre-Governor baseline:

| Metric | Pre-Governor Baseline (`38.5h`) | Live Production with Governor (`45.54h`) |
| :--- | ---: | ---: |
| **Coordinator slot-handoff overhead** | **94% of runs** touched traffic-copping (`~3 turns/handoff`) | **`0` coordinator turns** on normal handoffs (only `2` manual `bump`/`reorder` calls across `117` queued handoffs — **>98% reduction**) |
| **Queued slot handoff latency** | **`30s – 180s+`** (LLM turn + manual dispatch) | **`11.84 ms` p50** (`15.74 ms` p95, `17.66 ms` max across `115` local handoffs — **~2,500×–15,000× faster**) |
| **Arbitrated throughput** | 4–5 lane manual markdown queues | **320 exclusive grants**, **61.45 machine-hours**, **52 distinct lane owners**, **1,360 durable JSONL audit events** |
| **Multi-turn lease stability** | Single-turn/PID locks died mid-lane | **98 live renewals** sustaining uninterrupted holds up to **2.53 hours (`151.8 min`)** with **`0` stale-PID steals** |
| **Fencing & dirty-state catches** | **1 confirmed 7-min bypass collision** + manual clean-tree prose | **6 stale-fence rejections** (`governor verify`), **3 dirty/conflicted trees quarantined** by `postcondition` before handoff, **`0` bypass collisions** |

### Built-In Reproducible Local Benchmark (`governor bench --workers 6`)

Reproduce the 6-worker shared-fixture contention benchmark on your own laptop in 4 seconds (release `v0.2.0` binary on macOS `arm64`, `13 MB` single binary):

| Metric (`6` workers × `12` non-atomic RMW ops) | Unguarded | With Governor (`v0.2.0`) |
| :--- | ---: | ---: |
| Observed final sequence | `1 / 72` | **`72 / 72`** |
| Lost updates / torn reads & corruptions | `71` lost · `66` corrupt | **`0` lost · `0` corrupt** |
| Collision / corruption rate | **`98.61%`** | **`0.00%`** |
| Monotonic fences minted & verified | `—` | **`72 / 72`** |
| Process peak RSS | `8.7 MB` | **`11.3 MB`** |
| Zero-config shared pool (`--mode shared --max 2`) | `—` | **6/6 completed, peak `2/2` (PASS)** in `229 ms` |

```bash
governor bench --workers 6
governor bench --workers 6 --json
```

---

## Get Started With Your Agent

Install Governor and its bundled agent skill ([`skills/governor/SKILL.md`](./skills/governor/SKILL.md)), then let your coding agent wire up your resources, hooks, or pools:

```bash
brew install beckhq/tap/governor   # or: curl -fsSL https://pkg.becklabs.dev/governor/install.sh | sh
governor skill install
```

Paste this into **Claude Code**, **Codex**, **Antigravity**, or **T3 Code**:

> ```text
> I just installed `governor` and its bundled skill (`skills/governor/SKILL.md`).
> Run `governor daemon status --json` and inspect this repo's build/test scripts, then ask me 3 quick questions before editing anything:
> 1. Which shared bottlenecks do parallel agents hit here (native build checkouts, local DBs, simulators/GUI display, CPU caps, or multi-machine slots)?
> 2. Do I want zero-config `governor run` wrappers first, or a `governor.toml` with clean-state `postcondition` hooks, named pools, and async `on_grant` wakeups?
> 3. Should this stay local UDS-only, or expose an authenticated `[daemon.http]` hub for remote workers and the embedded web console?
> ```

---

## Progressive Adoption: Start in 10 Seconds, Scale to a Fleet

| Tier | Entry Point | Setup Time | What You Get |
| :--- | :--- | :--- | :--- |
| **1 · Zero-Config Swim** | `governor run -r <name> -- <cmd>` | **10 sec** | Zero config file. Auto-starts local UDS daemon, exclusive locks or `--mode shared --max N` counting semaphores, automatic heartbeating, `--max-runtime` hard ceiling (`exit 124`), and strict PGID-only process reaping. |
| **2 · Multi-Turn Queues, Pools & Hooks** | `governor enqueue` / `acquire` / `verify` / `release` + `governor.toml` | **2 min** | Named-lane TTL leases across turns, named resource pools (`[pools.*]` with `order` / `least_recently_used` / `round_robin`), monotonic fencing & `governor next` counters, fail-closed `postcondition` quarantine, watchdog hooks, and live `SIGHUP` reload. |
| **3 · Multi-Host Hub, MCP & Console** | `[daemon.http]` + `governor mcp` + `governor ui` | **5 min** | Optional `axum` + `rustls` HTTP/HTTPS hub with SSE wait streaming, constant-time role-scoped bearer tokens (`read` / `worker` / `operator`), cross-host PGID isolation, 14-tool stdio MCP server, and embedded zero-CDN web console. |

---

### Tier 1 — Zero-Config Swim (`governor run`)

Works with **no config file**. When `--url` / `GOVERNOR_URL` is unset, the CLI transparently auto-starts the local daemon over `~/.local/state/governor/governor.sock` (`0600` in a `0700` dir):

```bash
# Serialize exclusive access to a shared test database or native build checkout
governor run -r local-pg -- cargo test --test integration

# Acquire any healthy member from a named resource pool (exports GOVERNOR_POOL + GOVERNOR_RESOURCE_META_*)
governor run -r ios-sims -- ./scripts/run-ui-tests.sh

# Zero-config counting semaphore: cap concurrent CPU/test storms on one host
governor run -r cpu-heavy --mode shared --max 2 -- pnpm test:db

# Allow concurrent read-only checks while blocking exclusive writers
governor run -r build-checkout --mode shared -- ./scripts/typecheck.sh

# Fail fast (--no-wait -> exit 75), bound queue wait, or enforce a hard child ceiling (exit 124)
governor run -r build-checkout --wait-timeout 60s --max-runtime 15m -- make check
```

What `governor run` guarantees automatically:
- Heartbeats the lease in the background across long runs and fails closed by stopping the child PGID if the lease is lost or expires.
- Enforces an optional monotonic `--max-runtime <dur>` wall-clock ceiling independent of lease heartbeats so a silently wedged or pipe-deadlocked child cannot stay alive indefinitely (stops heartbeating, reaps the entire child PGID tree, cancels the lease cleanly, and exits `124`).
- Exports `GOVERNOR_RESOURCE`, `GOVERNOR_LEASE_ID`, `GOVERNOR_FENCE`, `GOVERNOR_OWNER`, `GOVERNOR_MODE`, plus `GOVERNOR_POOL` and `GOVERNOR_RESOURCE_META_<KEY>` into the child environment.
- Isolates the child in its own POSIX process group (`setpgid`), registers boot/start-time + `host_id` identity, reaps **only** that process group (`SIGTERM` → grace → `SIGKILL`, including surviving grandchildren after leader exit — never `pkill`), and confirms `postcondition` + `Release` before returning.
- Records only the executable basename in daemon status by default so CLI arguments containing tokens never leak into `status` (pass `--label <name>` for a custom non-sensitive label).

---

### Tier 2 — Power Dive (Multi-Turn Async Leases, Pools & Counters)

Designed for multi-turn agent lanes whose work spans multiple LLM turns, shell invocations, and background jobs:

```bash
# Join a resource or pool queue asynchronously (returns immediately with queue position or active lease)
governor enqueue -r build-checkout --owner lane:pr-412 --mode exclusive --ttl 15m --async --json

# Or block until granted (works identically with named pools and optional --meta KEY=VALUE)
governor acquire -r ios-sims --owner lane:pr-412 --mode exclusive --ttl 15m --meta pr=412 --json

# Renew a lease across turns (resets idle stall clock)
governor renew -r sim-1 --lease "$LEASE_ID" --ttl 15m --json

# Guard build/test scripts against lapsed or stale holders (exit 0 = valid, exit 1 = fenced)
governor verify -r sim-1 --fence "$GOVERNOR_FENCE"

# Release cleanly (runs configured postcondition hook before waking the next waiter)
governor release -r sim-1 --lease "$LEASE_ID" --json

# Cancel an active lease (strict PGID-only reaping + release) or queued waiter
governor cancel -r ios-sims --owner lane:pr-412 --reason "superseded" --json

# Allocate strictly monotonic persisted counter IDs (ports, schema migrations, build ordinals)
governor next -r test-port --count 2 --width 4

# Coordinator judgment calls, live reload & audit inspection (--json everywhere)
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

### Tier 3 — Multi-Host Hub, MCP & Embedded Console

#### Remote Multi-Host Access (`--url` / `GOVERNOR_URL`)

Enable `[daemon.http]` and `[[auth.tokens]]` on a central hub daemon to arbitrate resources across multiple machines over private LAN or Tailscale (loopback behind `tailscale serve` / reverse proxy, or native `rustls` TLS with `tls_cert` + `tls_key`):

```bash
# Generate a CSPRNG bearer token (`gov_<base64url>`)
governor token generate > ~/.config/governor/worker.token
chmod 600 ~/.config/governor/worker.token

# Run commands against a remote hub (prefer --token-file so secrets stay out of `ps`)
export GOVERNOR_URL="https://hub.example.internal:7420"
export GOVERNOR_TOKEN_FILE="$HOME/.config/governor/worker.token"
governor run -r gpu-pool -- ./scripts/train.sh
```

- **Fail-closed non-loopback bind guard:** Binding any non-loopback address refuses to start unless at least one `[[auth.tokens]]` entry is configured (and live reload refuses to strip all tokens while bound non-loopback).
- **Strict role & actor scoping (`read`, `worker`, `operator`):** `read` allows inspection (`status`, `queue ls`, `audit`, `verify`, `ping`); `worker` adds `acquire`, `enqueue`, `renew`, `release`, `attach-pgid`, `next`, and own-lease cancellation strictly scoped to its own actor identity (never another worker's lease or waiter); `operator` adds `clear-dirty`, queue `bump`/`reorder`/`cancel`, cross-owner `cancel`, `daemon reload`, and `daemon stop`.
- **Cross-host PGID safety:** Remote HTTP callers never register local-reapable PIDs on the hub — the hub never calls `killpg` across hosts, while remote `governor run` processes supervise and reap their own local child PGID immediately on heartbeat/lease loss or `--max-runtime`.

#### Thin `governor mcp` (`stdio` JSON-RPC 2.0)

Expose Governor directly to MCP-capable coding agents over `stdio` (delegating to either local UDS or remote `GOVERNOR_URL`, with concurrent request dispatch and atomic stdout framing):

```bash
governor mcp
```

Provides 14 tools: `governor_acquire`, `governor_enqueue`, `governor_renew`, `governor_release`, `governor_verify`, `governor_status`, `governor_queue_ls`, `governor_queue_bump`, `governor_queue_reorder`, `governor_queue_cancel`, `governor_cancel`, `governor_clear_dirty`, `governor_next`, and `governor_audit`.

#### Embedded Obsidian Studio Web Console (`governor ui`)

When `[daemon.http]` is enabled, Governor serves a single-binary, zero-CDN web console at `/` (`rust-embed`, self-hosted SIL OFL fonts, strict `Content-Security-Policy: default-src 'self'`, clickjacking & MIME-sniffing protections; see [`SECURITY.md`](./SECURITY.md)) showing live pools and slot cards, ticking TTL bars, waiter queues, a live SSE audit stream (`/v1/events`), and a session-only Operator Unlock modal (in-memory token only, never persisted to `localStorage`):

```bash
governor ui        # Print console URL
governor ui --open # Open in default browser
```

---

## Optional Configuration (`governor.toml`)

Discovery order: `--config` / `GOVERNOR_CONFIG` → `./governor.toml` → `~/.config/governor/governor.toml` → zero-config defaults. Hot-reload live with `governor daemon reload` or `SIGHUP` without dropping active leases or regressing fence counters:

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

## Architecture & Security Guarantees

Governor is split into four strict Rust crates (`governor-core`, `governor-engine`, `governor-daemon`, `governor-cli`) so the core RW-lock, pool, TTL, fencing, and dirty-state machine is 100% pure, deterministic, and I/O-free. See [`ARCHITECTURE.md`](./ARCHITECTURE.md) and [`SECURITY.md`](./SECURITY.md) for full details:

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="./docs/assets/topology-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="./docs/assets/topology-light.svg" />
  <img alt="Governor lease arbitration, fencing, hooks, and multi-host resource pool architecture" src="./docs/assets/topology-dark.svg" width="100%" />
</picture>

- **Monotonic fencing persisted before grant acknowledgment:** Every state mutation writes atomically (`write temp → fsync → rename`, mode `0600` inside `0700` dirs) so daemon crashes or restarts never regress or duplicate a fence token.
- **Secret redaction & constant-time auth:** Tokens are wrapped in `SecretString` (redacted across `Debug`, `Display`, errors, TOML parse diagnostics, and JSON) and compared with `subtle::ConstantTimeEq`.
- **Loopback DNS-rebinding & CSRF defense:** Loopback HTTP binds reject non-loopback `Host` and `Origin` headers.
- **OS start-time verified PGID-only reaping:** Daemon reaping verifies both host boot time and exact live leader start time before signalling `-pgid` and fails closed on mismatch — zero `pkill`, zero collateral kills.

---

## Development & Contributing

See [`CONTRIBUTING.md`](./CONTRIBUTING.md) for guidelines. Every PR passes the full offline deterministic gate with zero warnings:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
node --check web/dist/app.js

# Optional OS process-group reaping integration tests
GOVERNOR_INTEGRATION_TESTS=1 cargo test --workspace -- --ignored
```

---

## License

MIT — see [`LICENSE`](./LICENSE).
