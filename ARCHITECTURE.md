# Governor Architecture

Governor is a local-first, single-binary Rust daemon and CLI for arbitrating shared non-cloneable resources and named resource pools across parallel processes, multi-turn AI coding agents, and multi-host worker fleets.

---

## 1. Crate Boundaries

```text
crates/
├── governor-core/     # Pure domain types, duration parser, config schema + validation, RPC protocol, Clock trait, SecretString, CallerRole
├── governor-engine/   # Pure deterministic RW-lock queue, pool arbiter, TTL lease, stall tracker, monotonic counters & dirty-state FSM (zero I/O)
├── governor-daemon/   # UDS + optional Axum HTTP/HTTPS + SSE server, bearer auth, live reload, atomic 0600/0700 state + JSONL audit store, host-aware PGID reaper, bounded hooks, embedded web console
└── governor-cli/      # Single `governor` binary (clap CLI, --json, unified UDS/HTTP client, lazy local auto-start, `run`, `next`, `token`, `mcp`, `ui`, `bench`, `skill`)
web/dist/              # Self-hosted zero-CDN Obsidian Studio console assets embedded via `rust-embed`
```

### Dependency Rules
- `governor-core` has **zero** networking, subprocess, or filesystem I/O.
- `governor-engine` depends **only** on `governor-core`. Every state transition takes an injected deterministic `Clock` so unit tests simulate contention, pool scheduling, stall detection, expirations, cancellations, and restarts in milliseconds with zero sleeps.
- `governor-daemon` owns all OS side effects: Unix domain sockets (`0600` in `0700` dir), optional `axum 0.8` HTTP/HTTPS + SSE transport with bearer auth, atomic state persistence (`create_new temp -> write -> fsync -> rename -> fsync parent dir`), append-only JSONL audit writes, host-aware POSIX process-group (`PGID`) tracking/reaping, bounded shell hook execution, and embedded web console assets.
- `governor-cli` is a thin client + UX wrapper around `governor-daemon` (including `governor run`, `governor mcp` stdio server, `governor ui`, `governor token generate`, `governor bench`, and `governor skill`).

---

## 2. Resource, Pool & Counter State Machine (`governor-engine`)

### Resources
Each named resource maintains:
- **Durable monotonic fence counter (`FenceToken(u64)`):** Incremented on every grant (shared or exclusive) and persisted atomically before the grant is returned to a caller.
- **Active lease set:** `Idle`, `HeldShared`, `HeldExclusive`, `Reaping` (while expired/cancelled PGIDs or interrupted postcondition releases hold a durable `PendingReap` barrier), or `Dirty` quarantine.
- **Per-lease watchdog state:** `last_activity_at` (set on grant, updated on `renew` and passing `stall_check`) and `stall_warned: bool` (ensuring stall alerts fire **at most once per fence**).
- **Ordered waiter queue:** Priority-then-FIFO queue of pending `Shared` and `Exclusive` requests.

### Named Resource Pools (`[pools.<name>]`)
- Pool names and `[resources.*]` names are validated to be strictly disjoint, with unique non-empty members.
- Each pool maintains a single pool-level priority-FIFO queue, round-robin cursor (`rr_cursor`), and per-member `last_granted_member_at` timestamps supporting `order`, `least_recently_used`, and `round_robin` strategies.
- **Pool-wide owner idempotency:** Re-acquiring pool `P` returns the caller's existing active lease on any member of `P` or existing waiter in `P.queue`.
- **Dirty member skipping & precondition fallback:** `Dirty` members are automatically skipped; if an exclusive `precondition` fails on a candidate member, the daemon marks that member `Dirty`, fires `on_dirty`, and falls through to the next healthy member. If *all* members are `Dirty`, acquisition fails closed with `pool_all_members_dirty`.
- **Direct vs. pool promotion arbitration:** When member `M` frees up, promotion arbitrates between `M`'s direct queue and every containing pool `P`'s queue by strict `(priority DESC, enqueued_at ASC)`.
- **Canonical lock ordering:** The daemon always acquires `pool:<name>` locks (sorted) BEFORE `resource:<name>` locks (sorted) so concurrent pool operations and direct member operations can never deadlock.

### Monotonic Counters (`governor next`)
- Named `u64` counters in `EngineState.counters` allocate contiguous `[start, end]` ranges with checked overflow protection, persisted atomically alongside `engine.json` and audit-logged (`counter_allocated`).

---

## 3. Fencing Tokens & Bypass Prevention

1. Every grant mints a strictly monotonic `FenceToken(N)` persisted atomically to `engine.json` before acknowledging the grant.
2. `governor run` exports `GOVERNOR_FENCE=N` (plus `GOVERNOR_POOL` and `GOVERNOR_RESOURCE_META_<KEY>` when applicable); `governor acquire --json` returns `lease.fence`.
3. Wrapper scripts verify with `governor verify -r <resource> --fence "$GOVERNOR_FENCE"` (`exit 0` iff currently active and unexpired; fails closed `exit 1` on expiry, cancellation, auth error, or network error).

---

## 4. Transports: Local UDS + Optional HTTP/HTTPS & SSE (`governor-daemon`)

- **Local UDS:** Private socket (`0600` inside `0700` state dir) speaking newline-delimited JSON (`RpcRequest` / `RpcResponse`).
- **Optional HTTP/HTTPS (`axum 0.8`):** Configured under `[daemon.http]` (`listen`, optional `tls_cert` + `tls_key` via `rustls`).
  - `GET /v1/health` — unauthenticated minimal liveness probe (`status` + `version`, zero lease details).
  - `POST /v1/rpc` — JSON `RpcRequest` -> `RpcResponse` with constant-time bearer auth (`subtle::ConstantTimeEq`) and `CallerRole` enforcement (`read`, `worker`, `operator`).
  - `POST /v1/acquire/stream` — SSE `text/event-stream` streaming `event: queued`, periodic `: keepalive` every `15s`, and terminal `event: granted` / `event: busy` / `event: error`. Dropping the HTTP connection triggers immediate waiter cleanup (`settle_abandoned_subscriber`) identically to UDS EOF.
  - `GET /v1/status`, `GET /v1/audit`, `GET /v1/events` (SSE live audit broadcast via `tokio::sync::broadcast`).
  - **Hard non-loopback security guard:** Refuses to bind any non-loopback address without at least one configured `[[auth.tokens]]` entry, and refuses live reloads that would strip all tokens from a non-loopback listener.
- **Live Config Reload:** `governor daemon reload` and Unix `SIGHUP` parse and validate the new `governor.toml` and auth tokens before atomically swapping config/tokens, persisting updated policies, logging `config_reloaded`, triggering eligible promotions, and warning if restart-only fields changed.

---

## 5. Pluggable Shell Hooks & Watchdogs (100% Domain-Agnostic)

Hook precedence: `resources.<name>.hooks` -> `pools.<pool>.hooks` -> `daemon.hooks`.

| Hook | Trigger | Failure Semantics |
|---|---|---|
| `precondition` | Before granting or promoting an `Exclusive` lease | Non-zero exit or timeout aborts the grant, marks the resource `Dirty`, fires `on_dirty` (and falls through to next healthy member in a pool) |
| `postcondition` | Before finalizing an `Exclusive` release | Non-zero exit or timeout rejects clean release, marks `Dirty`, fires `on_postcondition_fail` and `on_dirty` |
| `on_grant` | After a fresh lease is minted or promoted | Asynchronous with bounded timeout; audit-logged (`hook_failed`) on failure |
| `on_expire` | After a lease expires | Asynchronous with bounded timeout; audit-logged (`hook_failed`) on failure |
| `on_dirty` | Whenever a resource enters `Dirty` | Asynchronous; receives `GOVERNOR_EVENT=on_dirty` and `GOVERNOR_DIRTY_REASON` |
| `on_postcondition_fail` | When `postcondition` fails on release | Asynchronous; receives `GOVERNOR_EVENT=on_postcondition_fail` and `GOVERNOR_DIRTY_REASON` |
| `stall_check` | When `now - last_activity_at >= idle_warn_after` and `!stall_warned` | Exit `0` resets `last_activity_at`; non-zero marks `stall_warned = true` (at most once per fence), logs `stall_detected`, and fires `on_stall` |
| `on_stall` | When stall detection triggers | Asynchronous; receives `GOVERNOR_EVENT=on_stall` and `GOVERNOR_DIRTY_REASON` |

Every hook runs in its own POSIX process group with a unified timeout covering both child exit and bounded stdout/stderr pipe draining, scrubs inherited `GOVERNOR_META_*`, `GOVERNOR_RESOURCE_META_*`, `GOVERNOR_POOL`, and `GOVERNOR_DIRTY_REASON`, and keeps operator member metadata (`GOVERNOR_RESOURCE_META_*`) isolated from caller metadata (`GOVERNOR_META_*`).

---

## 6. Strict Host-Aware PGID-Only Process Reaping

1. `governor run` starts its child in a dedicated POSIX process group (`setpgid(0, 0)`) and attaches `(pgid, boot_time_secs, start_time_us, host_id)`. An optional `--max-runtime <dur>` enforces a hard local monotonic wall-clock ceiling independent of lease TTL heartbeats: on expiry it stops heartbeats, reaps the child PGID, cancels the lease (`max-runtime exceeded`), and exits with code `124`.
2. Local PGIDs are validated against exact host boot time and exact live leader process start time before signalling `-pgid` (`SIGTERM` -> `reap_grace` -> `SIGKILL`).
3. Remote PGIDs whose `host_id` differs from the hub's `host_id` are never signalled on the hub (marked `skipped_remote_host` without false quarantine); remote `governor run` wrappers reap their own local child PGID immediately when heartbeat `Renew` fails, expires, or is cancelled.
4. Persisted `PendingReap` barriers (including `requires_postcondition`) block promotions across sweeps and crash restarts until cleanup completes.

---

## 7. Persistence, MCP & Embedded Console Security Hygiene

- **Single-daemon lock & quiesce:** Exclusive `flock` on `state_dir/daemon.lock` is held until the UDS listener, HTTP/HTTPS listener, sweeper, all connection tasks, and all background hooks have completely quiesced.
- **Private atomic storage:** `0700` owned state dir, `0600` `O_NOFOLLOW` files, atomic write-fsync-rename with `commit_locked` rollback on persistence failure.
- **Redacted secrets:** `SecretString` redacts `Debug`, `Display`, and `Serialize`, zeroizes on drop, and compares in constant time (`subtle::ConstantTimeEq`).
- **Stdio MCP (`governor mcp`):** Pure JSON-RPC 2.0 on stdout (diagnostics strictly on stderr) delegating directly to `DaemonClient`.
- **Embedded Web Console (`web/dist/`):** Compiled into the binary via `rust-embed` with self-hosted SIL OFL fonts, zero CDN URLs, strict `Content-Security-Policy: default-src 'self'`, `Authorization: Bearer` headers (never URL tokens), and session-only (`sessionStorage`) operator unlock.
