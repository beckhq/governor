# Governor Architecture

Governor is a local-first, single-binary Rust daemon and CLI for arbitrating shared non-cloneable resources across parallel processes and multi-turn AI coding agents.

---

## 1. Crate Boundaries

```text
crates/
├── governor-core/     # Pure domain types, duration parser, config schema, RPC protocol, Clock trait, SecretString
├── governor-engine/   # Pure deterministic RW-lock queue, TTL lease, fencing & dirty-state FSM (zero I/O)
├── governor-daemon/   # UDS server/client, config/path discovery, atomic 0600/0700 state + JSONL audit store, PGID reaper, hooks
└── governor-cli/      # Single `governor` binary (clap CLI, --json, lazy auto-start, `run`, `bench`, `skill`)
```

### Dependency Rules
- `governor-core` has **zero** networking, subprocess, or filesystem I/O.
- `governor-engine` depends **only** on `governor-core`. Every transition takes a deterministic `Clock` so unit tests simulate hours of contention, expirations, cancellations, and restarts in milliseconds with zero sleeps.
- `governor-daemon` owns all OS side effects: Unix domain sockets (`0600` in `0700` dir), atomic state persistence (`write temp -> fsync -> rename`), append-only JSONL audit writes, POSIX process-group (`PGID`) tracking/reaping, and bounded shell hook execution.
- `governor-cli` is a thin client + UX wrapper around `governor-daemon` (with transparent lazy daemon auto-start for `governor run`, `acquire`, `enqueue`, `status`/`ls`, `queue`, and `audit`).

---

## 2. Resource State Machine (`governor-engine`)

Each named resource maintains:
- **Durable monotonic fence counter (`FenceToken(u64)`):** Incremented on every grant (shared or exclusive) and persisted atomically before the grant is returned to a caller.
- **Active lease set:** Either empty (`Idle`), one or more `Shared` leases (`HeldShared`), a single `Exclusive` lease (`HeldExclusive`), `Reaping` (while expired/cancelled PGIDs are being reaped under a persisted `PendingReap` barrier before any promotion), or `Dirty` quarantine when a `precondition` or `postcondition` fails, a reap fails to terminate processes, or an `Exclusive` lease expires/cancels under `quarantine_on_expire`.
- **Ordered waiter queue:** Priority-then-FIFO queue of pending `Shared` and `Exclusive` requests.

### RW-Lock & Fairness Invariants
1. **Shared concurrency & zero-config counting semaphores:** Multiple `Shared` holders may run concurrently up to the strictest active cap across configured `max_shared_readers` and per-call `--max N` whenever no `Exclusive` lease is active **and** no `Exclusive` waiter is waiting at the head of the queue.
2. **Writer-starvation prevention:** Once an `Exclusive` request enters the queue, new `Shared` arrivals with equal or lower priority queue behind it instead of cutting in front.
3. **Exclusive isolation:** An `Exclusive` lease is granted only when zero active leases exist and the resource is not `Dirty`.
4. **Owner idempotency & invocation isolation:** Re-acquiring or enqueueing with an already-active or already-queued `(resource, owner)` in Tier 2 does not deadlock itself; it returns the existing unexpired lease/queue entry (or rejects conflicting mode upgrades explicitly). `governor run` attaches a unique per-invocation ID so concurrent `governor run` commands sharing an `--owner` serialize rather than sharing one exclusive lease.
5. **Coordinator reordering & cancellation:** `queue bump`, `queue reorder`, and `queue cancel` serialize per resource, adjust waiting order deterministically, and immediately promote any newly unblocked waiters without disturbing active holders or breaking fence monotonicity.
6. **Fail-closed exclusive expiry:** Whenever a resource defines a `postcondition` hook (auto-enabling `quarantine_on_expire`) or explicitly sets `quarantine_on_expire = true`, an expired or cancelled `Exclusive` lease quarantines the resource in `Dirty` rather than silently promoting the next waiter onto an unverified state. `Shared` expiries never dirty the resource.

---

## 3. Fencing Tokens & Bypass Prevention

A TTL lease alone cannot stop a slow or paused agent whose lease expired from starting a build on top of the next holder. Governor closes that race with strictly monotonic fencing tokens:

1. Every grant mints a unique `FenceToken(N)` where `N > previous_N` across the lifetime of the resource (persisted atomically to `engine.json` before acknowledging the grant).
2. `governor run` exports `GOVERNOR_FENCE=N` into the child process environment; `governor acquire --json` returns `lease.fence`.
3. Build, migration, or test wrapper scripts call:
   ```bash
   governor verify -r <resource> --fence "$GOVERNOR_FENCE"
   ```
4. `verify` succeeds (`exit 0`) **only** if the token matches a currently active, unexpired lease on `<resource>`. Any lapsed, released, cancelled, or unreachable-daemon state fails closed (`exit 1`).

---

## 4. UDS IPC & Streaming Wait Protocol (`governor-daemon`)

- Clients communicate with the local daemon over a private Unix domain socket (`~/.local/state/governor/governor.sock`, mode `0600` in a `0700` directory; overridable via `--socket` / `GOVERNOR_SOCKET`) using newline-delimited JSON (`RpcRequest` / `RpcResponse`).
- Blocking `acquire` / `run` requests stream an immediate `queued` notification when the resource is busy and block until promoted (`granted`), timed out (`wait_timeout`), or cancelled (`cancelled`). If a blocking client disconnects mid-wait, the daemon automatically removes its waiter entry and promotes any waiters unblocked by the removal.
- A background sweep task runs every `sweep_interval_ms` (default `500ms`) to expire stale leases, reap recorded PGIDs, fire `on_expire`, and promote eligible waiters.

---

## 5. Pluggable Shell Hooks (100% Domain-Agnostic)

Governor never embeds repository, database, or harness logic. Operators attach optional shell commands per resource in `governor.toml`:

| Hook | Trigger | Failure Semantics |
|---|---|---|
| `precondition` | Before granting or promoting an `Exclusive` lease | Non-zero exit or timeout aborts the grant and marks the resource `Dirty` |
| `postcondition` | Before finalizing an `Exclusive` release | Non-zero exit or timeout rejects clean release and marks the resource `Dirty` until remediated (`clear-dirty`) |
| `on_grant` | After a new lease is granted (immediately or promoted from the queue) | Runs asynchronously with bounded timeout; audit-logged (`hook_failed`) on failure |
| `on_expire` | After a lease expires and tracked PGIDs are reaped | Runs asynchronously with bounded timeout; audit-logged (`hook_failed`) on failure |

Every hook runs in its own POSIX process group (reaped on timeout) with bounded stdout/stderr pipe draining, scrubs inherited `GOVERNOR_META_*` variables before exporting validated metadata, and receives `GOVERNOR_RESOURCE`, `GOVERNOR_OWNER`, `GOVERNOR_LEASE_ID`, `GOVERNOR_FENCE`, `GOVERNOR_MODE`, `GOVERNOR_EVENT`, and sanitized `GOVERNOR_META_<KEY>` variables.

---

## 6. Strict PGID-Only Process Reaping

When `governor run` spawns a command:
1. The child is started in a dedicated POSIX process group (`setpgid(0, 0)`).
2. The child PGID is registered with the active lease via `AttachPgid` along with the host boot timestamp and process-group leader start timestamp.
3. On lease expiry, explicit `governor cancel`, signal interruption (`SIGINT`/`SIGTERM`), or child exit cleanup, the reaper validates `pgid > 1`, `pgid != self_pgid`, matching host boot time, and matching leader start time (refusing stale post-reboot or PID-reused PGIDs), then signals **only** `-pgid` (`SIGTERM`, poll for `reap_grace`, then `SIGKILL` if still alive). If any process remains alive after `SIGKILL`, the resource is quarantined `Dirty` instead of promoting the next waiter.
4. Persisted `PendingReap` barriers block new grants/promotions across expiry sweeps and daemon restarts until reaping completes.
5. Governor **never** scans process tables by command name (`pkill`) and **never** deletes files or resets build caches directly.

---

## 7. Persistence, Audit & Security Hygiene

- **Single-daemon lock & permissions:** The daemon holds an exclusive non-blocking `flock` on `state_dir/daemon.lock` for its lifetime. Private state directories are created with mode `0700` (without mutating pre-existing shared directories); state snapshots (`engine.json`), PID files, UDS sockets, and audit logs (`audit.jsonl`) are created with mode `0600` using symlink-safe opens (`O_NOFOLLOW` / `create_new`).
- **Atomic writes:** State snapshots write to a unique sibling temporary file, call `sync_all()`, atomically `rename()` into place, and fsync the parent directory before acknowledging grants so crashes never corrupt or regress the fence counter.
- **Redacted secrets:** Credentials and future remote bearer tokens use `governor_core::SecretString` (redacted `Debug`, `Display`, and default `Serialize`; `ZeroizeOnDrop`; `subtle::ConstantTimeEq`).
- **Append-only JSONL audit log:** Every state transition records timestamp, resource, event kind, owner, lease ID, fence token, and optional detail metadata for offline inspection via `governor audit`.
