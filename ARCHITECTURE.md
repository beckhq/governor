# Governor Architecture

Governor is a local-first, single-binary Rust daemon and CLI for arbitrating shared non-cloneable resources across parallel processes and multi-turn AI coding agents.

---

## 1. Crate Boundaries

```text
crates/
├── governor-core/     # Pure domain types, config schema, Clock trait, SecretString, audit events
├── governor-engine/   # Pure deterministic RW-lock queue, TTL lease, fencing & dirty-state FSM
├── governor-daemon/   # UDS IPC server/client, atomic 0600/0700 persistence, JSONL audit log, PGID reaper, hooks
└── governor-cli/      # Single `governor` binary (clap CLI, --json, auto-start, `bench`, `skill`)
```

### Dependency Rules
- `governor-core` has **zero** networking, subprocess, or filesystem I/O.
- `governor-engine` depends **only** on `governor-core`. Every transition takes a deterministic `Clock` so unit tests simulate hours of contention, expirations, and restarts in milliseconds with zero sleeps.
- `governor-daemon` owns all OS side effects: Unix domain sockets (`0600` in `0700` dir), atomic state persistence (`write temp -> fsync -> rename`), append-only JSONL audit writes, POSIX process-group (`PGID`) tracking/reaping, and bounded shell hook execution.
- `governor-cli` is a thin client + UX wrapper around `governor-daemon` (with optional transparent daemon auto-start for zero-config `governor run`).

---

## 2. Resource State Machine (`governor-engine`)

Each named resource maintains:
- **Durable monotonic fence counter (`FenceToken(u64)`):** Incremented on every grant (shared or exclusive) and persisted atomically before the grant is returned to a caller.
- **Active lease set:** Either empty (`Idle`), one or more `Shared` leases (`HeldShared`), or a single `Exclusive` lease (`HeldExclusive`), plus a `Dirty` quarantine state when an exclusive `postcondition` fails.
- **Ordered waiter queue:** Priority-then-FIFO queue of pending `Shared` and `Exclusive` requests.

### RW-Lock & Fairness Invariants
1. **Shared concurrency:** Multiple `Shared` holders may run concurrently up to `max_shared_readers` (if configured) whenever no `Exclusive` lease is active **and** no `Exclusive` waiter is waiting at the head of the queue.
2. **Writer-starvation prevention:** Once an `Exclusive` request enters the queue, new `Shared` arrivals with equal or lower priority queue behind it instead of cutting in front.
3. **Exclusive isolation:** An `Exclusive` lease is granted only when zero active leases exist and the resource is not `Dirty`.
4. **Owner idempotency:** Re-acquiring or enqueueing with an already-active or already-queued `(resource, owner)` does not deadlock itself; it returns the existing lease/queue entry (or rejects conflicting mode upgrades explicitly).
5. **Coordinator reordering:** `queue bump` and `queue reorder` adjust waiting order deterministically without disturbing active holders or breaking fence monotonicity.

---

## 3. Fencing Tokens & Bypass Prevention

A TTL lease alone cannot stop a slow or paused agent whose lease expired from starting a build on top of the next holder. Governor closes that race with strictly monotonic fencing tokens:

1. Every grant mints a unique `FenceToken(N)` where `N > previous_N` across the lifetime of the resource (persisted across daemon restarts).
2. `governor run` exports `GOVERNOR_FENCE=N` into the child process environment; `governor acquire --json` returns `fence`.
3. Build, migration, or test wrapper scripts call:
   ```bash
   governor verify -r <resource> --fence "$GOVERNOR_FENCE"
   ```
4. `verify` succeeds (`exit 0`) **only** if the token matches a currently active, unexpired lease on `<resource>`. Any lapsed, released, or superseded token fails closed (`exit 1`).

---

## 4. Pluggable Shell Hooks (100% Domain-Agnostic)

Governor never embeds repository, database, or harness logic. Operators attach optional shell commands per resource:

| Hook | Trigger | Failure Semantics |
|---|---|---|
| `precondition` | Before granting an `Exclusive` lease | Non-zero exit aborts the grant and marks the resource `Dirty` |
| `postcondition` | Before finalizing an `Exclusive` release | Non-zero exit rejects clean release and marks the resource `Dirty` until remediated (`clear-dirty`) |
| `on_grant` | After a queued waiter is promoted to active holder | Runs asynchronously with bounded timeout; audit-logged on failure |
| `on_expire` | After a lease expires and tracked PGIDs are reaped | Runs asynchronously with bounded timeout; audit-logged |

Every hook receives `GOVERNOR_RESOURCE`, `GOVERNOR_OWNER`, `GOVERNOR_LEASE_ID`, `GOVERNOR_FENCE`, `GOVERNOR_MODE`, `GOVERNOR_EVENT`, and sanitized `GOVERNOR_META_<KEY>` variables.

---

## 5. Strict PGID-Only Process Reaping

When `governor run` spawns a command:
1. The child is started in a dedicated POSIX process group (`setpgid(0, 0)`).
2. The child PGID is registered with the active lease.
3. On lease timeout, explicit cancellation, or unexpected client death, the reaper signals **only** the registered PGID (`SIGTERM`, wait `reap_grace`, then `SIGKILL` if still alive) and verifies no processes remain in that PGID.
4. Governor **never** scans process tables by command name (`pkill`) and **never** deletes files or resets build caches directly.

---

## 6. Persistence, Audit & Security Hygiene

- **Directory & file permissions:** State directory created with mode `0700`; state snapshots, sockets, and audit logs written with mode `0600`.
- **Atomic writes:** State snapshots write to a sibling temporary file, call `sync_all()`, and atomically `rename()` into place so a power loss or crash cannot corrupt the fence counter or lease ledger.
- **Redacted secrets:** Any future remote bearer tokens or keys use `governor_core::SecretString` (redacted `Debug`, `Display`, and default `Serialize`; `ZeroizeOnDrop`; `subtle::ConstantTimeEq`).
- **Append-only JSONL audit log:** Every state transition records timestamp, resource, event kind, owner, lease ID, fence token, and optional detail metadata for offline inspection and benchmarking.
