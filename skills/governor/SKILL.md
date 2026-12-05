---
name: governor
description: Safely arbitrate shared non-cloneable resources (native build checkouts, local databases, simulators, GUI test slots, CPU-heavy test pools) across parallel coding agents using `governor` RW-lock queues, named-lane TTL leases, monotonic fencing tokens, and strict PGID-only reaping.
---

# Governor — Shared-Resource Lease & Fencing Guide

Use `governor` whenever multiple agents or background jobs share a resource that cannot be cloned into separate git worktrees (for example: a shared Chromium/AOSP/Xcode build tree, a shared local Postgres/SQLite test database, a simulator/device bench, a CPU-heavy test pool, or a release lock).

## 1. Quick Decision Rule

- **Single command (Tier 1 — Swim, zero config):** Wrap the command directly with `governor run`. The CLI transparently starts the local daemon if needed:
  ```bash
  # Exclusive access (mutating build, DB migration, GUI test)
  governor run -r <resource> -- <command...>

  # Zero-config counting semaphore (cap concurrent CPU/test storms on one host)
  governor run -r cpu-heavy --mode shared --max 2 -- <command...>

  # Shared read-only access (lint, typecheck, read-only test suite)
  governor run -r <resource> --mode shared -- <command...>

  # Fail fast (exit 75 without enqueueing) or bound wait time in the queue
  governor run -r <resource> --wait-timeout 60s -- <command...>
  governor run -r <resource> --no-wait -- <command...>

  # Optional non-sensitive label for status output (only executable basename is stored by default)
  governor run -r <resource> --label "integration-suite" -- <command...>
  ```
- **Multi-turn agent lane (Tier 2 — Dive):** Acquire or enqueue a named-lane TTL lease so your lock survives across turns and background tool invocations:
  ```bash
  # Enqueue asynchronously without blocking your turn
  governor enqueue -r <resource> --owner <lane-id> --mode exclusive --ttl 15m --async --json

  # Or acquire directly (blocking until granted)
  governor acquire -r <resource> --owner <lane-id> --mode exclusive --ttl 15m --meta pr=412 --json

  # Keep the lease alive during long multi-step work
  governor renew -r <resource> --lease <lease-id> --ttl 15m --json

  # Always release cleanly when finished (triggers configured postcondition hook)
  governor release -r <resource> --lease <lease-id> --json

  # Cancel an active lease (strict PGID-only reaping + release) or queued waiter
  governor cancel -r <resource> --owner <lane-id> --reason "superseded" --json
  ```

## 2. Hard Safety Rules for Agents

1. **Always pass a stable `--owner`:** Identify your logical lane (e.g., `lane:pr-412`), never a throwaway subshell PID.
2. **Use `--mode shared` for read-only work (and `--max N` for bounded pools):** Never hold an `exclusive` lock when running read-only linters, typechecks, or queries.
3. **Never bypass fencing checks:** Inside build or test wrapper scripts, verify the active fence before mutating shared state:
   ```bash
   governor verify -r <resource> --fence "$GOVERNOR_FENCE"
   ```
   If `verify` exits non-zero, **stop immediately** — your lease has expired or been superseded.
4. **Never use `pkill` to cancel jobs:** Use `governor cancel -r <resource> --owner <lane-id>` (or `--lease <lease-id>`) so Governor reaps only the tracked child PGIDs cleanly.
5. **Respect `dirty` states:** If `release` fails a resource `postcondition` hook — or if an `exclusive` lease expires/cancels on a resource with a `postcondition` or `quarantine_on_expire = true` — fix the underlying state (for example, restore a clean checkout or reset the test fixture) before clearing dirty quarantine (`governor clear-dirty -r <resource>`).
6. **Inspect before acting:** Use `governor ls` (alias for `governor status`) or `governor status --json` to view current holders, active fence tokens, commands, `reaping` / `dirty` status, and queue depth. Pass `--state-dir <path>` / `GOVERNOR_STATE_DIR` (in addition to `--socket`) when running isolated daemon instances.

## 3. Coordinator, Audit & Daemon Controls

Coordinators can adjust wait order without interrupting active holders, inspect audit history, and manage the local daemon:

```bash
governor ls
governor status --json
governor queue ls -r <resource> --json
governor queue bump -r <resource> --owner <lane-id>
governor queue reorder -r <resource> --order <lane-a>,<lane-b>,<lane-c>
governor queue cancel -r <resource> --owner <lane-id>
governor clear-dirty -r <resource>
governor audit -r <resource> --limit 50 --json
governor daemon status --json
governor daemon start
governor daemon stop
```
