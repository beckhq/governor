---
name: governor
description: Safely arbitrate shared non-cloneable resources (native build checkouts, local databases, simulators, GUI test slots) across parallel coding agents using `governor` RW-lock queues, named-lane TTL leases, and monotonic fencing tokens.
---

# Governor — Shared-Resource Lease & Fencing Guide

Use `governor` whenever multiple agents or background jobs share a resource that cannot be cloned into separate git worktrees (for example: a shared Chromium/AOSP/Xcode build tree, a shared local Postgres/SQLite test database, a simulator/device bench, or a release lock).

## 1. Quick Decision Rule

- **Single command (Tier 1 — Swim):** Wrap the command directly with `governor run`:
  ```bash
  # Exclusive access (mutating build, DB migration, GUI test)
  governor run -r <resource> -- <command...>

  # Shared read-only access (lint, typecheck, read-only test suite)
  governor run -r <resource> --mode shared -- <command...>
  ```
- **Multi-turn agent lane (Tier 2 — Dive):** Acquire or enqueue a named-lane TTL lease so your lock survives across turns and background tool invocations:
  ```bash
  # Enqueue asynchronously without blocking your turn
  governor enqueue -r <resource> --owner <lane-id> --mode exclusive --ttl 15m --async --json

  # Or acquire directly (blocking until granted)
  governor acquire -r <resource> --owner <lane-id> --mode exclusive --ttl 15m --json

  # Keep the lease alive during long multi-step work
  governor renew -r <resource> --lease <lease-id> --ttl 15m --json

  # Always release cleanly when finished (triggers configured postcondition hook)
  governor release -r <resource> --lease <lease-id> --json
  ```

## 2. Hard Safety Rules for Agents

1. **Always pass a stable `--owner`:** Identify your logical lane (e.g., `lane:pr-412`), never a throwaway subshell PID.
2. **Use `--mode shared` for read-only work:** Never hold an `exclusive` lock when running read-only linters, typechecks, or queries.
3. **Never bypass fencing checks:** Inside build or test wrapper scripts, verify the active fence before mutating shared state:
   ```bash
   governor verify -r <resource> --fence "$GOVERNOR_FENCE"
   ```
   If `verify` exits non-zero, **stop immediately** — your lease has expired or been superseded.
4. **Respect `dirty` states:** If `release` fails a resource `postcondition` hook, fix the underlying state (for example, restore a clean checkout or reset the test fixture) before retrying release or clearing dirty state (`governor clear-dirty -r <resource>`).
5. **Inspect before acting:** Use `governor status --json` to view current holders, active fence tokens, and queue depth.

## 3. Coordinator Controls

Coordinators can adjust wait order without interrupting active holders:

```bash
governor queue ls -r <resource> --json
governor queue bump -r <resource> --owner <lane-id>
governor queue reorder -r <resource> --order <lane-a>,<lane-b>,<lane-c>
```
