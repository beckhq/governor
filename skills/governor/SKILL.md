---
name: governor
description: Safely arbitrate shared non-cloneable resources and named resource pools (native build checkouts, local databases, simulators, GPU slots, GUI test runners, CPU-heavy test pools) across parallel coding agents using `governor` RW-lock queues, named-lane TTL leases, monotonic fencing tokens & counters, HTTP/HTTPS multi-host hubs, stdio MCP, and strict PGID-only reaping.
---

# Governor — Shared-Resource Lease, Pool & Fencing Guide

Use `governor` whenever multiple agents or background jobs share resources that cannot be cloned into separate git worktrees (shared Chromium/AOSP/Xcode build trees, local Postgres/SQLite test databases, iOS/Android simulator pools, GPU slots, GUI test benches, CPU-heavy test pools, or monotonic port/ID allocators).

## 1. Quick Decision Rule

- **Single command (Tier 1 — Swim, zero config):** Wrap the command directly with `governor run`. Local UDS daemons auto-start transparently (remote `--url` / `GOVERNOR_URL` never auto-starts a local daemon):
  ```bash
  # Exclusive access (mutating build, DB migration, GUI test)
  governor run -r <resource> -- <command...>

  # Acquire any healthy member from a named resource pool (exports GOVERNOR_POOL + GOVERNOR_RESOURCE_META_*)
  governor run -r <pool> -- <command...>

  # Zero-config counting semaphore / shared host compute (cap concurrent heavy builds/sims/renders)
  governor run -r host-compute --mode shared --max 4 -- <command...>

  # Quiet-machine reservation for comparative performance benchmarks (drains & queues heavy shared jobs while lightweight editing continues)
  governor run -r host-compute --mode exclusive --ttl 2h -- <command...>

  # Shared read-only access (lint, typecheck, read-only test suite)
  governor run -r <resource> --mode shared -- <command...>

  # Fail fast (exit 75 without enqueueing), bound queue wait, or cap child wall-clock runtime (exit 124)
  governor run -r <resource> --wait-timeout 60s --max-runtime 15m -- <command...>
  governor run -r <resource> --no-wait -- <command...>

  # Optional non-sensitive label for status output (only executable basename is stored by default)
  governor run -r <resource> --label "integration-suite" -- <command...>
  ```
- **Multi-turn agent lane (Tier 2 — Dive):** Acquire or enqueue a named-lane TTL lease (works for both direct resources and named pools via `-r` / `--pool`):
  ```bash
  # Enqueue asynchronously without blocking your turn
  governor enqueue -r <resource-or-pool> --owner <lane-id> --mode exclusive --ttl 15m --async --json

  # Or acquire directly (blocking until granted; streams SSE over HTTP)
  governor acquire -r <resource-or-pool> --owner <lane-id> --mode exclusive --ttl 15m --meta pr=412 --json

  # Keep the lease alive during long multi-step work (also resets idle stall timer)
  governor renew -r <member-resource> --lease <lease-id> --ttl 15m --json

  # Always release cleanly when finished (triggers configured postcondition hook)
  governor release -r <member-resource> --lease <lease-id> --json

  # Cancel an active lease (strict PGID-only reaping + release) or queued waiter
  governor cancel -r <resource-or-pool> --owner <lane-id> --reason "superseded" --json

  # Allocate strictly monotonic persisted counter IDs (ports, test schemas, build IDs)
  governor next -r <counter-name> [--count N] [--width W] [--json]
  ```

## 2. Hard Safety Rules for Agents

1. **Always pass a stable `--owner`:** Identify your logical lane (e.g., `lane:pr-412`), never a throwaway subshell PID.
2. **Use `--mode shared` for read-only work (and `--max N` for bounded pools):** Never hold an `exclusive` lock when running read-only linters, typechecks, or queries.
3. **Never bypass fencing checks:** Inside build or test wrapper scripts, verify the active fence before mutating shared state:
   ```bash
   governor verify -r "$GOVERNOR_RESOURCE" --fence "$GOVERNOR_FENCE"
   ```
   If `verify` exits non-zero, **stop immediately** — your lease has expired, been superseded, or the hub is unreachable (fail closed).
4. **Never use `pkill` to cancel jobs:** Use `governor cancel -r <resource> --owner <lane-id>` (or `--lease <lease-id>`) so Governor reaps only tracked child PGIDs cleanly.
5. **Respect `dirty` states and pool metadata:**
   - When granted via a pool (`[pools.<name>]`), use `$GOVERNOR_RESOURCE` for `renew`/`release`/`verify`, and read operator-configured slot metadata from `$GOVERNOR_RESOURCE_META_<KEY>` (distinct from caller `$GOVERNOR_META_<KEY>`).
   - If a resource is `dirty` (failed `precondition`, `postcondition`, or expired exclusive lease under `quarantine_on_expire`), fix the underlying state before running `governor clear-dirty -r <resource>`.
6. **Keep bearer tokens out of command lines:** When talking to a remote hub (`--url` / `GOVERNOR_URL`), prefer `--token-file` / `GOVERNOR_TOKEN_FILE` over `--token` so secrets stay out of process listings (`ps`).
7. **Inspect before acting:** Use `governor ls` (alias for `governor status`) or `governor status --json` to view pools, member slots, active fence tokens, stall badges, `reaping` / `dirty` status, and queue depth.
8. **Use `host-compute` for cross-project heavy work & quiet benchmarks:** On a shared workstation, wrap heavy CPU/GPU builds, simulations, renders, or exports in `governor run -r host-compute --mode shared -- <command...>` (do not wrap lightweight file edits, git commands, or LLM turns). When running a comparative performance benchmark that needs the machine quiet, acquire `host-compute` in `--mode exclusive` — writer-starvation protection drains in-flight heavy jobs and queues new ones until you release, while lightweight work in other projects keeps flowing.

## 3. Coordinator, Remote Hub, MCP, Console & Daemon Controls

```bash
# Inspection & coordinator queue overrides (operator role when auth enabled)
governor ls
governor status --json
governor queue ls -r <resource-or-pool> --json
governor queue bump -r <resource-or-pool> --owner <lane-id>
governor queue reorder -r <resource-or-pool> --order <lane-a>,<lane-b>,<lane-c>
governor queue cancel -r <resource-or-pool> --owner <lane-id>
governor clear-dirty -r <resource>
governor audit -r <resource> --limit 50 --json

# Daemon lifecycle & live config reload (or send SIGHUP on Unix)
governor daemon status --json
governor daemon start
governor daemon reload
governor daemon stop

# Bearer tokens, stdio MCP server & embedded web console
governor token generate
governor mcp
governor ui [--open]
```
