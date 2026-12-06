# Security Policy

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Instead, report vulnerabilities privately via GitHub Security Advisories for this repository:

- https://github.com/beckhq/governor/security/advisories/new

Include a clear description of the issue, reproduction steps or proof of concept, affected version/commit, and any suggested mitigation. We will acknowledge reports promptly and coordinate disclosure once a fix is ready.

## Security Model & Invariants

Governor is designed to arbitrate shared resources on single developer workstations and private multi-host engineering networks (such as a private LAN or tailnet).

### Core Protections

- **Redacted Secrets (`SecretString`):** All bearer tokens and credentials are wrapped in `governor_core::SecretString`, which redacts `Debug`, `Display`, and `Serialize` output and zeroizes memory on drop. TOML parse errors are sanitized to line/column and category only so malformed configs cannot echo inline secrets.
- **Constant-Time Authentication:** Bearer token verification uses `subtle::ConstantTimeEq` across all configured `[[auth.tokens]]` entries.
- **Role-Scoped Actor Ownership:** HTTP/HTTPS tokens are scoped to `read`, `worker`, or `operator` roles. `worker` tokens are isolated by `actor_token_id` and may only acquire/renew/release/attach-PGID/cancel their own leases and waiters; cross-actor lease operations, queue mutations, `clear-dirty`, `daemon reload`, and `daemon stop` require `operator`.
- **Fail-Closed Non-Loopback Auth:** Binding `[daemon.http].listen` to any non-loopback address refuses to start unless at least one `[[auth.tokens]]` entry is configured, and live `daemon reload` / `SIGHUP` refuses to strip all tokens while bound non-loopback.
- **Loopback DNS-Rebinding & CSRF Protection:** Loopback HTTP listeners reject non-loopback `Host` headers and cross-origin `Origin` headers with `403 Forbidden`, enforce a 1 MiB HTTP request body cap, and bound concurrent TLS handshakes and connection shutdown windows.
- **Private Atomic Storage:** State directories are verified owned and mode `0700`; `engine.json`, `audit.jsonl`, `daemon.pid`, and the UDS socket are written with mode `0600` (`O_NOFOLLOW` + atomic write-fsync-rename) under an exclusive `flock` (`daemon.lock`) held until all listeners, handlers, and hooks quiesce.
- **Cross-Host PGID Isolation & Identity Verification:** Local UDS PGID attachments verify exact host boot time and exact live leader process start time before signalling `-pgid` (`SIGTERM` -> grace -> `SIGKILL`). HTTP PGID attachments are unconditionally marked remote and are never probed or signalled on the hub; forced cancellation or expiry of a lease with un-reapable remote PGIDs fails closed by quarantining the resource `Dirty`.
- **Isolated Shell Hooks:** Hooks run in dedicated POSIX process groups with unified timeout enforcement, scrubbed `GOVERNOR_*` inherited environment variables, isolated `GOVERNOR_RESOURCE_META_*` (operator-configured) vs. `GOVERNOR_META_*` (caller-supplied) namespaces, and full PGID reaping on exit, timeout, or shutdown.
- **Zero-CDN Embedded Web Console:** Static assets are embedded at compile time via `rust-embed` with strict `Content-Security-Policy: default-src 'self'`, `Authorization: Bearer` headers (never query-string tokens), and session-only (`sessionStorage`) operator unlock.

## Deployment Guidance

- **Private networks only:** Bind `[daemon.http].listen` to loopback (`127.0.0.1`) or a private tailnet/LAN interface with TLS (`tls_cert` + `tls_key`) or a TLS-terminating local reverse proxy. **Never** expose a Governor HTTP/HTTPS listener to the public internet (for example via `tailscale funnel` or public port forwarding).
- **Prefer `--token-file` / `GOVERNOR_TOKEN_FILE`:** Store bearer tokens in `0600` files rather than passing `--token` on the command line so secrets stay out of `ps` listings and shell history.
- **Audit hook commands:** Shell hooks execute with the daemon user's privileges; keep `governor.toml` owned and writable only by the daemon operator (`0600` or `0644` in a trusted directory) and treat `GOVERNOR_META_*` values inside hooks as untrusted caller input.
