# ADR 0007: Linux safe-static backend uses systemd user units and bubblewrap

- Status: Accepted
- Date: 2026-08-06

## Decision

The first `safe-static` backend targets Linux hosts with cgroup v2, a running
systemd user manager, and root-owned non-writable `systemd-run`, `systemctl`, and
`bwrap` executables in fixed system locations. Bubblewrap constructs an empty
mount namespace containing only a read-only worker, a read-only artifact, and a
size-limited writable tmpfs. It unshares user, PID, IPC, UTS, cgroup, and network
namespaces, clears the worker environment, drops capabilities, disables nested
user namespaces, and creates a new session.

Each invocation runs in a generated systemd user service with `KillMode` set to
`control-group`, cgroup memory and task limits, swap disabled, a hard runtime,
no-new-privileges, and additional systemd hardening. The trusted broker bounds
combined stdout and stderr and kills the whole unit on overflow. Commands and
arguments are constructed from trusted constants and validated generated values;
artifacts, AI output, manifests, and plugins cannot select them.

Passive discovery never marks the backend ready. Active verification runs a
statically linked, guarded copy of the current executable through adversarial
filesystem, storage-quota, network, process-tree, runtime, memory, and output
probes. Authorization exists only inside a broker instance for which every probe
passed. No general-purpose launch command is exposed in this increment.

## Consequences

Linux hosts missing any prerequisite remain policy-denied, as do dynamic builds
that cannot run in the deliberately empty filesystem. Verification performs no
privilege elevation and uses no shell. The systemd user manager and bubblewrap
become reviewed parts of this backend's trusted computing base. Windows and macOS
remain unsupported until they receive independently reviewed complete backends.

