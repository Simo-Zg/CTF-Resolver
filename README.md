# CTF Resolver

CTF Resolver is an early, security-first CLI foundation for authorized Capture
the Flag artifact triage. This milestone is deterministic and offline: it never
executes an artifact, extracts an archive, opens a host application, contacts a
network service, or uploads data to AI.

## Build

Rust 1.78 or later is required.

```text
cargo build --locked
cargo test --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
```

## Commands

```text
ctf-resolver setup [--manifest tools.yaml]
ctf-resolver doctor [--manifest tools.yaml]
ctf-resolver tools list [--manifest tools.yaml]
ctf-resolver sandbox status [--output text|json]
ctf-resolver sandbox verify [--output text|json]
ctf-resolver analyze <path> --no-ai [--runs-dir .ctf-resolver/runs]
ctf-resolver analyze <path> --no-ai --sandbox-worker [--runs-dir .ctf-resolver/runs]
```

`setup` is planning-only. It displays detected and missing tools plus declared
official installation sources. Even after confirmation, this milestone executes
no installation command.

`analyze` accepts only a regular file. It streams and hashes the input into a
generated content-addressed location, writes an append-only event journal, runs
built-in bounded file-type/string/flag scanning, and generates `report.md`,
`report.json`, and `manifest.json` from journaled facts.

`--sandbox-worker` selects the Linux-only dedicated static worker. The broker
actively verifies containment, locates a fixed sibling `ctf-resolver-worker`,
mounts only that worker and the preserved artifact into an empty root, and sends
one bounded path-free request. The worker re-hashes the artifact, installs and
self-checks its reviewed seccomp deny policy, performs only static analysis, and
returns one bounded response. No caller-controlled executable or shell command
is exposed.

`sandbox status` performs passive, process-free discovery for the `safe-static`
out-of-process worker profile. `sandbox verify` actively runs guarded adversarial
probes and returns code 0 only when every capability is enforced; otherwise it
returns the policy-denial code 4. The versioned worker protocol accepts a SHA-256
artifact identifier and expected size rather than a host path. No
general-purpose worker launch command exists.

The first complete backend is Linux-only. It requires cgroup v2, a running
systemd user manager, root-owned non-writable `systemd-run`, `systemctl`, and
`bwrap` executables in fixed system locations, and statically linked Resolver
controller and worker executables. Verification and analysis never elevate
privileges or use a shell.

## Stable exit codes

| Code | Meaning |
|---:|---|
| 0 | Command succeeded or a confirmed flag was found |
| 1 | Analysis completed without an independently confirmed flag |
| 2 | Invalid CLI usage (Clap) |
| 3 | Missing dependency |
| 4 | Policy denial |
| 5 | Budget exhausted (reserved) |
| 6 | Tool failure |
| 7 | Invalid artifact |
| 8 | Interrupted or malformed run |
| 10 | Internal error |

Pattern matches are reported as candidates, not confirmed flags, so the current
deterministic analyzer returns code 1 after a completed run.

## Current boundaries

- Tool discovery may execute a manifest-declared `--version`-style command
  directly, never through a shell, with option-only arguments, a three-second
  timeout, 256 MiB resident-memory monitor, and 16 KiB output cap. Monitoring
  reduces accidental resource abuse but is not a sandbox; tool executables on
  the host remain part of the local trust decision.
- Read-only permissions protect preserved originals from accidental modification;
  they are not an operating-system immutable storage guarantee.
- Archive extraction and complex parsing fail closed because their sandbox and
  quotas are not yet implemented.
- Safe-static worker requests and responses are typed, bounded, and path-free.
  The Linux broker authorizes only within an instance that actively verified
  process-tree, filesystem, network, time, memory, and output containment as a
  complete set. Windows and macOS remain policy-denied.
- The Linux worker sees an empty read-only root containing only the static
  worker, a read-only content-addressed artifact, and a size-limited writable
  tmpfs. It receives no `/proc`. Its environment is cleared; network, user, PID,
  IPC, UTS, and cgroup namespaces are isolated; and a worker-local seccomp policy
  denies high-risk process, network, namespace, kernel, and cross-process system
  calls.
- The vulnerability and source-provenance formats are schemas only. No embedded
  list claims to be a complete or current vulnerability corpus.
