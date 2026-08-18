# ADR 0008: Dedicated static worker with an in-process syscall deny policy

- Status: Accepted
- Date: 2026-08-06

## Decision

Sandboxed analysis uses a dedicated `ctf-resolver-worker` binary that implements
only the versioned `analyze_static` request. The trusted controller locates that
binary by a fixed sibling name; callers cannot provide an executable, argument,
environment variable, or in-sandbox path. The broker mounts only the worker and
the validated content-addressed artifact into an empty root, sends one bounded
path-free request on standard input, and accepts one bounded validated response.
The worker independently verifies artifact size and SHA-256 before and after
analysis.

The first worker is a statically linked Linux x86_64 binary. After validating its
sandbox context and before reading artifact content, it installs
`ctf-resolver.seccomp-deny/1`. This defense-in-depth seccomp policy returns
`EPERM` for process creation and execution, socket creation and network I/O,
namespace and mount changes, kernel-module and keyring operations, ptrace,
eBPF/perf, io_uring, userfaultfd, process-memory access, reboot, and swap calls.
The worker self-checks socket and process-creation denial. Namespace, cgroup,
filesystem, and output controls remain independently enforced by the verified
systemd-plus-bubblewrap broker.

## Consequences

The trusted CLI no longer performs sandboxed static parsing in-process, and no
general shell or plugin launch primitive is introduced. Worker results remain
untrusted until schema validation, allowlisted file-type validation, finding and
byte-limit checks, and a second redaction pass complete. Invocation evidence is
journaled before reports are regenerated.

The syscall policy is a reviewed high-risk denylist rather than a complete
allowlist; it is defense in depth, not the sole containment boundary. Linux
architectures other than x86_64, dynamic worker builds, missing sibling workers,
and hosts that fail active containment verification are denied. Extending the
architecture set requires a separately tested syscall policy and static build.
