# ADR 0006: Safe-static worker launch requires complete containment

- Status: Superseded by ADR 0007
- Date: 2026-08-06

## Decision

The trusted core defines a versioned, path-free JSON worker protocol and a
`safe-static` sandbox capability broker. A worker request identifies an artifact
only by SHA-256 and permits only the built-in `analyze_static` action with
bounded resources and no network. The broker authorizes launch only when one
backend proves process-tree containment, read-only input, isolated writable
storage, network denial, wall-clock enforcement, memory enforcement, and output
enforcement.

No backend in this increment claims those guarantees. The capability preflight
therefore reports `ready: false`, and launch authorization fails with a policy
denial. Tool-probe monitoring remains diagnostics, not a sandbox capability.

## Consequences

The protocol and policy gate can be reviewed and tested before platform-specific
code is trusted. No worker process or external parser is launched yet. The next
increment must implement and adversarially test one complete backend before
changing any capability from `missing` to `enforced`.
