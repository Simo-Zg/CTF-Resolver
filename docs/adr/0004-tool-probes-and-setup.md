# ADR 0004: Bounded tool probes and planning-only setup

- Status: Accepted
- Date: 2026-07-29

## Decision

The tool registry is versioned and validated before use. Discovery resolves
allow-listed executable basenames on `PATH`. Version detection uses a direct
argument vector with option-only arguments, never a shell, with time, observed
resident-memory, and output limits. Setup only displays official-source
proposals and obtains confirmation; this milestone executes no installation
command.

## Consequences

Tool discovery is useful without granting install authority. A future installer
must add package authenticity verification, platform adapters, durable setup logs,
and a separate authorization boundary. The process monitor limits accidental
resource abuse but is not a sandbox or a containment boundary.
