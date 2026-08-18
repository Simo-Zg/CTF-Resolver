# ADR 0002: Append-only events are the run source of truth

- Status: Accepted
- Date: 2026-07-29

## Decision

Each run writes versioned JSON Lines events with a generated identifier and UTC
timestamp. Reports are projections of those events, not a parallel mutable state
store. A malformed or interrupted journal line is an error rather than silently
accepted evidence.

## Consequences

Reports are reproducible and later replay/migration work has a stable input.
Crash recovery and journal framing beyond line-level durability are deferred.

