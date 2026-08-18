# ADR 0001: Trusted core boundaries

- Status: Accepted
- Date: 2026-07-29

## Decision

The trusted control plane is a Rust workspace. `ctf-resolver-core` contains pure
validation, policy, ingestion, journaling, analysis, and reporting logic.
`ctf-resolver-cli` owns argument parsing and terminal interaction. Third-party
resolvers will remain out of process; no native plugin loading or arbitrary shell
action is part of the protocol.

## Consequences

Security-relevant behavior can be tested without invoking the CLI. Additional
process boundaries will be needed before untrusted parsers or plugins are added.

