# ADR 0005: Versioned external schemas

- Status: Accepted
- Date: 2026-07-29

## Decision

Events, evidence, configuration, tool manifests, plugin messages,
vulnerability records, and source provenance use explicit versioned
`ctf-resolver.*/*` schema identifiers. Initial formats used `/1`; breaking
changes increment the final component. JSON Schemas live in
`schemas/`; YAML manifests are deserialized with unknown-field rejection.

## Consequences

Breaking changes require a new schema identifier and migration strategy. The
vulnerability and plugin schemas are definitions only in this milestone.
