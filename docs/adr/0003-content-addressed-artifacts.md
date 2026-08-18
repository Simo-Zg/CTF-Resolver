# ADR 0003: Content-addressed immutable originals

- Status: Accepted
- Date: 2026-07-29

## Decision

Artifact bytes are streamed through SHA-256 into a generated temporary file,
synced, atomically renamed to `artifacts/sha256/<digest>`, and made read-only.
User filenames are never used in internal destinations or journal events.
Directories, symlinks, non-regular files, and quota violations fail closed.

## Consequences

Path traversal through uploaded names is structurally avoided. Read-only file
permissions deter accidental changes but are not an OS-enforced immutable store.

