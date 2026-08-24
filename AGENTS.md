# AGENTS.md — Durable Repository Policy for aot-backup

This repository provides the standalone Android backup and restore engine used by Aotscript through a small, stable, bounded public interface.

## Durable Invariants

All changes, agents, and contributors MUST maintain the following non-negotiable invariants:

1. **No Remote Arbitrary Execution**: No arbitrary package name, filesystem path, or shell command supplied remotely or via orchestration is ever executed.
2. **Device-Local & Bounded Package Selection**: Package profiles are validated locally against strict Android package syntax (`^[a-zA-Z][a-zA-Z0-9_]*(\.[a-zA-Z][a-zA-Z0-9_]*)+$`), deduplicated, bounded (max 100, safe minimum >= 29), and canonicalized.
3. **Fail Closed**: All backup, restore, verify, and status operations fail closed on invalid input, unknown state, missing dependencies, or unexpected errors.
4. **Pre-Upload Integrity Verification**: Checksums (SHA-256) and manifest integrity are strictly verified BEFORE cloud upload.
5. **Pre-Restore Integrity Verification**: Checksums and snapshot manifests are verified AGAIN before any target state mutation or package restoration.
6. **No Silent Fallback**: No automatic provider fallback that masks underlying failures. Errors must be surfaced loudly with stable reason codes.
7. **Zero Secret Leakage**: No credentials, bearer tokens, passwords, or private keys in git history, logs, stdout/stderr, diagnostic fields, or ACKs. All diagnostics pass through automated sanitizers.
8. **Snapshot Immutability**: Completed backup snapshots are write-once and immutable. Snapshots are never mutated once finalized.
9. **Public Contract Stability**: Public CLI command signatures and JSON envelope schemas (`schema_version`) require explicit version bumps and backwards compatibility handling.
10. **Evidence-Gated Mobile Verification**: Runtime Android / root / mobile engine behavior cannot be labeled `VERIFIED` without fresh, task-owned, real-device production evidence. (M0 is repository and contract scaffolding only).
11. **No Distributed Version Literals**: No hard-coded per-commit dependency SHAs or version strings scattered across files.
12. **Single Source of Truth (SSOT)**: Version and schema information derives exclusively from `version.json`.

## Public Interface Boundary

The public CLI surface is intentionally bounded:
- `aotbackup backup [--operation-id <ID>] [--profile <PATH>] [--dry-run] [--json]`
- `aotbackup restore [--operation-id <ID>] [--snapshot-id <ID>] [--dry-run] [--json]`
- `aotbackup verify [--snapshot-id <ID>] [--json]`
- `aotbackup status --operation-id <ID> [--json]`
- `aotbackup version [--json]`

All outputs conform to `contracts/envelope_v1.schema.json`.
