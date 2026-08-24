# aot-backup

Standalone Android backup and restore engine used by [Aotscript](https://github.com/tinhpr9/Aotscript) through a small, stable, bounded public interface.

## Purpose

`aot-backup` owns:
- App package profile validation & canonicalization (e.g. 29 selected apps)
- Android backup & restore execution (via rooted provider abstractions)
- Immutable snapshot creation & manifest tracking
- Cryptographic integrity verification (SHA-256) before upload and before restore
- Cloud storage transport (via rclone)
- Single-flight operation locking & journaled status tracking

Aotscript remains the production fleet orchestrator and does not manage backup internals directly.

## Public CLI Contract

The primary command line interface is `aotbackup`:

```bash
# Version information
aotbackup version --json

# Backup dry-run or execution
aotbackup backup --operation-id "op-001" --profile "/path/to/profile.json" --dry-run --json

# Restore dry-run or execution
aotbackup restore --operation-id "op-002" --snapshot-id "snap-123" --dry-run --json

# Verify snapshot integrity
aotbackup verify --snapshot-id "snap-123" --json

# Query operation status
aotbackup status --operation-id "op-001" --json
```

All commands output structured JSON envelopes conforming to `contracts/envelope_v1.schema.json`.

## Package Profile Format

Profiles define the allowlist of Android packages to back up:

```json
{
  "profile_version": 1,
  "description": "Production app profile",
  "packages": [
    "com.example.app1",
    "com.example.app2"
  ]
}
```

- Strict Android package naming syntax is enforced.
- Duplicates and empty lists are rejected.
- Safe maximum is bounded (`SAFE_MAX_PACKAGES = 100`, safe minimum >= 29).

## Versioning

Version metadata is governed by a single source of truth at [`version.json`](./version.json).

## Repository Invariants

See [`AGENTS.md`](./AGENTS.md) for full architectural invariants and governance rules.

## References

- [Neo Backup](https://github.com/NeoApplications/Neo-Backup) — Android rooted backup/restore reference
- [backup_script](https://github.com/YAWAsau/backup_script) — CLI/root-oriented Android backup/restore reference
- [rclone](https://github.com/rclone/rclone) & [rclone.org](https://rclone.org/) — Cloud storage transport reference
- [Aotscript](https://github.com/tinhpr9/Aotscript) — Fleet orchestrator and consumer
