# aot-backup Architecture

## Design Goals

1. **Standalone Engine**: Encapsulates all backup, restore, checksum verification, and cloud transport logic.
2. **Deterministic Contract**: Machine-readable JSON envelopes with bounded reason codes and explicit state transitions.
3. **Fail-Closed Security**: Rejects malformed profiles, unauthorized inputs, and path traversals. Sanitizes diagnostic output to prevent credential leaks.
4. **Single Source of Truth**: All version and schema metadata is sourced from `version.json`.
5. **Zero Heavy Dependencies**: Pure Python standard library implementation ensuring compatibility across Android / Termux and Linux environments.

## Component Layout

```
src/aot_backup/
├── __init__.py         # Package interface
├── version.py          # Version SSOT resolver (reads version.json)
├── errors.py           # Typed exception hierarchy & ReasonCode taxonomy
├── sanitizer.py        # Recursive secret scrubber & pattern sanitizer
├── state_machine.py    # Finite state machine (QUEUED -> IN_PROGRESS -> SUCCEEDED/FAILED/REJECTED)
├── concurrency.py      # Device-local single-flight lock & status journal
├── profile.py          # 29-app package profile validation & canonicalization
├── contract.py         # Canonical JSON envelope builder & validator
└── cli.py              # Command-line interface dispatcher
```

## Error Taxonomy

Public reason codes exposed in envelopes:
- `SUCCESS`: Operation completed successfully.
- `INVALID_INPUT`: Malformed arguments or unrecognized commands.
- `INVALID_PROFILE`: Malformed profile schema, invalid package names, or duplicates.
- `PROVIDER_UNAVAILABLE`: Backup provider (e.g. Neo Backup) missing or unresponsive.
- `ROOT_UNAVAILABLE`: Device lacks required root execution permissions.
- `BACKUP_FAILED`: Backup generation failed during execution.
- `INTEGRITY_FAILED`: Checksum mismatch before upload or before restore.
- `CLOUD_FAILED`: Transport error communicating with cloud backend.
- `RESTORE_FAILED`: Restoration mutation failed.
- `VERIFY_FAILED`: Verification checks did not pass.
- `BUSY`: Device is already executing another destructive operation.
- `ALREADY_RUNNING`: The specified operation ID is currently in progress.
- `TIMEOUT`: Operation exceeded allowed time limit.
- `INTERNAL_ERROR`: Unhandled internal exception.
