# Aotscript Integration Boundary Study

## Overview

This document specifies the integration contract between **Aotscript** (the production orchestrator and fleet coordinator) and **aot-backup** (the standalone backup engine).

Aotscript coordinates fleet-level commands (e.g. `BACKUP_RESTORE_DATA`), while `aot-backup` encapsulates all device-local backup, restore, verification, manifest hashing, and cloud transport mechanics.

```
+-------------------------------------------------------------+
|                          Aotscript                          |
|         (Fleet Orchestration, Hub Dispatch, ACK Relay)      |
+-------------------------------------------------------------+
                               |
               CLI Invocation & JSON Envelope Output
                               v
+-------------------------------------------------------------+
|                         aot-backup                          |
|  +-------------------------------------------------------+  |
|  | - CLI & Contract Parser (aotbackup)                   |  |
|  | - Local 29-App Profile Validation & Canonicalization  |  |
|  | - Single-Flight Concurrency & Journal Locking         |  |
|  | - Immutable Snapshot Engine & SHA-256 Manifest        |  |
|  | - Rooted Backup Provider (Neo Backup abstraction)     |  |
|  | - Cloud Transport Engine (rclone abstraction)         |  |
|  +-------------------------------------------------------+  |
+-------------------------------------------------------------+
```

## Public Integration Contract

Aotscript interacts with `aot-backup` solely via the `aotbackup` executable:

1. **Triggering Backup**:
   ```bash
   aotbackup backup --operation-id "<action_id>" --profile "/path/to/profile.json" --json
   ```

2. **Triggering Restore**:
   ```bash
   aotbackup restore --operation-id "<action_id>" --snapshot-id "<snapshot_id>" --json
   ```

3. **Checking Status**:
   ```bash
   aotbackup status --operation-id "<action_id>" --json
   ```

4. **Verifying Integrity**:
   ```bash
   aotbackup verify --snapshot-id "<snapshot_id>" --json
   ```

5. **Version Check**:
   ```bash
   aotbackup version --json
   ```

## Envelope Output Format

Every execution returns a JSON envelope conforming to `contracts/envelope_v1.schema.json`:

```json
{
  "schema_version": 1,
  "operation": "backup",
  "operation_id": "act-12345",
  "state": "SUCCEEDED",
  "reason": "SUCCESS",
  "snapshot_id": "snap-2026-08-24-001",
  "details": {
    "app_count": 29
  }
}
```

## Aotscript Decoupling Guarantees

Aotscript has **zero knowledge** of:
- Neo Backup UI states, accessibility trees, or screen tap coordinates
- Neo Backup internal directory structure (`/sdcard/NeoBackup/...`)
- rclone CLI syntax, flags, remote configs, or Drive tokens
- Cloud storage backend vendor details (Google Drive, S3, WebDAV, etc.)
- Internal snapshot hashing, block splitting, or tarball formats
- Checksum verification algorithms (SHA-256 / BLAKE3)

All engine changes in `aot-backup` can evolve independently without requiring Aotscript code modifications as long as the public JSON contract remains stable.
